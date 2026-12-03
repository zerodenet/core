use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::ReadBuf;

const MAX_OOO_SEGMENTS: usize = 64;

pub(super) struct TcpReceiveBuffer {
    capacity: usize,
    rcv_wscale: u8,
    state: Mutex<ReceiveState>,
}

#[derive(Default)]
struct ReceiveState {
    chunks: VecDeque<Vec<u8>>,
    /// Library-mode out-of-order segments keyed by relative byte offset (> 0) from `rcv_nxt`.
    ooo_chunks: BTreeMap<usize, Vec<u8>>,
    #[cfg(feature = "packet-memory")]
    native: Option<zero_packet_memory::NativeReadBuffer>,
    #[cfg(feature = "packet-memory")]
    read_at: usize,
    #[cfg(feature = "packet-memory")]
    write_at: usize,
    /// Native ring-buffer out-of-order intervals `[start, end)` relative to `write_at`.
    #[cfg(feature = "packet-memory")]
    ooo_ranges: Vec<(usize, usize)>,
    /// Deferred out-of-order FIN offset relative to `rcv_nxt`.
    ooo_fin_offset: Option<usize>,
    /// Relative start offset of the most recently inserted out-of-order block (RFC 2018 §4).
    last_ooo_rel: Option<usize>,
    front_offset: usize,
    buffered: usize,
    closed: bool,
    reader_waker: Option<Waker>,
    released_since_update: usize,
    last_rejection_report: Option<Instant>,
    suppressed_rejections: u64,
}

pub(super) struct IngestOutcome {
    /// Total newly contiguous bytes appended to the in-order stream (including merged OOO segments).
    pub advanced: usize,
    /// Whether an in-order or newly bridged out-of-order FIN closed the receive stream.
    pub accepted_fin: bool,
    /// Whether in-order data was rejected because the receive buffer was full/closed.
    pub rejected_full: bool,
}

pub(super) struct ReceiveRejection {
    pub buffered: usize,
    pub available: usize,
    pub closed: bool,
    pub suppressed: u64,
}

impl TcpReceiveBuffer {
    pub(super) fn new(capacity: usize) -> Self {
        Self::new_scaled(capacity, 0)
    }

    pub(super) fn new_scaled(capacity: usize, rcv_wscale: u8) -> Self {
        let rcv_wscale = rcv_wscale.min(14);
        let max_capacity = (u16::MAX as usize) << rcv_wscale;
        Self {
            capacity: capacity.min(max_capacity),
            rcv_wscale,
            state: Mutex::new(ReceiveState::default()),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(super) fn new_for_output(
        capacity: usize,
        output: &crate::packet_output::PacketSender,
    ) -> Result<Self, zero_traits::PacketDeriveError> {
        let buffer = Self::new(capacity);
        #[cfg(feature = "packet-memory")]
        if let Some(native) = output.native_receive_buffer(buffer.capacity)? {
            buffer
                .state
                .lock()
                .expect("new actual receive buffer")
                .native = Some(native);
        }
        #[cfg(not(feature = "packet-memory"))]
        let _ = output;
        Ok(buffer)
    }

    /// A protocol's prepared receiver only matches the actually installed
    /// owned RX storage, never a missing Kernel grant/library fallback.
    #[cfg(feature = "packet-memory")]
    pub(super) fn has_owned_storage(&self) -> bool {
        self.state
            .lock()
            .expect("TCP receive buffer lock poisoned")
            .native
            .is_some()
    }

    /// Ingest an in-order (`relative_offset == 0`) or out-of-order (`relative_offset > 0`)
    /// segment and optional FIN flag, maintaining strict receive-window bounds.
    ///
    /// In prepaid `packet-memory` mode, out-of-order bytes are written directly into
    /// the unused tail of the existing `NativeReadBuffer` ring with zero heap payload
    /// allocations.
    pub(super) fn ingest(
        &self,
        relative_offset: usize,
        payload: &[u8],
        fin: bool,
    ) -> IngestOutcome {
        let mut state = self.state.lock().expect("TCP receive buffer lock poisoned");
        if state.closed {
            return IngestOutcome {
                advanced: 0,
                accepted_fin: false,
                rejected_full: relative_offset == 0 && !payload.is_empty(),
            };
        }

        let available = self.capacity.saturating_sub(state.buffered);

        // Trim segment to the advertised receive window (RFC 793 §3.9).
        if relative_offset > available {
            return IngestOutcome {
                advanced: 0,
                accepted_fin: false,
                rejected_full: false,
            };
        }
        let max_len = available - relative_offset;
        let truncated = payload.len() > max_len;
        let accepted_payload = &payload[..payload.len().min(max_len)];
        let effective_fin = fin && !truncated;

        if relative_offset == 0 && !payload.is_empty() && accepted_payload.is_empty() {
            return IngestOutcome {
                advanced: 0,
                accepted_fin: false,
                rejected_full: true,
            };
        }

        let mut advanced = 0usize;
        let mut accepted_fin = false;

        if relative_offset == 0 {
            if !accepted_payload.is_empty() {
                Self::write_in_order(&mut state, self.capacity, accepted_payload);
                advanced += accepted_payload.len();
            }
            if effective_fin {
                state.ooo_fin_offset = Some(advanced);
            }
            if advanced > 0 {
                advanced = Self::drain_contiguous_ooo(&mut state, self.capacity, advanced);
            }
        } else {
            if !accepted_payload.is_empty() {
                Self::insert_ooo(&mut state, self.capacity, relative_offset, accepted_payload);
            }
            if effective_fin {
                let fin_offset = relative_offset + accepted_payload.len();
                state.ooo_fin_offset = Some(match state.ooo_fin_offset {
                    Some(existing) => existing.min(fin_offset),
                    None => fin_offset,
                });
            }
        }

        if let Some(fin_offset) = state.ooo_fin_offset {
            if fin_offset <= advanced {
                state.ooo_fin_offset = None;
                state.closed = true;
                state.ooo_chunks.clear();
                #[cfg(feature = "packet-memory")]
                state.ooo_ranges.clear();
                accepted_fin = true;
            } else if advanced > 0 {
                state.ooo_fin_offset = Some(fin_offset - advanced);
            }
        }

        let waker = if advanced > 0 || accepted_fin {
            state.reader_waker.take()
        } else {
            None
        };
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        IngestOutcome {
            advanced,
            accepted_fin,
            rejected_full: false,
        }
    }

    fn write_in_order(state: &mut ReceiveState, capacity: usize, payload: &[u8]) {
        state.buffered += payload.len();
        #[cfg(feature = "packet-memory")]
        if let Some(native) = state.native.as_mut() {
            let start = state.write_at;
            let first = payload.len().min(capacity - start);
            let storage = native.as_mut_bytes();
            storage[start..start + first].copy_from_slice(&payload[..first]);
            storage[..payload.len() - first].copy_from_slice(&payload[first..]);
            state.write_at = (start + payload.len()) % capacity;
            return;
        }
        let _ = capacity;
        state.chunks.push_back(payload.to_vec());
    }

    fn insert_ooo(state: &mut ReceiveState, capacity: usize, rel_start: usize, payload: &[u8]) {
        let rel_end = rel_start + payload.len();
        #[cfg(feature = "packet-memory")]
        if let Some(native) = state.native.as_mut() {
            if state.ooo_ranges.len() >= MAX_OOO_SEGMENTS
                && !state
                    .ooo_ranges
                    .iter()
                    .any(|&(s, e)| rel_start <= e && s <= rel_end)
            {
                return;
            }
            let ring_start = (state.write_at + rel_start) % capacity;
            let first = payload.len().min(capacity - ring_start);
            let storage = native.as_mut_bytes();
            storage[ring_start..ring_start + first].copy_from_slice(&payload[..first]);
            storage[..payload.len() - first].copy_from_slice(&payload[first..]);
            Self::merge_range(&mut state.ooo_ranges, rel_start, rel_end);
            state.last_ooo_rel = Some(rel_start);
            return;
        }
        let _ = capacity;

        // Deduplicate/merge against existing library-mode OOO chunks.
        if state.ooo_chunks.len() >= MAX_OOO_SEGMENTS && !state.ooo_chunks.contains_key(&rel_start)
        {
            return;
        }
        let mut new_start = rel_start;
        let mut new_data = payload.to_vec();
        let mut new_end = rel_end;
        let overlapping: Vec<usize> = state
            .ooo_chunks
            .iter()
            .filter_map(|(&s, buf)| {
                let e = s + buf.len();
                (new_start <= e && s <= new_end).then_some(s)
            })
            .collect();
        for s in overlapping {
            let existing = state.ooo_chunks.remove(&s).unwrap();
            let e = s + existing.len();
            if s < new_start {
                let mut merged = existing[..new_start - s].to_vec();
                merged.extend_from_slice(&new_data);
                if e > new_end {
                    merged.extend_from_slice(&existing[new_end - s..]);
                    new_end = e;
                }
                new_start = s;
                new_data = merged;
            } else if e > new_end {
                new_data.extend_from_slice(&existing[new_end - s..]);
                new_end = e;
            }
        }
        state.ooo_chunks.insert(new_start, new_data);
        state.last_ooo_rel = Some(new_start);
    }

    #[cfg(feature = "packet-memory")]
    fn merge_range(ranges: &mut Vec<(usize, usize)>, mut start: usize, mut end: usize) {
        let mut merged = Vec::with_capacity(ranges.len() + 1);
        let mut inserted = false;
        for &(s, e) in ranges.iter() {
            if e < start {
                merged.push((s, e));
            } else if end < s {
                if !inserted {
                    merged.push((start, end));
                    inserted = true;
                }
                merged.push((s, e));
            } else {
                start = start.min(s);
                end = end.max(e);
            }
        }
        if !inserted {
            merged.push((start, end));
        }
        *ranges = merged;
    }

    fn drain_contiguous_ooo(
        state: &mut ReceiveState,
        capacity: usize,
        initial_adv: usize,
    ) -> usize {
        state.last_ooo_rel = None;
        let mut total_adv = initial_adv;
        #[cfg(feature = "packet-memory")]
        if state.native.is_some() {
            let mut idx = 0;
            while idx < state.ooo_ranges.len() {
                let (s, e) = state.ooo_ranges[idx];
                if s <= total_adv {
                    total_adv = total_adv.max(e);
                    idx += 1;
                } else {
                    break;
                }
            }
            if idx > 0 {
                state.ooo_ranges.drain(..idx);
            }
            let extra = total_adv - initial_adv;
            if extra > 0 {
                state.write_at = (state.write_at + extra) % capacity;
                state.buffered += extra;
            }
            for (s, e) in &mut state.ooo_ranges {
                *s -= total_adv;
                *e -= total_adv;
            }
            return total_adv;
        }
        let _ = capacity;

        while let Some((&s, _)) = state.ooo_chunks.first_key_value() {
            if s > total_adv {
                break;
            }
            let chunk = state.ooo_chunks.remove(&s).unwrap();
            let e = s + chunk.len();
            if e > total_adv {
                let tail = &chunk[total_adv - s..];
                state.buffered += tail.len();
                state.chunks.push_back(tail.to_vec());
                total_adv = e;
            }
        }
        if !state.ooo_chunks.is_empty() {
            let shifted: BTreeMap<usize, Vec<u8>> = std::mem::take(&mut state.ooo_chunks)
                .into_iter()
                .map(|(s, v)| (s - total_adv, v))
                .collect();
            state.ooo_chunks = shifted;
        }
        total_adv
    }

    #[cfg(test)]
    pub(super) fn push(&self, payload: &[u8]) -> bool {
        let mut state = self.state.lock().expect("TCP receive buffer lock poisoned");
        if state.closed || payload.len() > self.capacity.saturating_sub(state.buffered) {
            return false;
        }
        Self::write_in_order(&mut state, self.capacity, payload);
        let waker = state.reader_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }

    pub(super) fn close(&self) {
        let mut state = self.state.lock().expect("TCP receive buffer lock poisoned");
        state.closed = true;
        state.ooo_chunks.clear();
        state.ooo_fin_offset = None;
        state.last_ooo_rel = None;
        #[cfg(feature = "packet-memory")]
        state.ooo_ranges.clear();
        let waker = state.reader_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Collect up to `max_blocks` (capped at 4) RFC 2018 SACK `(left, right)` sequence
    /// edges for currently buffered out-of-order segments, placing the most recently
    /// triggered block first when present.
    pub(super) fn sack_blocks(&self, rcv_nxt: u32, max_blocks: usize) -> ([(u32, u32); 4], usize) {
        let mut out = [(0u32, 0u32); 4];
        let limit = max_blocks.min(4);
        if limit == 0 {
            return (out, 0);
        }
        let state = self.state.lock().expect("TCP receive buffer lock poisoned");
        let last_rel = state.last_ooo_rel;
        let mut count = 0usize;
        let mut push_block = |s: usize, e: usize| {
            if count < limit && e > s {
                out[count] = (
                    rcv_nxt.wrapping_add(s as u32),
                    rcv_nxt.wrapping_add(e as u32),
                );
                count += 1;
            }
        };

        #[cfg(feature = "packet-memory")]
        if state.native.is_some() {
            if state.ooo_ranges.is_empty() {
                return (out, 0);
            }
            let primary = last_rel.and_then(|rel| {
                state
                    .ooo_ranges
                    .iter()
                    .position(|&(s, e)| s <= rel && rel < e)
            });
            if let Some(idx) = primary {
                let (s, e) = state.ooo_ranges[idx];
                push_block(s, e);
            }
            for (idx, &(s, e)) in state.ooo_ranges.iter().enumerate() {
                if Some(idx) != primary {
                    push_block(s, e);
                }
            }
            return (out, count);
        }

        if state.ooo_chunks.is_empty() {
            return (out, 0);
        }
        let primary_key = last_rel.and_then(|rel| {
            state
                .ooo_chunks
                .iter()
                .find(|(&s, buf)| s <= rel && rel < s + buf.len())
                .map(|(&s, _)| s)
        });
        if let Some(key) = primary_key {
            if let Some(buf) = state.ooo_chunks.get(&key) {
                push_block(key, key + buf.len());
            }
        }
        for (&s, buf) in &state.ooo_chunks {
            if Some(s) != primary_key {
                push_block(s, s + buf.len());
            }
        }
        (out, count)
    }

    /// Unscaled receive window for SYN / SYN-ACK headers (RFC 7323 §2.2).
    pub(super) fn syn_window(&self) -> u16 {
        let state = self.state.lock().expect("TCP receive buffer lock poisoned");
        self.capacity
            .saturating_sub(state.buffered)
            .min(u16::MAX as usize) as u16
    }

    /// Scaled receive window advertised in post-handshake TCP headers.
    pub(super) fn window(&self) -> u16 {
        let state = self.state.lock().expect("TCP receive buffer lock poisoned");
        (self.capacity.saturating_sub(state.buffered) >> self.rcv_wscale).min(u16::MAX as usize)
            as u16
    }

    /// Unscaled receive window in bytes for sequence validation.
    pub(super) fn window_bytes(&self) -> u32 {
        let state = self.state.lock().expect("TCP receive buffer lock poisoned");
        self.capacity
            .saturating_sub(state.buffered)
            .min(u32::MAX as usize) as u32
    }

    /// Report the first rejection and at most one per 30 seconds until reads
    /// resume. Keep connection identity at the caller; no payload is logged.
    pub(super) fn rejection_report(&self, now: Instant) -> Option<ReceiveRejection> {
        let mut state = self.state.lock().expect("TCP receive buffer lock poisoned");
        if state
            .last_rejection_report
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(30))
        {
            state.suppressed_rejections = state.suppressed_rejections.saturating_add(1);
            return None;
        }
        state.last_rejection_report = Some(now);
        let suppressed = std::mem::take(&mut state.suppressed_rejections);
        Some(ReceiveRejection {
            buffered: state.buffered,
            available: self.capacity.saturating_sub(state.buffered),
            closed: state.closed,
            suppressed,
        })
    }

    /// Report a reopened zero window or accumulated release of at least one
    /// segment (bounded by half the buffer). A tiny first read must not leave
    /// the peer waiting for probes after later reads free substantial capacity.
    pub(super) fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        segment_size: u16,
    ) -> (Poll<()>, bool) {
        let mut state = self.state.lock().expect("TCP receive buffer lock poisoned");
        let window_before = self.capacity.saturating_sub(state.buffered) >> self.rcv_wscale;
        let target = buf.remaining();
        let mut copied = 0;

        #[cfg(feature = "packet-memory")]
        if let Some(storage) = &state.native {
            let count = state.buffered.min(target);
            let start = state.read_at;
            let first = count.min(self.capacity - start);
            buf.put_slice(&storage.as_bytes()[start..start + first]);
            buf.put_slice(&storage.as_bytes()[..count - first]);
            state.read_at = (start + count) % self.capacity;
            state.buffered -= count;
            copied = count;
        }
        #[cfg(feature = "packet-memory")]
        let library = state.native.is_none();
        #[cfg(not(feature = "packet-memory"))]
        let library = true;
        if library {
            while copied < target {
                let Some(front) = state.chunks.pop_front() else {
                    break;
                };
                let available = &front[state.front_offset..];
                let count = available.len().min(target - copied);
                buf.put_slice(&available[..count]);
                copied += count;
                state.buffered -= count;

                if count < available.len() {
                    state.front_offset += count;
                    state.chunks.push_front(front);
                    break;
                }
                state.front_offset = 0;
            }
        }

        let window_after = self.capacity.saturating_sub(state.buffered) >> self.rcv_wscale;
        state.released_since_update = state.released_since_update.saturating_add(copied);
        let threshold = usize::from(segment_size.max(1)).min((self.capacity / 2).max(1));
        let update_window = copied > 0
            && ((window_before == 0 && window_after > 0)
                || state.released_since_update >= threshold);
        if update_window {
            state.released_since_update = 0;
        }
        if copied > 0 {
            state.last_rejection_report = None;
            state.suppressed_rejections = 0;
        }
        if copied > 0 || state.closed {
            return (Poll::Ready(()), update_window);
        }

        state.reader_waker = Some(cx.waker().clone());
        (Poll::Pending, false)
    }
}

#[cfg(test)]
#[path = "../../tests/tcp/receive_buffer.rs"]
mod tests;

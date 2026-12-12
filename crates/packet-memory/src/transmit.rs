//! Concrete queued transmit memory in the same Kernel root, independent from
//! the original read promise needed to complete an in-progress handshake.
use super::*;
use zero_traits::PacketBuffer;
mod envelope;
pub use envelope::PacketTransmitEnvelope;
pub struct PacketTransmitCredit {
    pub(super) credit: credit::Credit,
    header: PacketMetadataCredit,
}
/// Keep a maximum-size native packet's control admission available.
/// This is carved out of the existing TX ceiling, not an additional pool.
/// Tiny explicit budgets retain their exact historical capacity.
pub(super) fn outbound_limit(limit: PacketMemoryLimit) -> PacketMemoryLimit {
    if limit.frames < 16 || limit.bytes < 128 * 1024 {
        return limit;
    }
    PacketMemoryLimit {
        frames: limit.frames - 2,
        bytes: limit.bytes - 64 * 1024,
    }
}

impl PacketReturnTotals {
    pub fn transmit(&self) -> PacketMemorySnapshot {
        self.state().transmit
    }
    pub fn install_transmit(&self, frames: usize, bytes: usize) -> Result<(), PacketMemoryError> {
        self.install_lane(Lane::Transmit, PacketMemoryLimit { frames, bytes })
    }
    /// Actual codec control-output workspace, before this driver's native IO.
    /// This memory promise grants no native IO or Scope/close evidence.
    pub fn transmit_workspace(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<NativeReadGrant, PacketMemoryError> {
        if bytes == 0 {
            return Err(PacketMemoryError::Capacity);
        }
        // The original control's reusable envelope is paid before native IO.
        // Reusing its already admitted workspace can never need a new header
        // allocation during a full-root handshake/ACK operation.
        let read_metadata = self.reserve_driver_metadata(read::header::slot_layout()?)?;
        let anchor = PacketMemoryLimit { frames: 1, bytes };
        let envelope = self.reserve_envelope_with_anchor(0, 0, anchor, false)?;
        let credit = credit::Credit {
            root: self.clone(),
            lane: Lane::Transmit,
            frames: 1,
            bytes,
        };
        Ok(NativeReadGrant::from_prepaid_credit(
            credit,
            Some(envelope),
            read_metadata,
        ))
    }
    pub fn reserve_transmit(
        self: &Arc<Self>,
        lengths: &[usize],
    ) -> Result<Vec<PacketTransmitCredit>, PacketMemoryError> {
        let layout = NativePacketCredit::header_layout();
        let mut metadata = self.metadata.reserve_tx(
            layout.repeated(lengths.len())?,
            std::task::Waker::from(self.clone()),
        )?;
        self.reserve(Lane::Transmit, lengths).map(|credits| {
            credits
                .into_iter()
                .map(|credit| PacketTransmitCredit {
                    credit,
                    header: metadata
                        .split(layout)
                        .expect("same prepaid concrete output header"),
                })
                .collect()
        })
    }

    /// A pending original's whole transform responsibility is paid atomically.
    /// The envelope is not another allocator root or pool. Later actual
    /// fragmentation/PMTU changes only split this exact existing reservation.
    pub fn reserve_transmit_envelope(
        self: &Arc<Self>,
        frames: usize,
        bytes: usize,
    ) -> Result<PacketTransmitEnvelope, PacketMemoryError> {
        self.reserve_envelope_with_anchor(
            frames,
            bytes,
            PacketMemoryLimit {
                frames: 0,
                bytes: 0,
            },
            true,
        )
    }
    fn reserve_envelope_with_anchor(
        self: &Arc<Self>,
        frames: usize,
        bytes: usize,
        anchor: PacketMemoryLimit,
        preserve_rx_headroom: bool,
    ) -> Result<PacketTransmitEnvelope, PacketMemoryError> {
        let total_frames = frames
            .checked_add(anchor.frames)
            .ok_or(PacketMemoryError::Overflow)?;
        let total_bytes = bytes
            .checked_add(anchor.bytes)
            .ok_or(PacketMemoryError::Overflow)?;
        let layout = PacketTransmitEnvelope::layout(frames.max(anchor.frames))?;
        let mut state = self.state();
        let limit = if preserve_rx_headroom {
            outbound_limit(state.transmit.limit)
        } else {
            state.transmit.limit
        };
        if total_frames > limit.frames || total_bytes > limit.bytes {
            return Err(PacketMemoryError::Capacity);
        }
        if state.paused || state.metadata_pauses != 0 {
            return Err(PacketMemoryError::Paused);
        }
        if total_frames > limit.frames.saturating_sub(state.transmit.occupied.frames)
            || total_bytes > limit.bytes.saturating_sub(state.transmit.occupied.bytes)
        {
            return Err(PacketMemoryError::Busy);
        }
        // Actual Arc<Mutex<Reservation>> and its private credit-attachment Arc
        // are reserved before any TX counter/security state or allocation.
        let wake = std::task::Waker::from(self.clone());
        let metadata = if preserve_rx_headroom {
            self.metadata.reserve_tx(layout, wake)?
        } else {
            self.metadata.reserve(layout, wake)?
        };
        state.transmit.occupied.frames += total_frames;
        state.transmit.occupied.bytes += total_bytes;
        state.transmit.observe_transmit();
        drop(state);
        Ok(PacketTransmitEnvelope::with_anchor(
            credit::Credit {
                root: self.clone(),
                lane: Lane::Transmit,
                frames,
                bytes,
            },
            anchor,
            metadata,
            anchor.frames != 0,
        ))
    }
    /// Actual Host producer: reserve original+all derived responsibility before
    /// building the original's payload. All child claims use the same envelope.
    pub fn transmit_packet(
        self: &Arc<Self>,
        original: usize,
        derived_frames: usize,
        derived_bytes: usize,
    ) -> Result<PacketBuffer, PacketMemoryError> {
        let frames = derived_frames
            .checked_add(1)
            .ok_or(PacketMemoryError::Overflow)?;
        let bytes = original
            .checked_add(derived_bytes)
            .ok_or(PacketMemoryError::Overflow)?;
        let envelope = self.reserve_transmit_envelope(frames, bytes)?;
        let mut buffers = envelope.allocate_owned(&[original])?;
        Ok(buffers.pop().expect("same admitted original"))
    }
}
impl PacketTransmitCredit {
    pub fn capacity(&self) -> usize {
        self.credit.bytes
    }
    pub fn allocate(self) -> PacketBuffer {
        let length = self.credit.bytes;
        let mut original = NativePacketCredit::new(self.credit, None);
        original.header = Some(credit::PacketHeader::Owned(self.header));
        let storage = read::NativeReadBuffer::from_credit(original);
        storage
            .into_packet(length)
            .unwrap_or_else(|_| unreachable!("same admitted transmit allocation"))
    }
}
impl NativePacketCredit {
    /// No byte/credit changes on error. Move this exact original allocation and
    /// prepay its whole pending transformation in one root-lock transaction.
    /// Replenish the original read promise before releasing any waiter.
    pub fn begin_transmit(&mut self, frames: usize, bytes: usize) -> Result<(), PacketMemoryError> {
        if let Some(envelope) = &self.envelope {
            return envelope.prepare(frames, bytes);
        }
        if let Some(envelope) = &self.reserved_envelope {
            envelope.prepare(frames, bytes)?;
            self.envelope = self.reserved_envelope.take();
            return Ok(());
        }
        let credit = self.credit.as_mut().expect("same owned packet credit");
        let was_native = matches!(credit.lane, Lane::Native);
        if !was_native && !matches!(credit.lane, Lane::Transmit) {
            return Err(PacketMemoryError::Capacity);
        }
        let required_bytes = bytes
            .checked_add(credit.bytes)
            .ok_or(PacketMemoryError::Overflow)?;
        let required_frames = frames.checked_add(1).ok_or(PacketMemoryError::Overflow)?;
        let recycled = if was_native {
            self.recycle.as_ref().and_then(PacketMetadataWeak::upgrade)
        } else {
            None
        };
        let _notifications = credit.root.defer_notifications();
        // Both concrete Root wakers are prepared before any slot/root locks.
        let reserve_wake = std::task::Waker::from(credit.root.clone());
        let split_wake = std::task::Waker::from(credit.root.clone());
        let mut slot = recycled.as_ref().map(|slot| {
            slot.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        if slot
            .as_ref()
            .is_some_and(|slot| slot.revoked || slot.ready.is_some())
        {
            return Err(PacketMemoryError::Stopped);
        }
        let mut state = credit.root.state();
        let limit = if was_native {
            state.transmit.limit
        } else {
            outbound_limit(state.transmit.limit)
        };
        if required_frames > limit.frames || required_bytes > limit.bytes {
            return Err(PacketMemoryError::Capacity);
        }
        if state.paused {
            return Err(PacketMemoryError::Paused);
        }
        let add_frames = frames + usize::from(was_native);
        let add_bytes = bytes + if was_native { credit.bytes } else { 0 };
        if add_frames > limit.frames.saturating_sub(state.transmit.occupied.frames)
            || add_bytes > limit.bytes.saturating_sub(state.transmit.occupied.bytes)
        {
            return Err(PacketMemoryError::Busy);
        }
        if state.metadata_pauses != 0 {
            return Err(PacketMemoryError::Paused);
        }
        let header_count = usize::from(recycled.is_some());
        let extra_layout = NativePacketCredit::header_layout().repeated(header_count)?;
        let layout = PacketTransmitEnvelope::layout(frames)?.checked_add(extra_layout)?;
        let mut metadata = if was_native {
            credit.root.metadata.reserve(layout, reserve_wake)?
        } else {
            credit.root.metadata.reserve_tx(layout, reserve_wake)?
        };
        let emptied = if let Some(slot) = slot.as_ref() {
            let extra = metadata
                .split_prepared(extra_layout, split_wake)
                .unwrap_or_else(|_| unreachable!("same prepaid next-read header"));
            Some(
                slot.header
                    .as_ref()
                    .ok_or(PacketMemoryError::Stopped)?
                    .grow(1, extra)
                    .unwrap_or_else(|_| unreachable!("same Root exact header growth")),
            )
        } else {
            None
        };
        state.transmit.occupied.frames += add_frames;
        state.transmit.occupied.bytes += add_bytes;
        state.transmit.observe_transmit();
        if was_native {
            if let Some(slot) = slot.as_mut() {
                slot.ready = Some(credit::Credit {
                    root: credit.root.clone(),
                    lane: Lane::Native,
                    frames: 1,
                    bytes: credit.bytes,
                });
            } else {
                state.native.occupied.frames -= credit.frames;
                state.native.occupied.bytes -= credit.bytes;
            }
            credit.lane = Lane::Transmit;
            self.recycle = None;
        }
        let envelope_credit = credit::Credit {
            root: credit.root.clone(),
            lane: Lane::Transmit,
            frames,
            bytes,
        };
        let anchor = PacketMemoryLimit {
            frames: credit.frames,
            bytes: credit.bytes,
        };
        drop(state);
        drop(slot);
        drop(emptied); // never drop the consumed original credit under owner locks
        self.promoted_headers += header_count;
        self.envelope = Some(PacketTransmitEnvelope::with_anchor(
            envelope_credit,
            anchor,
            metadata,
            false,
        ));
        if let Some(slot) = recycled {
            slot.notify();
        }
        credit.root.wake();
        Ok(())
    }
}
pub(super) fn derive_error(source: PacketMemoryError) -> zero_traits::PacketDeriveError {
    match source {
        PacketMemoryError::Capacity => zero_traits::PacketDeriveError::Capacity,
        PacketMemoryError::Busy => zero_traits::PacketDeriveError::Busy,
        PacketMemoryError::Overflow => zero_traits::PacketDeriveError::Overflow,
        PacketMemoryError::Paused | PacketMemoryError::Stopped => {
            zero_traits::PacketDeriveError::Revoked
        }
    }
}
#[cfg(test)]
mod tests;

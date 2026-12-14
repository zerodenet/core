//! AnyTLS v0.0.13 padding scheme parsing, per-client storage, and `writeConn` record shaping.

use crate::validation::DEFAULT_PADDING_SCHEME;
use crate::wire::{decode_string_map, encode_waste_into, FRAME_HEADER_LEN};
use rand::Rng;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

pub const CHECK_MARK: i64 = -1;

#[derive(Debug, Clone)]
pub struct PaddingFactory {
    raw_scheme: Vec<u8>,
    md5_hex: String,
    stop: u32,
    scheme: HashMap<u32, String>,
}

impl Default for PaddingFactory {
    fn default() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME.as_bytes())
            .expect("default AnyTLS padding scheme is always valid")
    }
}

impl PaddingFactory {
    /// Parses a raw LF-delimited padding scheme, mirroring `anytls-go`'s `NewPaddingFactory`.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let map = decode_string_map(raw);
        if map.is_empty() {
            return None;
        }
        let stop_str = map.get("stop")?;
        let stop = stop_str.parse::<u32>().ok()?;

        let mut scheme = HashMap::new();
        for (k, v) in map {
            if k == "stop" {
                continue;
            }
            if let Ok(pkt) = k.parse::<u32>() {
                scheme.insert(pkt, v);
            }
        }

        let md5_hex = format!("{:x}", md5::compute(raw));
        Some(Self {
            raw_scheme: raw.to_vec(),
            md5_hex,
            stop,
            scheme,
        })
    }

    pub fn raw_scheme(&self) -> &[u8] {
        &self.raw_scheme
    }

    pub fn md5_hex(&self) -> &str {
        &self.md5_hex
    }

    pub fn stop(&self) -> u32 {
        self.stop
    }

    pub fn generate_record_payload_sizes(&self, pkt: u32) -> Vec<i64> {
        let mut rng = rand::rng();
        self.generate_record_payload_sizes_with_rng(pkt, &mut rng)
    }

    pub fn generate_record_payload_sizes_with_rng<R: Rng + ?Sized>(
        &self,
        pkt: u32,
        rng: &mut R,
    ) -> Vec<i64> {
        let Some(spec) = self.scheme.get(&pkt) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in spec.split(',') {
            if item == "c" {
                out.push(CHECK_MARK);
                continue;
            }
            let Some((a_str, b_str)) = item.split_once('-') else {
                continue;
            };
            let (Ok(a), Ok(b)) = (a_str.parse::<i64>(), b_str.parse::<i64>()) else {
                continue;
            };
            let (min_val, max_val) = if a <= b { (a, b) } else { (b, a) };
            if min_val <= 0 || max_val <= 0 {
                continue;
            }
            if min_val == max_val {
                out.push(min_val);
            } else {
                // Half-open [min_val, max_val), matching Go's rand.Int(max - min) + min.
                out.push(rng.random_range(min_val..max_val));
            }
        }
        out
    }
}

/// Per-client (never global) shared padding scheme container updated live on `cmdUpdatePaddingScheme`.
#[derive(Debug, Clone)]
pub struct SharedPadding {
    inner: Arc<RwLock<Arc<PaddingFactory>>>,
}

impl Default for SharedPadding {
    fn default() -> Self {
        Self::new(PaddingFactory::default())
    }
}

impl SharedPadding {
    pub fn new(factory: PaddingFactory) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(factory))),
        }
    }

    pub fn load(&self) -> Arc<PaddingFactory> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn store(&self, factory: PaddingFactory) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(factory);
    }

    /// Parses and applies a raw scheme received via `cmdUpdatePaddingScheme`.
    pub fn update_raw(&self, raw: &[u8]) -> bool {
        let Some(factory) = PaddingFactory::parse(raw) else {
            return false;
        };
        self.store(factory);
        true
    }
}

/// Stateful packet shaper implementing `anytls-go`'s exact `writeConn` algorithm.
pub struct PaddedShaper {
    buffering: bool,
    buffer: Vec<u8>,
    send_padding: bool,
    pkt_counter: u32,
    padding: SharedPadding,
}

impl PaddedShaper {
    pub fn new(send_padding: bool, padding: SharedPadding) -> Self {
        Self {
            buffering: false,
            buffer: Vec::new(),
            send_padding,
            pkt_counter: 0,
            padding,
        }
    }

    pub fn set_buffering(&mut self, buffering: bool) {
        self.buffering = buffering;
    }

    pub fn is_buffering(&self) -> bool {
        self.buffering
    }

    pub fn pkt_counter(&self) -> u32 {
        self.pkt_counter
    }

    pub fn shape_write(&mut self, incoming: &[u8]) -> Vec<Vec<u8>> {
        let mut rng = rand::rng();
        self.shape_write_with_rng(incoming, &mut rng)
    }

    pub fn shape_write_with_rng<R: Rng + ?Sized>(
        &mut self,
        incoming: &[u8],
        rng: &mut R,
    ) -> Vec<Vec<u8>> {
        if self.buffering {
            self.buffer.extend_from_slice(incoming);
            return Vec::new();
        }

        let b = if !self.buffer.is_empty() {
            let mut combined = std::mem::take(&mut self.buffer);
            combined.extend_from_slice(incoming);
            combined
        } else {
            incoming.to_vec()
        };

        if !self.send_padding {
            return vec![b];
        }

        self.pkt_counter = self.pkt_counter.saturating_add(1);
        let pkt = self.pkt_counter;
        let padding_f = self.padding.load();
        if pkt >= padding_f.stop() {
            self.send_padding = false;
            return vec![b];
        }

        let pkt_sizes = padding_f.generate_record_payload_sizes_with_rng(pkt, rng);
        shape_bytes_with_sizes(&b, &pkt_sizes)
    }
}

/// Pure shaping function for a single `writeConn` invocation given generated record sizes.
pub fn shape_bytes_with_sizes(b: &[u8], pkt_sizes: &[i64]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    let mut offset = 0usize;

    for &l in pkt_sizes {
        let remain = b.len() - offset;
        if l == CHECK_MARK {
            if remain == 0 {
                break;
            }
            continue;
        }
        if l <= 0 {
            continue;
        }
        let l_usize = l as usize;
        if remain > l_usize {
            // Strictly greater: split raw bytes across record boundary.
            records.push(b[offset..offset + l_usize].to_vec());
            offset += l_usize;
        } else if remain > 0 {
            // 0 < remain <= l: pad with cmdWaste only if padding_len = l - remain - 7 > 0.
            let padding_len = l - (remain as i64) - (FRAME_HEADER_LEN as i64);
            if padding_len > 0 {
                let pad = (padding_len as usize).min(u16::MAX as usize) as u16;
                let mut rec = Vec::with_capacity(remain + FRAME_HEADER_LEN + usize::from(pad));
                rec.extend_from_slice(&b[offset..]);
                encode_waste_into(&mut rec, pad);
                records.push(rec);
            } else {
                records.push(b[offset..].to_vec());
            }
            offset = b.len();
        } else {
            // remain == 0: pure cmdWaste record of total size 7 + l bytes.
            let pad = l_usize.min(u16::MAX as usize) as u16;
            let mut rec = Vec::with_capacity(FRAME_HEADER_LEN + usize::from(pad));
            encode_waste_into(&mut rec, pad);
            records.push(rec);
        }
    }

    if offset < b.len() {
        records.push(b[offset..].to_vec());
    }
    records
}

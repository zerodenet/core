//! RFC 6479 sliding anti-replay window for WireGuard transport data counters.
const WORD_BITS: usize = 64;
const RING_WORDS: usize = 32; // 2048-bit replay window
const WINDOW_SIZE: u64 = (WORD_BITS * RING_WORDS) as u64;
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

pub(crate) struct ReplayWindow {
    last: u64,
    bitmap: [u64; RING_WORDS],
}

impl ReplayWindow {
    pub(crate) fn new() -> Self {
        Self {
            last: 0,
            bitmap: [0u64; RING_WORDS],
        }
    }

    /// Pure admission check without mutating replay state.
    pub(crate) fn check_only(&self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if counter > self.last {
            return true;
        }
        let diff = self.last - counter;
        if diff >= WINDOW_SIZE {
            return false;
        }
        let word_idx = ((counter / WORD_BITS as u64) as usize) % RING_WORDS;
        let bit = 1u64 << (counter % WORD_BITS as u64);
        (self.bitmap[word_idx] & bit) == 0
    }

    /// Validate and atomically commit `counter` into the sliding window.
    pub(crate) fn update(&mut self, counter: u64) -> bool {
        if !self.check_only(counter) {
            return false;
        }
        if counter > self.last {
            let current_word = (self.last / WORD_BITS as u64) as usize;
            let new_word = (counter / WORD_BITS as u64) as usize;
            let diff = new_word.saturating_sub(current_word);
            if diff >= RING_WORDS {
                self.bitmap.fill(0);
            } else {
                for step in 1..=diff {
                    self.bitmap[(current_word + step) % RING_WORDS] = 0;
                }
            }
            self.last = counter;
        }
        let word_idx = ((counter / WORD_BITS as u64) as usize) % RING_WORDS;
        let bit = 1u64 << (counter % WORD_BITS as u64);
        self.bitmap[word_idx] |= bit;
        true
    }
}

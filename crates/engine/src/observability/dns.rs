//! Bounded in-memory ring buffer of recent DNS query completions.
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use zero_api::{DnsQueryFilter, DnsQueryRecord};

const DEFAULT_CAPACITY: usize = 256;
const MAX_ANSWERS: usize = 8;

#[derive(Debug)]
pub(crate) struct DnsQueryHistory {
    next_id: AtomicU64,
    capacity: usize,
    entries: Mutex<VecDeque<DnsQueryRecord>>,
}

impl Default for DnsQueryHistory {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

impl DnsQueryHistory {
    pub(crate) fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            capacity,
            entries: Mutex::new(VecDeque::with_capacity(capacity.min(64))),
        }
    }

    pub(crate) fn push(&self, mut record: DnsQueryRecord) -> DnsQueryRecord {
        if record.query_id == 0 {
            record.query_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }
        if record.answers.len() > MAX_ANSWERS {
            record.answers.truncate(MAX_ANSWERS);
        }
        if self.capacity > 0 {
            let mut entries = self
                .entries
                .lock()
                .expect("dns query history lock poisoned");
            if entries.len() >= self.capacity {
                entries.pop_front();
            }
            entries.push_back(record.clone());
        }
        record
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, VecDeque<DnsQueryRecord>> {
        self.entries
            .lock()
            .expect("dns query history lock poisoned")
    }

    pub(crate) fn query(&self, filter: &DnsQueryFilter) -> Vec<DnsQueryRecord> {
        let entries = self.lock();
        filtered_iter(&entries, filter).cloned().collect()
    }
}

pub(crate) fn filtered_iter<'a>(
    entries: &'a VecDeque<DnsQueryRecord>,
    filter: &'a DnsQueryFilter,
) -> impl Iterator<Item = &'a DnsQueryRecord> {
    let limit = filter.limit.unwrap_or(usize::MAX);
    let qname_filter = filter
        .qname
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let mut folded_needle = None;
    let mut scratch = String::new();
    entries
        .iter()
        .rev()
        .filter(move |record| {
            if let Some(outcome) = filter.outcome {
                if record.outcome != outcome {
                    return false;
                }
            }
            if let Some(needle) = qname_filter {
                if record.qname.len() < needle.len() {
                    return false;
                }
                let needle = folded_needle.get_or_insert_with(|| needle.to_ascii_lowercase());
                // Keep str::contains' search strategy and reuse storage across records.
                scratch.clear();
                scratch.push_str(&record.qname);
                scratch.make_ascii_lowercase();
                return scratch.contains(needle.as_str());
            }
            true
        })
        .take(limit)
}

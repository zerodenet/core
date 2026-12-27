//! One finite book per owner generation. Neither a reusable position nor a
//! notification is proof of return. Only the same Transfer can free its row.
use super::*;
use std::sync::{atomic::Ordering, Weak};
use zero_platform_tokio::controlled_carrier::CarrierRetirementObserver;

#[derive(Clone, Default)]
pub(super) struct Transfers(Arc<Mutex<Book>>);
#[derive(Default)]
pub(super) struct Ticket {
    book: Weak<Mutex<Book>>,
    index: usize,
}
#[derive(Default)]
pub(super) struct Book {
    rows: Vec<Option<Row>>,
    free: Vec<usize>,
    // Dense subset, never a history of notifications. At most one entry per
    // closing transfer, even across concurrent and reentrant close attempts.
    closing: Vec<usize>,
    cursor: usize,
    counts: [usize; 4],
    stopped: bool,
}
struct Row {
    transfer: Arc<Transfer>,
    phase: Phase,
    closing: Option<usize>,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Opening,
    Published,
    Closing,
    AwaitingAck,
}

impl Transfers {
    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, Book> {
        #[cfg(test)]
        let start = std::time::Instant::now();
        let guard = self.0.lock().unwrap();
        #[cfg(test)]
        zero_platform_tokio::controlled_carrier::measurement::locked(start);
        guard
    }

    pub(super) fn ticket(&self, book: &Book) -> Ticket {
        Ticket {
            book: Arc::downgrade(&self.0),
            index: book.free.last().copied().unwrap_or(book.rows.len()),
        }
    }

    // The Host already drives cancelled native originals, including actual
    // Scope ACKs. A library may have no Host poller, and the final ACK may
    // race a dial. Only at capacity, try one notified row without waiting.
    pub(super) fn check_capacity(&self, limit: usize, inline: bool) -> Result<(), ChannelError> {
        let transfer = {
            let mut book = self.lock();
            if book.stopped || book.len() < limit || book.closing.is_empty() {
                return book.check(limit);
            }
            let pos = book.cursor % book.closing.len();
            book.cursor = pos + 1;
            book.rows[book.closing[pos]]
                .as_ref()
                .unwrap()
                .transfer
                .clone()
        };
        #[cfg(test)]
        let start = std::time::Instant::now();
        if transfer.adoption.is_retired() {
            transfer.refresh();
        } else if inline && transfer.adoption.retained_preparation_job().is_none() {
            // Only the explicit, taskless library lacks a Host supervisor.
            // Hosted dials never run someone else's native close operation.
            transfer.try_close()?;
        }
        #[cfg(test)]
        zero_platform_tokio::controlled_carrier::measurement::record(|s| {
            s.cleanup_ns += start.elapsed().as_nanos() as u64;
        });
        self.lock().check(limit)
    }
}

impl Book {
    #[cfg(test)]
    pub(super) fn counts(&self) -> [usize; 4] {
        self.counts
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len() - self.free.len()
    }

    pub(super) fn check(&self, limit: usize) -> Result<(), ChannelError> {
        if self.stopped {
            return Err(crate::component::instance::invalid(
                Reason::Revoked,
                "stateless carrier owner stopped",
            ));
        }
        if self.len() >= limit {
            let [opening, active_published, closing_native, awaiting_caller_ack] = self.counts;
            return Err(crate::component::instance::invalid(
                Reason::Capacity,
                format!(
                    "actual taskless original or caller ACK still occupies capacity (limit={}, in_use={}, active_published={}, opening={}, closing_native={}, awaiting_caller_ack={})",
                    limit, self.len(), active_published, opening, closing_native, awaiting_caller_ack,
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn insert(&mut self, transfer: Arc<Transfer>) {
        let row = Some(Row {
            transfer,
            phase: Phase::Opening,
            closing: None,
        });
        if let Some(index) = self.free.pop() {
            self.rows[index] = row;
        } else {
            self.rows.push(row);
        }
        self.counts[Phase::Opening as usize] += 1;
    }

    fn update(&mut self, transfer: &Transfer, phase: Phase, complete: bool) -> Option<Row> {
        let index = transfer.ticket.index;
        let row = self.rows.get_mut(index)?.as_mut()?;
        if !std::ptr::eq(Arc::as_ptr(&row.transfer), transfer) {
            return None;
        }
        // A delayed observation cannot move an original back to an older phase.
        if !complete && phase <= row.phase {
            return None;
        }
        self.counts[row.phase as usize] -= 1;
        if !complete {
            self.counts[phase as usize] += 1;
            row.phase = phase;
            if phase >= Phase::Closing && row.closing.is_none() {
                row.closing = Some(self.closing.len());
                self.closing.push(index);
            }
            return None;
        }
        if let Some(pos) = row.closing {
            self.closing.swap_remove(pos);
            if let Some(&moved) = self.closing.get(pos) {
                self.rows[moved].as_mut().unwrap().closing = Some(pos);
            }
        }
        self.free.push(index);
        self.rows[index].take()
    }

    pub(super) fn stop(&mut self) -> Vec<Arc<Transfer>> {
        self.stopped = true;
        self.snapshot()
    }

    pub(super) fn snapshot(&self) -> Vec<Arc<Transfer>> {
        #[cfg(test)]
        zero_platform_tokio::controlled_carrier::measurement::record(|s| {
            s.transfer_rows += self.len()
        });
        self.rows
            .iter()
            .flatten()
            .map(|row| row.transfer.clone())
            .collect()
    }
}

impl CarrierRetirementObserver for Transfer {
    fn retirement_changed(&self) {
        self.refresh();
    }
}
impl Transfer {
    pub(super) fn refresh(&self) {
        let Some(book) = self.ticket.book.upgrade() else {
            return;
        };
        if self.opening.load(Ordering::Acquire) {
            return;
        }
        let phase = if self.adoption.closed().is_some() {
            Phase::AwaitingAck
        } else if !self.published.load(Ordering::Acquire) || self.stop.is_cancelled() {
            Phase::Closing
        } else {
            Phase::Published
        };
        // Never call foreign controls, observers or destructors under the
        // table lock. Removal is stronger than native-only close or user join.
        let complete = self.adoption.is_retired()
            && self.finished()
            && self.cleanup.lock().unwrap().fault_received();
        let removed = book.lock().unwrap().update(self, phase, complete);
        drop(removed);
    }
}

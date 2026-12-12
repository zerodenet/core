use super::*;
impl AcceptedTaskFailures {
    pub(super) fn reap_settled_inner(&self, reclaim_all_handed_off: bool) {
        self.reap_successes();
        self.reap_handed_off_failures(reclaim_all_handed_off);
        self.trim_idle_liabilities();
    }

    pub(super) fn reap_successes(&self) {
        let count = self.0.rows.lock().unwrap().values.len();
        for index in 0..count {
            let taken = {
                let mut rows = self.0.rows.lock().unwrap();
                let Some(row) = rows.values.get_mut(index) else {
                    continue;
                };
                if row.reserved || row.failure.is_some() || row.success.is_none() {
                    continue;
                }
                let Some(witness) = row.witness.take() else {
                    continue;
                };
                let joined = row.success.take().unwrap();
                row.reserved = true; // no concurrent reuse during off-lock drop
                (row.serial, witness, joined)
            };
            let (serial, witness, joined) = taken;
            let result = TaskJoinWitness::try_retire_success_headers(witness, joined);
            let retired = result.is_ok();
            {
                let mut rows = self.0.rows.lock().unwrap();
                let row = rows
                    .values
                    .get_mut(index)
                    .expect("same original success row");
                assert_eq!(row.serial, serial);
                if let Err((witness, joined)) = result {
                    row.witness = Some(witness);
                    row.success = Some(joined);
                }
                row.reserved = false;
            }
            if retired {
                self.0.changed.notify_waiters();
            }
        }
    }

    fn reap_handed_off_failures(&self, reclaim_all_handed_off: bool) {
        let target_retained = if reclaim_all_handed_off {
            0
        } else {
            let Some(limit) = self.retained_failure_limit() else {
                return;
            };
            let snap = self.0.memory.snapshot();
            let high_pressure = (snap.limit.allocations() > 0
                && snap.occupied.allocations().saturating_mul(2) >= snap.limit.allocations())
                || (snap.limit.bytes() > 0
                    && snap.occupied.bytes().saturating_mul(2) >= snap.limit.bytes());
            if high_pressure {
                0
            } else {
                limit
            }
        };
        let mut min_serial = 0u64;
        loop {
            let taken = {
                let mut rows = self.0.rows.lock().unwrap();
                let retained = rows
                    .values
                    .iter()
                    .filter(|row| row.failure.is_some())
                    .count();
                if retained <= target_retained {
                    break;
                }
                let candidate = rows
                    .values
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| {
                        row.handed_off
                            && row.failure.is_some()
                            && row.witness.is_some()
                            && row.serial > min_serial
                    })
                    .min_by_key(|(_, row)| row.serial)
                    .map(|(index, row)| (index, row.serial));
                let Some((index, serial)) = candidate else {
                    break;
                };
                min_serial = serial;
                let row = &mut rows.values[index];
                let witness = row.witness.take().unwrap();
                let joined = row.failure.take().unwrap();
                // Keep `row.reserved = true` while retiring headers off-lock so
                // no concurrent `reserve()` can steal this cell mid-retirement.
                row.reserved = true;
                (index, serial, witness, joined)
            };
            let (index, serial, witness, joined) = taken;
            let result = TaskJoinWitness::try_retire_handed_off_failure_headers(witness, joined);
            let retired = result.is_ok();
            {
                let mut rows = self.0.rows.lock().unwrap();
                let row = rows
                    .values
                    .get_mut(index)
                    .expect("same original failure row");
                assert_eq!(row.serial, serial);
                match result {
                    Ok(()) => {
                        row.reserved = false;
                        row.handed_off = false;
                        rows.total_reclaimed_failures =
                            rows.total_reclaimed_failures.saturating_add(1);
                    }
                    Err((witness, joined)) => {
                        row.witness = Some(witness);
                        row.failure = Some(joined);
                    }
                }
            }
            if retired {
                self.0.changed.notify_waiters();
            }
        }
    }

    /// Keep at most one warm idle `HeaderLiability` cached for zero-allocation
    /// steady-state reuse; return excess burst liabilities to the global book
    /// off-lock so other listeners waiting on global capacity wake immediately.
    fn trim_idle_liabilities(&self) {
        let mut trimmed_any = false;
        loop {
            let excess = {
                let mut rows = self.0.rows.lock().unwrap();
                let mut kept_warm = false;
                let mut found = None;
                for row in rows.values.iter_mut() {
                    if row.reserved || row.failure.is_some() || row.success.is_some() {
                        continue;
                    }
                    let is_unique = row
                        .liability
                        .as_mut()
                        .is_some_and(|actual| PacketMetadataArc::get_mut(actual).is_some());
                    if !is_unique {
                        continue;
                    }
                    if !kept_warm {
                        kept_warm = true;
                    } else {
                        found = row.liability.take();
                        break;
                    }
                }
                found
            };
            let Some(excess) = excess else {
                break;
            };
            drop(excess);
            trimmed_any = true;
        }
        if trimmed_any {
            self.0.changed.notify_waiters();
        }
    }
}

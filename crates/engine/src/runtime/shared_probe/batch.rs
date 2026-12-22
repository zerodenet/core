use super::*;
impl Batch<'_> {
    /// Reuse only a fresh, matching comparison baseline. Probe each missing
    /// current exit once even if many groups need it.
    pub fn include_missing_current(&self, paths: &mut Vec<Path>) {
        let snapshot = self.snapshot;
        let plan = snapshot.plan();
        let mut seen = paths.iter().map(|p| p.target).collect::<HashSet<_>>();
        let mut needed = Vec::new();
        let book = snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        for &id in plan.urltest_groups() {
            let group = plan.target(id).unwrap().as_urltest().unwrap();
            if group.url() != self.url.as_ref()
                || !group.members().iter().any(|&m| {
                    snapshot
                        .probe_path(m)
                        .is_some_and(|p| seen.contains(&p.target))
                })
            {
                continue;
            }
            let Some(path) = snapshot
                .urltest_selected_target(id)
                .and_then(|m| snapshot.probe_path(m))
            else {
                continue;
            };
            if seen.contains(&path.target)
                || !self.engine.urltest_member_available(snapshot, path.target)
            {
                continue;
            }
            let sample = book
                .rows
                .get(&(path.target, self.url.clone(), path.nested.clone()))
                .and_then(|r| r.valid.as_ref());
            if sample.is_none_or(|s| {
                now().saturating_sub(s.completed_at_unix_ms) >= group.interval().as_millis() as u64
            }) {
                needed.push(path);
            }
        }
        drop(book);
        needed.retain(|p| seen.insert(p.target));
        needed.truncate(1024usize.saturating_sub(paths.len()));
        paths.splice(..0, needed);
        let mut book = snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        if let Some(task) = book.tasks.iter_mut().find(|t| t.ticket == self.ticket) {
            task.total = paths.len();
        }
    }

    pub fn count_reused(&self, count: usize) {
        let mut book = self
            .snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        if let Some(task) = book.tasks.iter_mut().find(|t| t.ticket == self.ticket) {
            task.completed += count;
        }
    }

    pub fn cached(&self, target: TargetId, age: std::time::Duration) -> Option<u64> {
        let book = self
            .snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        if book.network != self.network
            || !self.engine.urltest_member_available(self.snapshot, target)
        {
            return None;
        }
        let path = self.snapshot.probe_path(target)?;
        let sample = book
            .rows
            .get(&(target, self.url.clone(), path.nested))?
            .valid
            .as_ref()?;
        (now().checked_sub(sample.completed_at_unix_ms)? < age.as_millis() as u64)
            .then_some(sample.latency_ms?)
    }

    pub fn record(
        &mut self,
        path: &Path,
        invocation: Invocation,
        completed: u64,
        result: Outcome,
    ) -> bool {
        let current = self
            .engine
            .runtime_snapshot
            .read()
            .expect("runtime snapshot");
        if !Arc::ptr_eq(current.config(), self.snapshot.config())
            || path.bindings.iter().any(|b| b.check_current().is_err())
        {
            return false;
        }
        let mut book = self
            .snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        if book.network != self.network {
            return false;
        }
        let key = (path.target, self.url.clone(), path.nested.clone());
        let (latency_ms, outcome, error_code, detail) = match result {
            Outcome::Success(ms) => (Some(ms), "success", None, None),
            Outcome::Failure(code, error) => (None, "failed", Some(code), Some(error)),
            Outcome::Inconclusive(code, error) => (
                None,
                "inconclusive",
                Some(code),
                Some(format!("inconclusive: {error}")),
            ),
        };
        let Some(task) = book.tasks.iter_mut().find(|t| t.ticket == self.ticket) else {
            return false;
        };
        task.completed += 1;
        task.failed += usize::from(latency_ms.is_none());
        let source = task.source;
        self.engine
            .probe_event(event_type::PROBE_PROGRESS, json!(task));
        if let Some(last) = book.rows.get(&key).and_then(|r| r.history.back()) {
            if last.order >= invocation.0 {
                if last.order == invocation.0 {
                    self.touched.insert(key, last.clone());
                }
                return true;
            }
        }
        if book.rows.len() >= MAX_KEYS && !book.rows.contains_key(&key) {
            if let Some(old) = book
                .rows
                .iter()
                .min_by_key(|(_, r)| r.history.back().map(|s| s.version))
                .map(|(k, _)| k.clone())
            {
                book.rows.remove(&old);
            }
        }
        book.version = next();
        let sample = Sample {
            version: book.version,
            order: invocation.0,
            operation_id: self.id.clone(),
            source,
            completed_at_unix_ms: completed,
            latency_ms,
            outcome,
            error_code,
            detail: detail.map(|s| s.chars().take(512).collect()),
        };
        let row = book.rows.entry(key.clone()).or_default();
        if row.history.len() == WINDOW {
            row.history.pop_front();
        }
        if latency_ms.is_some() {
            row.success = Some(sample.clone());
        }
        let payload = json!({
            "target_tag":self.snapshot.plan().target(path.target).unwrap().tag(),
            "network_generation":self.network,
            "sample":sample
        });
        self.engine.probe_event(event_type::PROBE_CHANGED, payload);
        row.history.push_back(sample.clone());
        self.touched.insert(key, sample);
        true
    }

    pub fn discard(mut self) {
        self.done = true;
        self.touched.clear();
        self.settle("superseded", None);
    }

    pub fn finish(mut self, status: &'static str, explicit: Option<TargetId>) -> Option<Value> {
        self.done = true;
        self.settle(status, explicit)
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.settle("cancelled", None);
        }
    }
}

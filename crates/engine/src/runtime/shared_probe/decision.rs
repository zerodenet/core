use super::*;
use crate::UrlTestSelectionReason;

impl Batch<'_> {
    pub(super) fn settle(
        &mut self,
        status: &'static str,
        explicit: Option<TargetId>,
    ) -> Option<Value> {
        let current = self
            .engine
            .runtime_snapshot
            .read()
            .expect("runtime snapshot");
        if !Arc::ptr_eq(current.config(), self.snapshot.config()) {
            return None;
        }
        let mut book = self
            .snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        if book.network != self.network {
            return None;
        }
        let mut changed = HashSet::new();
        for (key, sample) in self.touched.drain() {
            let Some(row) = book.rows.get_mut(&key) else {
                continue;
            };
            if row
                .settled
                .as_ref()
                .is_some_and(|s| s.order >= sample.order)
            {
                continue;
            }
            if sample.outcome != "inconclusive" {
                row.valid = Some(sample.clone());
            }
            row.settled = Some(sample);
            changed.insert(key.0);
        }
        let plan = self.snapshot.plan();
        let mut groups = Vec::new();
        let mut seen = HashSet::new();
        // Walk the reverse index, then visit children before parents. A
        // parent's path is re-read after the child's decision.
        let mut queue: Vec<_> = changed.iter().copied().collect();
        while let Some(id) = queue.pop() {
            for &parent in plan.probe_parents.get(&id).into_iter().flatten() {
                if seen.insert(parent) {
                    if plan.target(parent)?.as_urltest().is_some() {
                        groups.push(parent);
                    }
                    queue.push(parent);
                }
            }
        }
        if let Some(group) = explicit {
            if !groups.contains(&group) {
                groups.push(group);
            }
        }
        let mut ordered = Vec::new();
        let mut visited = HashSet::new();
        for id in groups {
            visit(self.snapshot, id, &mut visited, &mut ordered);
        }
        let mut switched = HashSet::new();
        for id in ordered {
            let group = plan.target(id)?.as_urltest()?;
            let nested_change = group.members().iter().any(|&m| {
                self.engine
                    .resolve_target_chains_in_snapshot(self.snapshot, m)
                    .iter()
                    .flatten()
                    .any(|t| switched.contains(t))
            });
            if group.url() != self.url.as_ref() && !nested_change {
                continue;
            }
            if explicit != Some(id)
                && !nested_change
                && !group.members().iter().any(|&m| {
                    self.snapshot
                        .probe_path(m)
                        .is_some_and(|p| changed.contains(&p.target))
                })
            {
                continue;
            }
            if self.evaluate(&mut book, id, explicit == Some(id)) {
                switched.insert(id);
            }
        }
        let task = book.tasks.iter_mut().find(|t| t.ticket == self.ticket)?;
        task.status = match status {
            "completed" if task.failed > 0 && task.completed == task.failed => "failed",
            "completed" if task.failed > 0 => "partial_failure",
            other => other,
        };
        task.cancel = None;
        task.completed_at_unix_ms = Some(now());
        let data = json!(task);
        while book.tasks.len() > MAX_TASKS {
            let Some(i) = book.tasks.iter().position(|t| t.status != "running") else {
                break;
            };
            book.tasks.remove(i);
        }
        self.engine
            .probe_event(event_type::PROBE_PROGRESS, data.clone());
        Some(data)
    }

    fn evaluate(&self, book: &mut Book, id: TargetId, full: bool) -> bool {
        let snapshot = self.snapshot;
        let plan = snapshot.plan();
        let tag = |id| plan.target(id).unwrap().tag();
        let group = plan.target(id).unwrap().as_urltest().unwrap();
        let previous = snapshot
            .urltest_selected_target(id)
            .unwrap_or(group.initial_member());
        let mut candidates = Vec::new();
        let mut members = Vec::new();
        let mut excluded = Vec::new();
        let mut awaiting = false;
        let time = now();
        let url: Arc<str> = Arc::from(group.url());
        for &member in group.members() {
            let Some(path) = snapshot.probe_path(member) else {
                continue;
            };
            let row = book.rows.get(&(path.target, url.clone(), path.nested));
            let sample = row.and_then(|r| r.valid.as_ref());
            let fresh = sample.is_some_and(|s| {
                time.saturating_sub(s.completed_at_unix_ms) < group.interval().as_millis() as u64
            });
            let latency = sample.and_then(|s| s.latency_ms);
            let eligible = self.engine.urltest_member_available(snapshot, path.target);
            let reason = if !eligible {
                Some("unavailable")
            } else if sample.is_none() {
                Some("no_matching_path_sample")
            } else if !fresh {
                Some("expired")
            } else if latency.is_none() {
                Some("failed")
            } else {
                None
            };
            if let Some(reason) = reason {
                excluded.push(json!({"member":tag(member),"reason":reason}));
            } else if let Some(ms) = latency {
                candidates.push((member, ms));
            }
            if member == previous && eligible && !fresh {
                awaiting = true;
            }
            members.push(UrlTestMemberState {
                member_id: member,
                healthy: latency.is_some() && fresh,
                latency_ms: latency,
                last_checked_unix_ms: sample.map(|s| s.completed_at_unix_ms),
                last_error: row
                    .and_then(|r| r.settled.as_ref())
                    .and_then(|s| s.detail.clone()),
                effective_chains: self
                    .engine
                    .resolve_target_chains_in_snapshot(snapshot, member),
            });
        }
        let mut selection = group.select(Some(previous), &candidates);
        if awaiting && !full && selection.best.is_some() {
            selection.selected = previous;
            selection.switched = false;
            selection.reason = UrlTestSelectionReason::AwaitingCurrent;
        }
        let selected = selection.selected;
        let latency = candidates
            .iter()
            .find(|(m, _)| *m == selected)
            .map(|(_, ms)| *ms);
        let last_switch = if selection.switched {
            Some(time)
        } else {
            book.decisions
                .get(&id)
                .and_then(|v| v["last_switch_unix_ms"].as_u64())
        };
        book.version = next();
        let decision = json!({
            "policy_tag":tag(id),"version":book.version,"operation_id":self.id,"network_generation":self.network,
            "previous_selected":tag(previous),"selected":tag(selected),"best_candidate":selection.best.map(tag),
            "current_latency_ms":selection.current_latency_ms,"best_latency_ms":selection.best_latency_ms,
            "tolerance_ms":selection.tolerance_ms,"switched":selection.switched,"reason":selection.reason.as_str(),
            "evaluated_at_unix_ms":time,"last_switch_unix_ms":last_switch,"excluded":excluded,
        });
        snapshot.update_urltest_state(id, selected, latency, members, selection);
        self.engine.reconcile_urltest_group_health(snapshot, id);
        self.engine
            .probe_event(event_type::POLICY_EVALUATED, decision.clone());
        book.decisions.insert(id, decision);
        snapshot.urltest_selected_target(id) != Some(previous)
    }
}

fn visit(
    snapshot: &EngineRuntimeSnapshot,
    id: TargetId,
    seen: &mut HashSet<TargetId>,
    out: &mut Vec<TargetId>,
) {
    if !seen.insert(id) {
        return;
    }
    let Some(node) = snapshot.plan().target(id) else {
        return;
    };
    if let Some(group) = node.as_urltest() {
        for &m in group.members() {
            visit(snapshot, m, seen, out);
        }
        out.push(id);
    } else if let Some(binding) = snapshot.group_selection_binding(id) {
        visit(snapshot, binding.selected(), seen, out);
    }
}

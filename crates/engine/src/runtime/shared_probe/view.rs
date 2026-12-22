use super::*;

impl Engine {
    pub fn probe_snapshot(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        network: u64,
        url: &str,
        request: &zero_api::command::ProbeSnapshot,
    ) -> Value {
        let store = snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        let empty = Book::default();
        let book = if store.network == network {
            &*store
        } else {
            &empty
        };
        let plan = snapshot.plan();
        let url: Arc<str> = Arc::from(url);
        let mut targets = Vec::new();
        for tag in &request.target_tags {
            let Some(path) = plan.target_id(tag).and_then(|id| snapshot.probe_path(id)) else {
                continue;
            };
            let target = path.target;
            let actual = plan.target(target).expect("captured target").tag();
            let Some(row) = book.rows.get(&(target, url.clone(), path.nested)) else {
                targets.push(json!({"target_tag":tag,"actual_target":actual,"latest":null}));
                continue;
            };
            let values = row.history.iter().filter_map(|s| s.latency_ms);
            let count = values.clone().count();
            let avg =
                (count > 0).then(|| values.clone().map(u128::from).sum::<u128>() / count as u128);
            targets.push(json!({
                "target_tag":tag,"actual_target":actual,
                "latest":row.history.back(),"last_success":row.success,
                "history":request.history.then_some(&row.history),
                "min_ms":values.clone().min(),"max_ms":values.clone().max(),
                "avg_ms":avg,"success_count":count,"attempt_count":row.history.len()
            }));
        }
        let tasks = book
            .tasks
            .iter()
            .filter(|t| {
                request
                    .operation_id
                    .as_ref()
                    .is_none_or(|id| t.operation_id == *id)
            })
            .collect::<Vec<_>>();
        let decisions = plan
            .urltest_groups()
            .iter()
            .filter_map(|id| book.decisions.get(id))
            .collect::<Vec<_>>();
        json!({"core_instance_id":self.core_instance_id(),"config_generation":self.config_generation(),"network_generation":network,
            "version":book.version,"targets":targets,"operations":tasks,"decisions":decisions})
    }
}

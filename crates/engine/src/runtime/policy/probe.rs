use super::UrlTestNotifications;
use super::{Engine, EngineRuntimeSnapshot, TargetId, UrlTestGroupState, UrlTestMemberState};

impl Engine {
    /// Apply measurements only to the generation that executed the probes.
    /// Carrier failures observed later in the same cycle still take precedence
    /// for selection; the measured member history remains intact.
    pub fn apply_urltest_probe_result(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        group_id: TargetId,
        members: Vec<UrlTestMemberState>,
    ) -> Option<UrlTestGroupState> {
        let mut notifications = UrlTestNotifications::default();
        let state = self.apply_urltest_probe_result_with_notifications(
            snapshot,
            group_id,
            members,
            &mut notifications,
        );
        notifications.notify();
        state
    }

    /// Apply the same measurements while retaining callbacks for an outer
    /// network publication guard. The caller must notify after releasing it.
    pub fn apply_urltest_probe_result_with_notifications(
        &self,
        snapshot: &EngineRuntimeSnapshot,
        group_id: TargetId,
        members: Vec<UrlTestMemberState>,
        notifications: &mut UrlTestNotifications,
    ) -> Option<UrlTestGroupState> {
        let current = self
            .runtime_snapshot
            .read()
            .expect("runtime snapshot lock poisoned");
        if !current.same_committed_publication(snapshot) {
            return None;
        }
        let group = snapshot.plan().target(group_id)?.as_urltest()?;
        let previous = snapshot.urltest_selected_target(group_id);
        let healthy = members
            .iter()
            .filter(|member| member.healthy)
            .filter(|member| self.urltest_member_available(snapshot, member.member_id))
            .filter_map(|member| Some((member.member_id, member.latency_ms?)))
            .collect::<Vec<_>>();
        let selection = group.select(previous, &healthy);
        let latency = healthy
            .iter()
            .find(|(id, _)| *id == selection.selected)
            .map(|(_, latency)| *latency);
        notifications.selection(snapshot.outbound_group_state.update_urltest_deferred(
            group_id,
            selection.selected,
            latency,
            members,
            selection,
        ));
        self.reconcile_urltest_group_health_with_notifications(snapshot, group_id, notifications);
        snapshot.urltest_state(group_id)
    }
}

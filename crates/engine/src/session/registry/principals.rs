//! Per-principal live aggregates and prepaid bounded runtime query rows.

use std::cmp::Ordering as Compare;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use serde::{ser::SerializeSeq, Serialize, Serializer};
use zero_api::PrincipalSnapshot;
use zero_core::Address;

use super::{ActiveSessionEntry, SessionQueryGuard, SessionRegistry};
use crate::principal::PrincipalPolicyQueryGuard;
use crate::runtime_query::workspace;

impl SessionRegistry {
    pub(crate) fn principals_snapshot(
        &self,
        policy_states: &[(String, Option<u64>, bool)],
    ) -> (u64, Vec<PrincipalSnapshot>) {
        struct Aggregate<'a> {
            active_sessions: u64,
            devices: HashSet<&'a Address>,
            bytes_up: u64,
            bytes_down: u64,
            session_policy_revision: Option<u64>,
        }

        let state = self.inner.lock().expect("session registry lock poisoned");
        let revision = state.principal_flows.revision();
        let mut by_principal: HashMap<&str, Aggregate<'_>> = HashMap::new();

        for entry in state.sessions.values() {
            let Some(principal_key) = entry
                .auth
                .as_ref()
                .and_then(|auth| auth.principal_key.as_deref())
            else {
                continue;
            };
            let agg = by_principal
                .entry(principal_key)
                .or_insert_with(|| Aggregate {
                    active_sessions: 0,
                    devices: HashSet::new(),
                    bytes_up: 0,
                    bytes_down: 0,
                    session_policy_revision: None,
                });
            agg.active_sessions = agg.active_sessions.saturating_add(1);
            if let Some(source_ip) = entry.source_ip.as_ref() {
                agg.devices.insert(source_ip);
            }
            let (bytes_up, bytes_down) = entry_traffic_bytes(entry);
            agg.bytes_up = agg.bytes_up.saturating_add(bytes_up);
            agg.bytes_down = agg.bytes_down.saturating_add(bytes_down);
            if let Some(policy_revision) = entry.auth.as_ref().and_then(|a| a.policy_revision) {
                agg.session_policy_revision = Some(
                    agg.session_policy_revision
                        .map_or(policy_revision, |current| current.max(policy_revision)),
                );
            }
        }

        let policy_map: HashMap<&str, (Option<u64>, bool)> = policy_states
            .iter()
            .map(|(key, policy_revision, disabled)| (key.as_str(), (*policy_revision, *disabled)))
            .collect();

        let mut principals = Vec::with_capacity(by_principal.len().max(policy_states.len()));
        for (principal_key, agg) in &by_principal {
            let (policy_revision, disabled) = policy_map
                .get(principal_key)
                .copied()
                .unwrap_or((None, false));
            let (last_transition_revision, observed_at_unix_ms) = state
                .principal_flows
                .transition(principal_key)
                .unwrap_or((0, 0));
            principals.push(PrincipalSnapshot {
                principal_key: (*principal_key).to_owned(),
                active_sessions: agg.active_sessions,
                unique_devices: u32::try_from(agg.devices.len()).unwrap_or(u32::MAX),
                bytes_up: agg.bytes_up,
                bytes_down: agg.bytes_down,
                policy_revision: policy_revision.or(agg.session_policy_revision),
                disabled,
                last_transition_revision,
                observed_at_unix_ms,
            });
        }

        for (principal_key, policy_revision, disabled) in policy_states {
            if by_principal.contains_key(principal_key.as_str()) {
                continue;
            }
            let (last_transition_revision, observed_at_unix_ms) = state
                .principal_flows
                .transition(principal_key)
                .unwrap_or((0, 0));
            principals.push(PrincipalSnapshot {
                principal_key: principal_key.clone(),
                active_sessions: 0,
                unique_devices: 0,
                bytes_up: 0,
                bytes_down: 0,
                policy_revision: *policy_revision,
                disabled: *disabled,
                last_transition_revision,
                observed_at_unix_ms,
            });
        }

        principals.sort_unstable_by(|left, right| left.principal_key.cmp(&right.principal_key));
        (revision, principals)
    }
}

#[derive(Serialize)]
struct PrincipalDetailRow<'a> {
    principal_key: &'a str,
    active_sessions: u64,
    unique_devices: u32,
    bytes_up: u64,
    bytes_down: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_revision: Option<u64>,
    disabled: bool,
    last_transition_revision: u64,
    observed_at_unix_ms: u64,
}

pub(crate) struct PrincipalDetailQueryRows<'a> {
    pub(crate) revision: u64,
    rows: Vec<PrincipalDetailRow<'a>>,
}

impl Serialize for PrincipalDetailQueryRows<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(self.rows.len()))?;
        for row in &self.rows {
            seq.serialize_element(row)?;
        }
        seq.end()
    }
}

impl SessionQueryGuard<'_> {
    pub(crate) fn principal_details<'q>(
        &'q self,
        policies: &'q PrincipalPolicyQueryGuard<'_>,
        workspace: &mut zero_runtime::configuration::ControlBudgetPermit,
    ) -> std::io::Result<PrincipalDetailQueryRows<'q>> {
        self.principal_details_paid(policies, &mut workspace::RowCredit::Control(workspace))
    }

    pub(crate) fn principal_details_paid<'q>(
        &'q self,
        policies: &'q PrincipalPolicyQueryGuard<'_>,
        workspace: &mut workspace::RowCredit<'_>,
    ) -> std::io::Result<PrincipalDetailQueryRows<'q>> {
        let session_count = self
            .0
            .sessions
            .values()
            .filter(|entry| {
                entry
                    .auth
                    .as_ref()
                    .and_then(|auth| auth.principal_key.as_deref())
                    .is_some()
            })
            .count();
        let mut session_refs =
            workspace::vector_paid::<(&'q str, &'q ActiveSessionEntry)>(session_count, workspace)?;
        for entry in self.0.sessions.values() {
            if let Some(principal_key) = entry
                .auth
                .as_ref()
                .and_then(|auth| auth.principal_key.as_deref())
            {
                session_refs.push((principal_key, entry));
            }
        }
        session_refs.sort_unstable_by(|left, right| left.0.cmp(right.0));

        let mut policy_refs =
            workspace::vector_paid::<(&'q str, Option<u64>, bool)>(policies.len(), workspace)?;
        for item in policies.iter() {
            policy_refs.push(item);
        }
        policy_refs.sort_unstable_by(|left, right| left.0.cmp(right.0));

        let mut unique_count = 0usize;
        let mut max_group_ips = 0usize;
        {
            let mut si = 0usize;
            let mut pi = 0usize;
            while si < session_refs.len() && pi < policy_refs.len() {
                let sk = session_refs[si].0;
                let pk = policy_refs[pi].0;
                match sk.cmp(pk) {
                    Compare::Less => {
                        let s_end = group_end(&session_refs, si);
                        max_group_ips =
                            max_group_ips.max(count_group_ips(&session_refs[si..s_end]));
                        unique_count += 1;
                        si = s_end;
                    }
                    Compare::Equal => {
                        let s_end = group_end(&session_refs, si);
                        max_group_ips =
                            max_group_ips.max(count_group_ips(&session_refs[si..s_end]));
                        unique_count += 1;
                        si = s_end;
                        pi += 1;
                    }
                    Compare::Greater => {
                        unique_count += 1;
                        pi += 1;
                    }
                }
            }
            while si < session_refs.len() {
                let s_end = group_end(&session_refs, si);
                max_group_ips = max_group_ips.max(count_group_ips(&session_refs[si..s_end]));
                unique_count += 1;
                si = s_end;
            }
            unique_count += policy_refs.len() - pi;
        }

        let mut ips = workspace::vector_paid::<&'q Address>(max_group_ips, workspace)?;
        let mut rows = workspace::vector_paid::<PrincipalDetailRow<'q>>(unique_count, workspace)?;

        let mut si = 0usize;
        let mut pi = 0usize;
        while si < session_refs.len() && pi < policy_refs.len() {
            let sk = session_refs[si].0;
            let (pk, policy_rev, disabled) = policy_refs[pi];
            match sk.cmp(pk) {
                Compare::Less => {
                    let s_end = group_end(&session_refs, si);
                    rows.push(self.build_active_row(
                        sk,
                        &session_refs[si..s_end],
                        None,
                        false,
                        &mut ips,
                    ));
                    si = s_end;
                }
                Compare::Equal => {
                    let s_end = group_end(&session_refs, si);
                    rows.push(self.build_active_row(
                        sk,
                        &session_refs[si..s_end],
                        policy_rev,
                        disabled,
                        &mut ips,
                    ));
                    si = s_end;
                    pi += 1;
                }
                Compare::Greater => {
                    let transition = self.0.principal_flows.transition(pk).unwrap_or((0, 0));
                    rows.push(policy_only_row(pk, policy_rev, disabled, transition));
                    pi += 1;
                }
            }
        }
        while si < session_refs.len() {
            let sk = session_refs[si].0;
            let s_end = group_end(&session_refs, si);
            rows.push(self.build_active_row(sk, &session_refs[si..s_end], None, false, &mut ips));
            si = s_end;
        }
        while pi < policy_refs.len() {
            let (pk, policy_rev, disabled) = policy_refs[pi];
            let transition = self.0.principal_flows.transition(pk).unwrap_or((0, 0));
            rows.push(policy_only_row(pk, policy_rev, disabled, transition));
            pi += 1;
        }

        Ok(PrincipalDetailQueryRows {
            revision: self.0.principal_flows.revision(),
            rows,
        })
    }

    fn build_active_row<'q>(
        &'q self,
        principal_key: &'q str,
        group: &[(&'q str, &'q ActiveSessionEntry)],
        policy_revision: Option<u64>,
        disabled: bool,
        ips: &mut Vec<&'q Address>,
    ) -> PrincipalDetailRow<'q> {
        ips.clear();
        let mut bytes_up = 0u64;
        let mut bytes_down = 0u64;
        let mut session_policy_revision: Option<u64> = None;

        for (_, entry) in group {
            if let Some(source_ip) = entry.source_ip.as_ref() {
                ips.push(source_ip);
            }
            let (up, down) = entry_traffic_bytes(entry);
            bytes_up = bytes_up.saturating_add(up);
            bytes_down = bytes_down.saturating_add(down);
            if let Some(rev) = entry.auth.as_ref().and_then(|a| a.policy_revision) {
                session_policy_revision =
                    Some(session_policy_revision.map_or(rev, |current| current.max(rev)));
            }
        }
        ips.sort_unstable_by(|left, right| cmp_address(left, right));
        ips.dedup();

        let (last_transition_revision, observed_at_unix_ms) = self
            .0
            .principal_flows
            .transition(principal_key)
            .unwrap_or((0, 0));

        PrincipalDetailRow {
            principal_key,
            active_sessions: u64::try_from(group.len()).unwrap_or(u64::MAX),
            unique_devices: u32::try_from(ips.len()).unwrap_or(u32::MAX),
            bytes_up,
            bytes_down,
            policy_revision: policy_revision.or(session_policy_revision),
            disabled,
            last_transition_revision,
            observed_at_unix_ms,
        }
    }
}

fn policy_only_row<'a>(
    principal_key: &'a str,
    policy_revision: Option<u64>,
    disabled: bool,
    (last_transition_revision, observed_at_unix_ms): (u64, u64),
) -> PrincipalDetailRow<'a> {
    PrincipalDetailRow {
        principal_key,
        active_sessions: 0,
        unique_devices: 0,
        bytes_up: 0,
        bytes_down: 0,
        policy_revision,
        disabled,
        last_transition_revision,
        observed_at_unix_ms,
    }
}

fn entry_traffic_bytes(entry: &ActiveSessionEntry) -> (u64, u64) {
    let bytes_up = entry
        .inbound_rx_bytes
        .load(Ordering::Relaxed)
        .max(entry.outbound_tx_bytes.load(Ordering::Relaxed));
    let bytes_down = entry
        .outbound_rx_bytes
        .load(Ordering::Relaxed)
        .max(entry.inbound_tx_bytes.load(Ordering::Relaxed));
    (bytes_up, bytes_down)
}

fn group_end<'a>(items: &[(&'a str, &'a ActiveSessionEntry)], start: usize) -> usize {
    let key = items[start].0;
    let mut end = start + 1;
    while end < items.len() && items[end].0 == key {
        end += 1;
    }
    end
}

fn count_group_ips(group: &[(&str, &ActiveSessionEntry)]) -> usize {
    group
        .iter()
        .filter(|(_, entry)| entry.source_ip.is_some())
        .count()
}

fn cmp_address(left: &Address, right: &Address) -> Compare {
    match (left, right) {
        (Address::Ipv4(a), Address::Ipv4(b)) => a.cmp(b),
        (Address::Ipv4(_), _) => Compare::Less,
        (_, Address::Ipv4(_)) => Compare::Greater,
        (Address::Ipv6(a), Address::Ipv6(b)) => a.cmp(b),
        (Address::Ipv6(_), _) => Compare::Less,
        (_, Address::Ipv6(_)) => Compare::Greater,
        (Address::Domain(a), Address::Domain(b)) => a.cmp(b),
    }
}

//! Principal policy revision and admission state.

use std::collections::HashMap;
use std::sync::{RwLock, RwLockReadGuard};

use zero_config::RuntimeConfig;
use zero_core::SessionAuth;

use crate::EngineError;

#[derive(Debug, Default)]
pub(crate) struct PrincipalPolicyRegistry {
    policies: RwLock<HashMap<String, PrincipalPolicyState>>,
}

#[derive(Debug, Clone, Copy)]
enum PrincipalPolicyState {
    Active(u64),
    DisabledByConfig,
    RevokedRuntime,
}

impl PrincipalPolicyRegistry {
    pub(crate) fn from_config(config: &RuntimeConfig) -> Self {
        let registry = Self::default();
        registry.replace_from_config(config);
        registry
    }

    pub(crate) fn replace_from_config(&self, config: &RuntimeConfig) {
        let mut revisions = HashMap::new();
        for inbound in &config.inbounds {
            collect_revisions(
                &mut revisions,
                inbound.protocol.principal_policy_revisions().into_iter(),
            );
        }
        let mut policies = self
            .policies
            .write()
            .unwrap_or_else(|error| error.into_inner());
        for (principal_key, state) in policies.iter() {
            // Preserve config-tracked principals that were removed from the new
            // config as disabled (so stale sessions/tokens fail closed), while
            // clearing runtime-only revocations so config reload can reinstate
            // mTLS/SPIFFE or unversioned principals per the command contract.
            if matches!(
                state,
                PrincipalPolicyState::Active(_) | PrincipalPolicyState::DisabledByConfig
            ) {
                revisions
                    .entry(principal_key.clone())
                    .or_insert(PrincipalPolicyState::DisabledByConfig);
            }
        }
        *policies = revisions;
    }

    pub(crate) fn validate(&self, auth: Option<&SessionAuth>) -> Result<(), EngineError> {
        let Some(auth) = auth else {
            return Ok(());
        };
        let Some(principal_key) = auth.principal_key.as_deref() else {
            return Ok(());
        };
        let current = self
            .policies
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(principal_key)
            .copied();
        let Some(current) = current else {
            return Ok(());
        };
        let PrincipalPolicyState::Active(current) = current else {
            return Err(EngineError::AdmissionDenied {
                reason: format!("principal `{principal_key}` is disabled"),
            });
        };
        if auth.policy_revision == Some(current) {
            return Ok(());
        }
        Err(EngineError::AdmissionDenied {
            reason: format!(
                "principal `{principal_key}` authenticated with stale policy revision {:?}; current revision is {current}",
                auth.policy_revision
            ),
        })
    }

    pub(crate) fn disable(&self, principal_key: &str) {
        self.policies
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .insert(
                principal_key.to_owned(),
                PrincipalPolicyState::RevokedRuntime,
            );
    }

    #[allow(dead_code)]
    pub(crate) fn state(&self, principal_key: &str) -> Option<(Option<u64>, bool)> {
        self.policies
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(principal_key)
            .copied()
            .map(state_tuple)
    }

    pub(crate) fn all_states(&self) -> Vec<(String, Option<u64>, bool)> {
        self.policies
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .map(|(principal_key, state)| {
                let (revision, disabled) = state_tuple(*state);
                (principal_key.clone(), revision, disabled)
            })
            .collect()
    }

    pub(crate) fn query_guard(&self) -> PrincipalPolicyQueryGuard<'_> {
        PrincipalPolicyQueryGuard(
            self.policies
                .read()
                .unwrap_or_else(|error| error.into_inner()),
        )
    }
}

pub(crate) struct PrincipalPolicyQueryGuard<'a>(
    RwLockReadGuard<'a, HashMap<String, PrincipalPolicyState>>,
);

impl PrincipalPolicyQueryGuard<'_> {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, Option<u64>, bool)> {
        self.0.iter().map(|(principal_key, state)| {
            let (revision, disabled) = state_tuple(*state);
            (principal_key.as_str(), revision, disabled)
        })
    }
}

fn state_tuple(state: PrincipalPolicyState) -> (Option<u64>, bool) {
    match state {
        PrincipalPolicyState::Active(revision) => (Some(revision), false),
        PrincipalPolicyState::DisabledByConfig | PrincipalPolicyState::RevokedRuntime => {
            (None, true)
        }
    }
}

fn collect_revisions<'a>(
    revisions: &mut HashMap<String, PrincipalPolicyState>,
    principals: impl Iterator<Item = (&'a str, u64)>,
) {
    for (principal_key, revision) in principals {
        revisions
            .entry(principal_key.to_owned())
            .and_modify(|current| {
                if let PrincipalPolicyState::Active(current_revision) = current {
                    *current_revision = (*current_revision).max(revision);
                } else {
                    *current = PrincipalPolicyState::Active(revision);
                }
            })
            .or_insert(PrincipalPolicyState::Active(revision));
    }
}

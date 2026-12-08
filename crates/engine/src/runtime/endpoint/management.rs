use super::{
    intent::{EndpointIntents, Override},
    Engine,
};
use crate::EngineRuntimeSnapshot;
use std::sync::Arc;
use zero_api::{ApiError, ApiErrorCode, EndpointDirections};

/// A policy mutation; socket/task execution remains in Proxy.
#[derive(Debug, Clone, Copy)]
pub enum EndpointChange {
    Enabled(bool),
    Directions(EndpointDirections),
    ClearOverrides,
    Restart,
}

impl Engine {
    /// The acknowledged executor calls this under the shared apply lock, before
    /// any candidate allocation, idempotent return, persistence or resource work.
    pub fn check_endpoint_preconditions(
        &self,
        current: &EngineRuntimeSnapshot,
        id: &str,
        expected_core_instance_id: Option<&str>,
        expected_revision: Option<u64>,
    ) -> zero_api::ApiResult<()> {
        let conflict = |field: &str, message: &str| {
            let mut error = ApiError::new(ApiErrorCode::Conflict, message);
            error.field_path = Some(format!("params.{field}"));
            error
        };
        if expected_core_instance_id.is_some_and(|expected| expected != self.core_instance_id()) {
            return Err(conflict(
                "expected_core_instance_id",
                "core instance changed",
            ));
        }
        let entry = current.endpoint_intents.entries.get(id).ok_or_else(|| {
            ApiError::new(
                ApiErrorCode::NotFound,
                format!("endpoint `{id}` was not found"),
            )
        })?;
        if expected_revision.is_some_and(|expected| expected != entry.revision) {
            return Err(conflict(
                "expected_intent_revision",
                "endpoint intent revision changed",
            ));
        }
        Ok(())
    }

    pub fn endpoint_source_file_available(&self) -> bool {
        self.config_path().is_some()
    }

    /// Build a candidate without publishing it. The caller stages it through
    /// the existing acknowledged configuration transaction and restores the
    /// previous snapshot on failure.
    pub fn prepare_endpoint_change(
        &self,
        current: &Arc<EngineRuntimeSnapshot>,
        id: &str,
        change: EndpointChange,
        persist: bool,
        expected_revision: Option<u64>,
    ) -> zero_api::ApiResult<Arc<EngineRuntimeSnapshot>> {
        self.check_endpoint_preconditions(current, id, None, expected_revision)?;
        let entry = &current.endpoint_intents.entries[id];
        if let EndpointChange::Directions(directions) = change {
            if !entry.binding.supported_directions.permits(directions) {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidArgument,
                    "endpoint direction has no configured executable role",
                ));
            }
        }
        if matches!(change, EndpointChange::Restart) && !entry.enabled() {
            return Err(ApiError::new(
                ApiErrorCode::InvalidArgument,
                "cannot restart a disabled endpoint",
            ));
        }
        let mut intents = (*current.endpoint_intents).clone();
        let mut config = current.config.clone();
        if persist {
            if !self.endpoint_source_file_available() {
                return Err(ApiError::new(
                    ApiErrorCode::Unsupported,
                    "source_file requires an engine configuration source path",
                ));
            }
            if !entry.binding.canonical {
                return Err(ApiError::new(
                    ApiErrorCode::Unsupported,
                    "source_file endpoint control requires canonical endpoints configuration",
                ));
            }
            let mut candidate = (*config).clone();
            let endpoint = candidate
                .endpoints
                .iter_mut()
                .find(|endpoint| endpoint.endpoint_id() == id)
                .expect("canonical endpoint binding");
            let mut persisted_overlay = entry.overlay.clone();
            match change {
                EndpointChange::Enabled(enabled) => {
                    endpoint.enabled = enabled;
                    persisted_overlay.enabled = None;
                }
                EndpointChange::Directions(directions) => {
                    endpoint.directions = directions;
                    persisted_overlay.directions = None;
                }
                _ => {
                    return Err(ApiError::new(
                        ApiErrorCode::InvalidArgument,
                        "operation does not persist configuration",
                    ))
                }
            }
            intents = EndpointIntents::for_config(&candidate, Some(&intents))?;
            let binding = &intents.entries[id].binding;
            persisted_overlay.normalize(binding);
            if intents.entries[id].overlay != persisted_overlay {
                if intents.entries[id].revision == entry.revision {
                    intents.replace_override(id, persisted_overlay, false)?;
                } else {
                    intents
                        .entries
                        .get_mut(id)
                        .expect("validated endpoint")
                        .overlay = persisted_overlay;
                }
            }
            config = Arc::new(candidate);
        } else {
            let mut overlay = entry.overlay.clone();
            match change {
                EndpointChange::Enabled(enabled) => overlay.enabled = Some(enabled),
                EndpointChange::Directions(directions) => overlay.directions = Some(directions),
                EndpointChange::ClearOverrides => overlay = Override::default(),
                EndpointChange::Restart => {}
            }
            overlay.normalize(&entry.binding);
            intents.replace_override(id, overlay, matches!(change, EndpointChange::Restart))?;
        }
        if Arc::ptr_eq(&config, &current.config)
            && intents.entries.get(id).map(|entry| entry.revision) == Some(entry.revision)
        {
            return Ok(current.clone());
        }
        let intents = Arc::new(intents);
        let resource_config = intents.resource_config_for(&config);
        Ok(Arc::new(EngineRuntimeSnapshot {
            config_revision: Arc::new(std::sync::atomic::AtomicU64::new(current.config_revision())),
            baseline: std::sync::RwLock::new(current.baseline()),
            publication: super::super::ConfigurationPublication::pending(),
            resource_config,
            config,
            endpoint_intents: intents,
            plan: current.plan.clone(),
            dns_dispatch: current.dns_dispatch.clone(),
            router: current.router.clone(),
            bypass: current.bypass.clone(),
            outbound_group_state: current.outbound_group_state.clone(),
        }))
    }
}

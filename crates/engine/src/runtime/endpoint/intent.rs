//! Immutable endpoint policy for one published engine snapshot.

use std::collections::BTreeMap;
use std::sync::Arc;
use zero_api::{ApiError, ApiErrorCode, EndpointDirections, EndpointStateSource};
use zero_config::{EndpointBindingConfig, RuntimeConfig};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::runtime) struct Override {
    pub enabled: Option<bool>,
    pub directions: Option<EndpointDirections>,
}

impl Override {
    pub fn normalize(&mut self, binding: &EndpointBindingConfig) {
        if self.enabled == Some(binding.enabled) {
            self.enabled = None;
        }
        if self.directions == Some(binding.directions) {
            self.directions = None;
        }
    }
}

#[derive(Debug, Clone)]
pub(in crate::runtime) struct Intent {
    pub binding: EndpointBindingConfig,
    pub overlay: Override,
}

impl Intent {
    pub fn enabled(&self) -> bool {
        self.overlay.enabled.unwrap_or(self.binding.enabled)
    }

    pub fn directions(&self) -> EndpointDirections {
        self.overlay.directions.unwrap_or(self.binding.directions)
    }

    pub fn source(&self) -> EndpointStateSource {
        if self.overlay == Override::default() {
            EndpointStateSource::Config
        } else {
            EndpointStateSource::RuntimeOverride
        }
    }

    pub fn correlated_returns(&self) -> bool {
        (self.binding.canonical || self.overlay.directions.is_some()) && !self.directions().inbound
    }
}

#[derive(Debug, Clone, Default)]
pub(in crate::runtime) struct EndpointIntents {
    pub entries: BTreeMap<String, Intent>,
    inbound_ids: BTreeMap<String, String>,
    outbound_ids: BTreeMap<String, String>,
}

impl EndpointIntents {
    pub fn for_config(config: &RuntimeConfig, previous: Option<&Self>) -> Result<Self, ApiError> {
        let mut next = Self::default();
        for binding in config.endpoint_bindings() {
            let old = previous.and_then(|state| state.entries.get(&binding.endpoint_id));
            let mut overlay = match old {
                Some(entry) => {
                    // Explicit config changes take precedence over stale
                    // RuntimeOnly overrides; unchanged config fields retain
                    // active runtime overrides when still supported.
                    let enabled = if binding.enabled == entry.binding.enabled {
                        entry.overlay.enabled
                    } else {
                        None
                    };
                    let directions = if binding.directions == entry.binding.directions {
                        entry
                            .overlay
                            .directions
                            .filter(|directions| binding.supported_directions.permits(*directions))
                    } else {
                        None
                    };
                    Override {
                        enabled,
                        directions,
                    }
                }
                None => Override::default(),
            };
            overlay.normalize(&binding);
            for tag in &binding.inbound_tags {
                next.inbound_ids
                    .insert(tag.clone(), binding.endpoint_id.clone());
            }
            for tag in &binding.outbound_tags {
                next.outbound_ids
                    .insert(tag.clone(), binding.endpoint_id.clone());
            }
            next.entries
                .insert(binding.endpoint_id.clone(), Intent { binding, overlay });
        }
        Ok(next)
    }

    pub fn resource_config_for(&self, base: &Arc<RuntimeConfig>) -> Option<Arc<RuntimeConfig>> {
        let needs_projection = base.endpoints.iter().any(|endpoint| {
            self.entries
                .get(&endpoint.endpoint_id())
                .is_some_and(|intent| {
                    intent.enabled() != endpoint.enabled
                        || intent.directions() != endpoint.directions
                })
        });
        if !needs_projection {
            return None;
        }
        let mut projected = (**base).clone();
        for endpoint in &mut projected.endpoints {
            if let Some(intent) = self.entries.get(&endpoint.endpoint_id()) {
                endpoint.enabled = intent.enabled();
                endpoint.directions = intent.directions();
            }
        }
        Some(Arc::new(projected))
    }

    pub fn inbound(&self, tag: &str) -> Option<&Intent> {
        self.inbound_ids
            .get(tag)
            .and_then(|id| self.entries.get(id))
    }

    pub fn outbound(&self, tag: &str) -> Option<&Intent> {
        self.outbound_ids
            .get(tag)
            .and_then(|id| self.entries.get(id))
    }

    pub fn replace_override(&mut self, id: &str, overlay: Override) -> Result<(), ApiError> {
        let entry = self.entries.get_mut(id).ok_or_else(|| {
            ApiError::new(
                ApiErrorCode::NotFound,
                format!("endpoint `{id}` was not found"),
            )
        })?;
        entry.overlay = overlay;
        Ok(())
    }
}

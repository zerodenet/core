//! Configuration resource preparation belongs to runtime ownership, never validation.
mod compile;
mod control_budget;
mod ss_security_budget;
pub use control_budget::{
    control_json_decoder_workspace, control_json_map_bound, control_json_response_storage_bound,
    control_json_storage_bound, control_json_typed_array_bound, ControlBudget,
    ControlBudgetCandidate, ControlBudgetLimits, ControlBudgetPermit, ControlBudgetRejection,
    ControlBudgetUsage, ControlCharge, ControlCommandCustody, ControlConnectionBudget,
    ControlConnectionCharge, ControlConnectionPermit, ControlJsonStorage, ControlMessageLimits,
};
pub use ss_security_budget::SsSecurityBudgetLimits;
mod io;
mod notifications;
mod rule_sets;
mod source;
mod startup;
pub use compile::{DnsConfigPreparation, RuntimeConfigPreparation};
pub use notifications::{ConfigurationReconcileChanges, ConfigurationReconcileNotifications};
pub use source::{
    ConfigurationSnapshotReader, ConfigurationSource, OwnedQuotaStorage, QuotaMemoryBudget,
    QuotaMemoryCredit, QuotaStorage, QuotaWriterFailure, RuleSetCacheDownload, SourceDisposition,
    SourcePersistError, SourcePersistenceNotifications, SourceWriteObservation, SourceWriteView,
    WeakQuotaStorage, MAX_RULE_SET_CACHE_BYTES,
};
use std::sync::Arc;
use zero_config::{ConfigError, RuntimeConfig};
use zero_router::{DomainDispatcher, RuleSet};

/// A borrowed RawValue refused a map containing serde_json's reserved tag.
/// The caller can retry with its original, budgeted owned decoder. The owned
/// decoder still applies serde_json's validation to the embedded raw text.
pub fn raw_json_requires_owned_decode(source: &serde_json::Error) -> bool {
    // serde_json does not expose the NestedRawValue code in its public API.
    source.is_data()
        && source
            .to_string()
            .starts_with("unsupported nesting of RawValue")
}

/// One actual resource preparation shared by traffic, bypass and DNS plans.
/// Clones retain the same compiled/mapped rule matchers and GeoIP database.
#[derive(Debug, Clone)]
pub struct PreparedRouting {
    pub router: Arc<RuleSet>,
    pub bypass: Arc<RuleSet>,
    pub dns_dispatch: Option<DomainDispatcher<String>>,
}
impl PreparedRouting {
    pub fn prepare(config: &RuntimeConfig) -> Result<Self, ConfigError> {
        let source = Arc::new(ConfigurationSource::default());
        startup::with_source(source.clone(), || Self::prepare_after_gate(config, &source)).map_err(
            |source| ConfigError::ReadConfig {
                path: "configuration resource preparation".into(),
                source,
            },
        )?
    }
    pub fn prepare_owned(
        config: &RuntimeConfig,
        source: &ConfigurationSource,
    ) -> Result<Self, ConfigError> {
        startup::confirm_closed().map_err(|source| ConfigError::ReadConfig {
            path: "configuration resource preparation".into(),
            source,
        })?;
        Self::prepare_after_gate(config, source)
    }
    fn prepare_after_gate(
        config: &RuntimeConfig,
        source: &ConfigurationSource,
    ) -> Result<Self, ConfigError> {
        source
            .ensure_resource_io_available()
            .map_err(|source| ConfigError::ReadConfig {
                path: "configuration resource preparation".into(),
                source,
            })?;
        config.validate()?;
        compile::prepare(config, &source.io)
    }
}

/// An inert, once-prepared input. No engine/proxy type crosses the runtime boundary.
#[derive(Debug)]
pub struct PreparedConfiguration {
    pub config: RuntimeConfig,
    pub source: Arc<ConfigurationSource>,
    pub routing: PreparedRouting,
}
impl PreparedConfiguration {
    pub fn prepare(config: RuntimeConfig) -> Result<Self, ConfigError> {
        Self::prepare_startup(config, Arc::new(ConfigurationSource::default()))
    }
    pub fn prepare_startup(
        config: RuntimeConfig,
        source: Arc<ConfigurationSource>,
    ) -> Result<Self, ConfigError> {
        startup::with_source(source.clone(), || {
            Self::prepare_after_gate(config, source.clone())
        })
        .map_err(|source| ConfigError::ReadConfig {
            path: "configuration startup".into(),
            source,
        })?
    }
    pub fn prepare_owned(
        config: RuntimeConfig,
        source: Arc<ConfigurationSource>,
    ) -> Result<Self, ConfigError> {
        startup::confirm_closed().map_err(|source| ConfigError::ReadConfig {
            path: "configuration resource preparation".into(),
            source,
        })?;
        Self::prepare_after_gate(config, source)
    }
    fn prepare_after_gate(
        mut config: RuntimeConfig,
        source: Arc<ConfigurationSource>,
    ) -> Result<Self, ConfigError> {
        config.runtime.apply_configured_profile();
        config.materialize_endpoints()?;
        let routing = PreparedRouting::prepare_after_gate(&config, &source)?;
        Ok(Self {
            config,
            routing,
            source,
        })
    }
}

fn with_cold_io<T>(
    prepare: impl FnOnce(&io::ConfigurationIo) -> Result<T, ConfigError>,
) -> Result<T, ConfigError> {
    let source = Arc::new(ConfigurationSource::default());
    startup::with_source(source.clone(), || prepare(&source.io)).map_err(|source| {
        ConfigError::ReadConfig {
            path: "configuration resource preparation".into(),
            source,
        }
    })?
}

/// Final observation before a new recipe is built, including restoration of a
/// cached last-good recipe after a cold material preparation failed.
pub(crate) fn confirm_preparation_io_closed() -> std::io::Result<()> {
    startup::confirm_closed()
}

#[cfg(test)]
#[path = "../tests/configuration.rs"]
mod tests;

use super::*;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WrappedRoles {
    Both,
    Stream,
    Datagram,
    Control,
}
/// Validated stream admission dimensions derived from `RuntimeOptionsConfig`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StreamBudget {
    pub(crate) hard_limit: NonZeroUsize,
    pub(crate) soft_limit: NonZeroUsize,
    pub(crate) borrowable: bool,
    pub(crate) max_opening: NonZeroUsize,
}

pub(crate) fn stream_budget_from_runtime(
    runtime: Option<&zero_config::RuntimeOptionsConfig>,
) -> Result<StreamBudget, zero_config::ConfigError> {
    let Some(runtime) = runtime else {
        let default = NonZeroUsize::new(256).expect("nonzero stream default");
        return Ok(StreamBudget {
            hard_limit: default,
            soft_limit: default,
            borrowable: false,
            max_opening: default,
        });
    };
    let soft_limit = NonZeroUsize::new(runtime.effective_native_stream_max_originals())
        .filter(|limit| limit.get() <= 65536)
        .ok_or_else(|| {
            zero_config::ConfigError::InvalidRuntime(
                "invalid taskless Stream original limit".into(),
            )
        })?;
    let hard_limit = NonZeroUsize::new(runtime.effective_native_stream_borrow_ceiling())
        .filter(|limit| limit.get() <= 65536)
        .ok_or_else(|| {
            zero_config::ConfigError::InvalidRuntime(
                "invalid taskless Stream borrow ceiling".into(),
            )
        })?;
    let max_opening = NonZeroUsize::new(runtime.effective_native_stream_max_opening_originals())
        .filter(|limit| limit.get() <= hard_limit.get())
        .ok_or_else(|| {
            zero_config::ConfigError::InvalidRuntime(
                "invalid taskless Stream opening burst limit".into(),
            )
        })?;
    Ok(StreamBudget {
        hard_limit,
        soft_limit,
        borrowable: runtime.native_stream_max_originals.is_none(),
        max_opening,
    })
}

pub(crate) struct Options<T> {
    pub(super) inner: Arc<T>,
    pub(super) cleanup_network: Option<Arc<crate::component::background::BackgroundNetwork>>,
    pub(super) endpoint: Destination,
    pub(super) dial: zero_traits::DialPolicy,
    pub(super) limit: NonZeroUsize,
    pub(super) soft_limit: NonZeroUsize,
    pub(super) borrowable: bool,
    pub(super) max_opening: Option<NonZeroUsize>,
    pub(super) node_dns: Option<zero_core::component::ComponentId>,
    pub(super) process: Option<(zero_core::component::ComponentId, std::time::Duration)>,
    pub(super) preparation_jobs: bool,
    pub(super) roles: WrappedRoles,
}
impl<T> Options<T> {
    /// Borrow the same protocol-owned immutable recipe, never a new executor.
    pub(crate) fn inner_options(&self) -> &T {
        &self.inner
    }

    pub(crate) fn new(
        inner: T,
        endpoint: Destination,
        dial: zero_traits::DialPolicy,
        limit: NonZeroUsize,
    ) -> Self {
        Self {
            inner: Arc::new(inner),
            cleanup_network: None,
            endpoint,
            dial,
            limit,
            soft_limit: limit,
            borrowable: false,
            max_opening: None,
            node_dns: None,
            process: None,
            preparation_jobs: false,
            roles: WrappedRoles::Both,
        }
    }

    pub(crate) fn with_budget(mut self, budget: StreamBudget) -> Self {
        self.limit = budget.hard_limit;
        self.soft_limit = budget.soft_limit;
        self.borrowable = budget.borrowable;
        self.max_opening = Some(budget.max_opening);
        self
    }

    /// Reuse the exact already-prepared custody options around a protocol's
    /// combined role recipe. This performs no decode or resource acquisition.
    pub(crate) fn map_inner<U>(self, map: impl FnOnce(Arc<T>) -> U) -> Options<U> {
        Options {
            inner: Arc::new(map(self.inner)),
            cleanup_network: self.cleanup_network,
            endpoint: self.endpoint,
            dial: self.dial,
            limit: self.limit,
            soft_limit: self.soft_limit,
            borrowable: self.borrowable,
            max_opening: self.max_opening,
            node_dns: self.node_dns,
            process: self.process,
            preparation_jobs: self.preparation_jobs,
            roles: self.roles,
        }
    }
    pub(crate) fn for_control_only(mut self) -> Self {
        self.roles = WrappedRoles::Control;
        self
    }
    pub(crate) fn for_datagram_only(mut self) -> Self {
        self.roles = WrappedRoles::Datagram;
        self
    }

    pub(crate) fn for_stream_only(mut self) -> Self {
        self.roles = WrappedRoles::Stream;
        self
    }

    /// Installed only by the actual protocol's owning preparation producer.
    pub(crate) fn with_preparation_jobs(mut self) -> Self {
        self.preparation_jobs = true;
        self
    }
    pub(crate) fn with_cleanup_network(
        mut self,
        network: Arc<crate::component::background::BackgroundNetwork>,
    ) -> Self {
        self.cleanup_network = Some(network);
        self
    }
    pub(crate) fn with_process(
        mut self,
        dependency: zero_core::component::ComponentId,
        startup: std::time::Duration,
    ) -> Self {
        self.process = Some((dependency, startup));
        self
    }
    pub(crate) fn with_node_dns(mut self, dependency: zero_core::component::ComponentId) -> Self {
        self.node_dns = Some(dependency);
        self
    }
}
impl<T> Clone for Options<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            cleanup_network: self.cleanup_network.clone(),
            endpoint: self.endpoint.clone(),
            dial: self.dial.clone(),
            limit: self.limit,
            soft_limit: self.soft_limit,
            borrowable: self.borrowable,
            max_opening: self.max_opening,
            node_dns: self.node_dns,
            process: self.process,
            preparation_jobs: self.preparation_jobs,
            roles: self.roles,
        }
    }
}

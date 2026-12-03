//! DNS server dispatch backed by the kernel's shared domain condition model.

use zero_config::DnsRcodeConfig;
use zero_router::DomainDispatcher;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsDispatchAction<'a> {
    Server(&'a str),
    Rcode(DnsRcodeConfig),
}

#[derive(Debug, Clone)]
pub(crate) struct DnsDispatcher {
    inner: DomainDispatcher<String>,
}

impl DnsDispatcher {
    pub(crate) fn new(inner: DomainDispatcher<String>) -> Self {
        Self { inner }
    }

    pub(crate) fn matches(&self, candidate: &DomainDispatcher<String>) -> bool {
        &self.inner == candidate
    }

    /// Select one dispatch action (named backend or synthetic RCODE). First-match-wins.
    pub(crate) fn select_action(&self, domain: &str) -> DnsDispatchAction<'_> {
        let target = self.inner.select(domain);
        match DnsRcodeConfig::from_dispatch_sentinel(target) {
            Some(rcode) => DnsDispatchAction::Rcode(rcode),
            None => DnsDispatchAction::Server(target),
        }
    }

    /// Select one named backend label for logging/observations.
    pub(crate) fn select(&self, domain: &str) -> &str {
        match self.select_action(domain) {
            DnsDispatchAction::Server(server) => server,
            DnsDispatchAction::Rcode(_) => "rcode",
        }
    }
}

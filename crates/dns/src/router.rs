//! DNS server dispatch backed by the kernel's shared domain condition model.

use zero_config::DnsRcodeConfig;
use zero_router::DomainDispatcher;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsDispatchAction<'a> {
    Server(&'a str),
    Rcode(DnsRcodeConfig),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DnsDispatchDecision<'a> {
    pub(crate) action: DnsDispatchAction<'a>,
    pub(crate) matched_dispatch_index: Option<usize>,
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

    /// Select one dispatch action together with the 0-based index of the
    /// matching dispatch rule, or `None` when falling through to `default_server`.
    pub(crate) fn select_action_trace(&self, domain: &str) -> DnsDispatchDecision<'_> {
        let matched = self.inner.select_trace(domain);
        let action = match DnsRcodeConfig::from_dispatch_sentinel(matched.target) {
            Some(rcode) => DnsDispatchAction::Rcode(rcode),
            None => DnsDispatchAction::Server(matched.target),
        };
        DnsDispatchDecision {
            action,
            matched_dispatch_index: matched.matched_rule_index,
        }
    }

    /// Select one dispatch action (named backend or synthetic RCODE). First-match-wins.
    pub(crate) fn select_action(&self, domain: &str) -> DnsDispatchAction<'_> {
        self.select_action_trace(domain).action
    }

    /// Select one named backend label for logging/observations.
    pub(crate) fn select(&self, domain: &str) -> &str {
        match self.select_action(domain) {
            DnsDispatchAction::Server(server) => server,
            DnsDispatchAction::Rcode(_) => "rcode",
        }
    }
}

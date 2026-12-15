//! Common rule model, compiler, ZRS codec, verifier, mmap view, and lookup API
//! for Zero matcher sets.
//!
//! This crate owns rule semantics and local immutable rule artifacts. It does
//! not own route actions, downloads, update scheduling, or adapters for
//! third-party rule formats.

mod compile;
mod error;
mod model;
mod normalize;
pub mod protocol;
mod query;
pub mod zrs;

pub use compile::RuleSetCompiler;
pub use error::CompileError;
pub use model::{
    CompileReport, CompiledRuleSet, Ipv4Range, Ipv6Range, Rule, RuleSet, DISPLAY_NAME_CAPACITY,
    DISPLAY_NAME_MAX_BYTES, MAX_RULES, MAX_RULE_VALUE_BYTES,
};
pub use normalize::clash_name_key;
pub use query::{PreparedRuleQuery, QueryError, RuleMatch, RuleMatcher};

impl RuleMatcher for CompiledRuleSet {
    fn lookup(&self, query: &PreparedRuleQuery) -> Option<RuleMatch> {
        CompiledRuleSet::lookup(self, query)
    }

    fn requires_process_name(&self) -> bool {
        !self.process_name.is_empty()
    }

    fn matches_process_name(&self, name: &str) -> bool {
        self.requires_process_name()
            && self
                .process_name
                .binary_search(&name.to_ascii_lowercase())
                .is_ok()
    }

    fn requires_clash_process_name(&self) -> bool {
        !self.clash_process_name.is_empty()
    }
    fn matches_clash_process_name(&self, name: &str) -> bool {
        self.requires_clash_process_name()
            && self
                .clash_process_name
                .binary_search(&clash_name_key(name))
                .is_ok()
    }

    fn requires_destination_ip(&self) -> bool {
        !self.ipv4_ranges().is_empty() || !self.ipv6_ranges().is_empty()
    }
}

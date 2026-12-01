//! Bounded traversal of the original exposed diagnostic graph, without ACKs.
use std::{collections::HashMap, error::Error, sync::Arc};
use zero_platform_tokio::contract::{ChannelError, Impact, RetainedError};

const MAX_CAUSE_DEPTH: usize = 64;

/// Standard transparent wrappers can delegate past a leaf's own severity.
/// Recover the actual node before asking for that node's source instead.
fn channel_node<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a ChannelError> {
    macro_rules! original {
        ($($ty:ty),+ $(,)?) => {
            $(if let Some(original) = error.downcast_ref::<$ty>() {
                return Some(original);
            })+
        };
    }
    original!(
        ChannelError,
        Arc<ChannelError>,
        Box<ChannelError>,
        Box<Arc<ChannelError>>,
        Arc<Box<ChannelError>>,
        Box<Box<ChannelError>>,
        Arc<Arc<ChannelError>>,
        RetainedError,
        Box<RetainedError>,
        Arc<RetainedError>,
    );
    None
}

/// A component wrapper cannot demote a retained Host-wide original.
pub fn safely_component_scoped(source: &ChannelError) -> bool {
    source.impact == Impact::Component && safe_component_source(source)
}

/// Inspect the exposed original error graph before wrapping in Component scope.
/// Host anywhere in this graph (or an uninspectably deep graph) is unsafe.
pub fn safe_component_source(source: &(dyn Error + 'static)) -> bool {
    fn inspect(
        source: &(dyn Error + 'static),
        mut remaining_depth: usize,
        checked: &mut HashMap<*const (), usize>,
    ) -> bool {
        let mut current: Option<&(dyn Error + 'static)> = Some(source);
        while let Some(error) = current {
            if remaining_depth == 0 {
                return false;
            }
            remaining_depth -= 1;
            let typed = channel_node(error);
            if typed.is_some_and(|error| error.impact == Impact::Host) {
                return false;
            }
            let error = typed.map_or(error, |original| original as &(dyn Error + 'static));
            if let Some((identity, branches)) =
                crate::component::instance::original_failure_branches(error)
            {
                if checked
                    .get(&identity)
                    .is_some_and(|checked_depth| *checked_depth <= remaining_depth)
                {
                    return true;
                }
                // Siblings own independent causes. A wide cleanup report has
                // the same depth allowance for each cause as a narrow one.
                if !branches
                    .iter()
                    .all(|branch| inspect(branch.as_ref(), remaining_depth, checked))
                {
                    return false;
                }
                // Memoize a Host-owned receiver only after all its children
                // passed. Cycles still hit the per-path depth limit.
                checked.insert(identity, remaining_depth);
                return true;
            }
            current = error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .map(|inner| inner as &(dyn Error + 'static))
                .or_else(|| error.source());
        }
        true
    }
    inspect(source, MAX_CAUSE_DEPTH, &mut HashMap::new())
}

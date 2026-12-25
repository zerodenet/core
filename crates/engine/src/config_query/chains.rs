//! The existing ordered DFS rendered directly, without chain/stack Vec copies.
use super::*;
use crate::plan::TargetKind;
use serde::ser::SerializeSeq;
pub(super) struct Chains<'v, 's>(pub &'v EngineConfigQuery<'s>, pub TargetId);
impl Serialize for Chains<'_, '_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_seq(None)?;
        walk(self.0, self.1, None, &mut out)?;
        out.end()
    }
}
struct Link<'a> {
    parent: Option<&'a Link<'a>>,
    id: TargetId,
}
impl Link<'_> {
    fn contains(&self, id: TargetId) -> bool {
        self.id == id || self.parent.is_some_and(|parent| parent.contains(id))
    }
    fn emit<S: SerializeSeq>(
        &self,
        query: &EngineConfigQuery<'_>,
        out: &mut S,
    ) -> Result<(), S::Error> {
        if let Some(parent) = self.parent {
            parent.emit(query, out)?;
        }
        out.serialize_element(query.tag(self.id))
    }
}
struct Chain<'v, 's, 'p> {
    query: &'v EngineConfigQuery<'s>,
    path: &'p Link<'p>,
}
impl Serialize for Chain<'_, '_, '_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_seq(None)?;
        self.path.emit(self.query, &mut out)?;
        out.end()
    }
}
struct RelayChain<'v, 's, 'p> {
    query: &'v EngineConfigQuery<'s>,
    path: &'p Link<'p>,
    hops: &'v [TargetId],
}
impl Serialize for RelayChain<'_, '_, '_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_seq(None)?;
        self.path.emit(self.query, &mut out)?;
        for &member_id in self.hops {
            emit_deterministic_hop(self.query, member_id, self.path, &mut out)?;
        }
        out.end()
    }
}
fn validate_deterministic_hop(
    query: &EngineConfigQuery<'_>,
    id: TargetId,
    visiting: &Link<'_>,
) -> bool {
    if visiting.contains(id) {
        return false;
    }
    let Some(target) = query.snapshot.plan().target(id) else {
        return false;
    };
    let next = Link {
        parent: Some(visiting),
        id,
    };
    match target.kind() {
        TargetKind::Outbound(_) => true,
        TargetKind::Selector(group) => validate_deterministic_hop(
            query,
            query
                .state
                .selector(id)
                .unwrap_or_else(|| group.initial_member()),
            &next,
        ),
        TargetKind::UrlTest(group) => validate_deterministic_hop(
            query,
            query
                .state
                .urltest(id)
                .map(|state| state.selected)
                .unwrap_or_else(|| group.initial_member()),
            &next,
        ),
        TargetKind::Relay(group) => group
            .chain()
            .iter()
            .all(|&member_id| validate_deterministic_hop(query, member_id, &next)),
        TargetKind::Fallback(_) | TargetKind::LoadBalance(_) => false,
    }
}
fn emit_deterministic_hop<S: SerializeSeq>(
    query: &EngineConfigQuery<'_>,
    id: TargetId,
    visiting: &Link<'_>,
    out: &mut S,
) -> Result<(), S::Error> {
    if visiting.contains(id) {
        return Ok(());
    }
    let Some(target) = query.snapshot.plan().target(id) else {
        return Ok(());
    };
    out.serialize_element(query.tag(id))?;
    let next = Link {
        parent: Some(visiting),
        id,
    };
    match target.kind() {
        TargetKind::Outbound(_) => Ok(()),
        TargetKind::Selector(group) => emit_deterministic_hop(
            query,
            query
                .state
                .selector(id)
                .unwrap_or_else(|| group.initial_member()),
            &next,
            out,
        ),
        TargetKind::UrlTest(group) => emit_deterministic_hop(
            query,
            query
                .state
                .urltest(id)
                .map(|state| state.selected)
                .unwrap_or_else(|| group.initial_member()),
            &next,
            out,
        ),
        TargetKind::Relay(group) => {
            for &member_id in group.chain() {
                emit_deterministic_hop(query, member_id, &next, out)?;
            }
            Ok(())
        }
        TargetKind::Fallback(_) | TargetKind::LoadBalance(_) => Ok(()),
    }
}
fn walk<S: SerializeSeq>(
    query: &EngineConfigQuery<'_>,
    id: TargetId,
    parent: Option<&Link<'_>>,
    out: &mut S,
) -> Result<(), S::Error> {
    let Some(target) = query.snapshot.plan().target(id) else {
        return Ok(());
    };
    if parent.is_some_and(|parent| parent.contains(id)) {
        return Ok(());
    }
    let path = Link { parent, id };
    match target.kind() {
        TargetKind::Outbound(_) => out.serialize_element(&Chain { query, path: &path }),
        TargetKind::Selector(group) => walk(
            query,
            query
                .state
                .selector(id)
                .unwrap_or_else(|| group.initial_member()),
            Some(&path),
            out,
        ),
        TargetKind::UrlTest(group) => walk(
            query,
            query
                .state
                .urltest(id)
                .map(|state| state.selected)
                .unwrap_or_else(|| group.initial_member()),
            Some(&path),
            out,
        ),
        TargetKind::Fallback(group) => {
            for id in group.members() {
                walk(query, *id, Some(&path), out)?;
            }
            Ok(())
        }
        TargetKind::LoadBalance(group) => {
            for id in group.members() {
                walk(query, *id, Some(&path), out)?;
            }
            Ok(())
        }
        // Match `plan::resolve::resolve_target_chains_inner`: expand each relay
        // hop deterministically in order, omitting the chain if any hop hits a
        // cycle, missing target, or non-deterministic candidate pool.
        TargetKind::Relay(group) => {
            if group
                .chain()
                .iter()
                .all(|&member_id| validate_deterministic_hop(query, member_id, &path))
            {
                out.serialize_element(&RelayChain {
                    query,
                    path: &path,
                    hops: group.chain(),
                })
            } else {
                Ok(())
            }
        }
    }
}

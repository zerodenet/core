//! Groups retain exact member instances and every external dependency edge.
//! Waves place independent top-level consumers together so unrelated
//! components retire concurrently without starving each other's shutdown budget.
use super::*;

pub(in crate::component::catalog) fn close_waves(
    nodes: &BTreeMap<ComponentInstanceId, Arc<ComponentSlot>>,
    loans: &crate::component::admission::borrowing::LoanEdges,
) -> Result<Vec<Vec<Vec<ComponentInstanceId>>>, ChannelError> {
    let mut membership = BTreeMap::new();
    let mut groups = BTreeMap::<ComponentInstanceId, Vec<ComponentInstanceId>>::new();
    for (&identity, slot) in nodes {
        let members = slot
            .lifecycle_group()
            .map_or_else(|| vec![identity], |group| group.to_vec());
        if members.iter().any(|member| !nodes.contains_key(member)) {
            return Err(invalid(
                Reason::StalePlan,
                "retirement cannot split an actual lifecycle group",
            ));
        }
        let owner = *members.first().unwrap();
        if let Some(previous) = groups.insert(owner, members.clone()) {
            if previous != members {
                return Err(invalid(
                    Reason::StalePlan,
                    "lifecycle group instances disagree",
                ));
            }
        }
        membership.insert(identity, owner);
    }
    // Track consumers that depend on each donor group so Kahn's algorithm
    // emits consumer-first waves without reversing.
    let mut dependents = BTreeMap::<ComponentInstanceId, BTreeSet<ComponentInstanceId>>::new();
    for &owner in groups.keys() {
        dependents.entry(owner).or_default();
    }
    for (&identity, slot) in nodes {
        let consumer = membership[&identity];
        for dependency in slot.dependency_instances().iter().copied().chain(
            loans
                .iter()
                .filter(|(from, _)| *from == identity)
                .map(|(_, to)| *to),
        ) {
            if let Some(&donor) = membership.get(&dependency) {
                if donor != consumer {
                    dependents.entry(donor).or_default().insert(consumer);
                }
            }
        }
    }
    let mut waves = Vec::new();
    while !dependents.is_empty() {
        let ready: Vec<_> = dependents
            .iter()
            .filter_map(|(owner, consumers)| consumers.is_empty().then_some(*owner))
            .collect();
        if ready.is_empty() {
            return Err(invalid(
                Reason::InvalidConfig,
                "retiring lifecycle groups contain an external dependency cycle",
            ));
        }
        let mut wave = Vec::with_capacity(ready.len());
        for owner in &ready {
            dependents.remove(owner);
            wave.push(groups.remove(owner).unwrap());
        }
        for consumers in dependents.values_mut() {
            for owner in &ready {
                consumers.remove(owner);
            }
        }
        waves.push(wave);
    }
    Ok(waves)
}

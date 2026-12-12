use super::*;

fn previous_snapshot(
    records: &[(&CacheKey, &CacheEntry)],
    now: Instant,
    limit: usize,
) -> Vec<(String, Vec<IpAddress>, u64)> {
    let mut grouped: BTreeMap<String, (Vec<IpAddress>, u64)> = BTreeMap::new();
    for (key, entry) in records {
        let ttl = entry.expires_at.duration_since(now).as_secs();
        let group = grouped
            .entry(key.domain.clone())
            .or_insert_with(|| (Vec::new(), ttl));
        group.0.extend(entry.addresses.iter().copied());
        group.1 = group.1.min(ttl);
    }
    grouped
        .into_iter()
        .take(limit)
        .map(|(domain, (addresses, ttl))| (domain, addresses, ttl))
        .collect()
}

#[test]
fn snapshot_matches_previous_aggregation_for_fixed_seed_permutations() {
    let now = Instant::now();
    let scope = QueryScope::new(DnsQueryRole::Default, 0);
    let records: Vec<_> = [
        ("m.test", false, 1, vec![IpAddress::V4([192, 0, 2, 1])], 90),
        ("a.test", false, 1, vec![], 40),
        ("m.test", true, 28, vec![IpAddress::V6([1; 16])], 10),
        ("z.test", false, 1, vec![IpAddress::V4([192, 0, 2, 2])], 60),
        (
            "a.test",
            true,
            28,
            vec![IpAddress::V6([2; 16]), IpAddress::V6([3; 16])],
            20,
        ),
        ("b.test", false, 1, vec![IpAddress::V4([192, 0, 2, 3])], 1),
    ]
    .into_iter()
    .map(|(domain, native_node, query_type, addresses, ttl)| {
        (
            CacheKey {
                native_node,
                scope,
                domain: domain.to_owned(),
                query_type,
            },
            CacheEntry {
                addresses,
                origin: Default::default(),
                raw_query: None,
                raw_response: None,
                stored_at: now,
                expires_at: now + Duration::from_secs(ttl),
                last_used: 0,
            },
        )
    })
    .collect();
    let mut order: Vec<_> = records.iter().map(|(key, entry)| (key, entry)).collect();
    // The first ordering at limit 1 explicitly evicts m.test at a.test and
    // encounters m.test again. Neither its addresses nor TTL may leak back in.
    for (scenario, indices, limit) in [
        ("evicted_domain_reappears", &[0, 1, 2][..], 1),
        (
            "selected_smaller_domain_aggregates_without_eviction",
            &[0, 1, 4][..],
            2,
        ),
        ("new_smaller_domain_evicts_largest", &[0, 3, 5][..], 2),
        ("largest_selected_domain_aggregates", &[1, 0, 2][..], 2),
        ("greater_domain_is_skipped", &[1, 5, 3][..], 2),
    ] {
        let ordered: Vec<_> = indices
            .iter()
            .map(|&index| (&records[index].0, &records[index].1))
            .collect();
        assert_eq!(
            snapshot_records(ordered.iter().copied(), now, limit),
            previous_snapshot(&ordered, now, limit),
            "scenario={scenario}"
        );
    }
    let mut seed = 0x5eed_cafe_u64;
    for permutation in 0..256 {
        for limit in [0, 1, 2, 3, 4, 5, usize::MAX] {
            assert_eq!(
                snapshot_records(order.iter().copied(), now, limit),
                previous_snapshot(&order, now, limit),
                "permutation={permutation}, limit={limit}"
            );
        }
        for end in (1..order.len()).rev() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            order.swap(end, (seed as usize) % (end + 1));
        }
    }
    assert!(snapshot_records(std::iter::empty(), now, usize::MAX).is_empty());
}

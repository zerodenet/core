use std::collections::BTreeMap;
use std::path::Path;
use zero_runtime::configuration::DnsConfigPreparation;

use zero_config::{DnsAnswerConfig, DnsConfig, DnsServerConfig};

fn config(cidr: &str, ttl_seconds: u64) -> DnsConfig {
    DnsConfig {
        servers: BTreeMap::from([("system".to_owned(), DnsServerConfig::System)]),
        default_server: "system".to_owned(),
        dispatch: Vec::new(),
        hosts: Default::default(),
        cache: None,
        reverse_mapping: None,
        answer: DnsAnswerConfig::FakeIp {
            cidr: cidr.to_owned(),
            ipv6_cidr: None,
            ttl_seconds,
            max_entries: Some(16),
            exclude_domains: Vec::new(),
        },
        policy: Default::default(),
    }
}

fn build(config: &DnsConfig, state_path: &Path) -> zero_dns::DnsSystem {
    let dispatch = config
        .compile_dispatch(&[], None)
        .expect("compile DNS dispatch");
    zero_dns::DnsSystem::build_with_egress_dispatch_and_state(
        Some(config),
        Some(dispatch),
        zero_platform_tokio::EgressInterfaceControl::default(),
        Some(state_path.to_path_buf()),
    )
    .expect("build persistent DNS")
}

#[tokio::test]
async fn restores_live_mapping_after_process_rebuild() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let config = config("198.18.0.0/24", 3_600);

    let first = build(&config, &path);
    let assigned = zero_traits::DnsResolver::resolve(&first, "Restart.Example.")
        .await
        .expect("allocate Fake-IP");
    assert_eq!(assigned, vec![zero_traits::IpAddress::V4([198, 18, 0, 1])]);
    drop(first);

    let restored = build(&config, &path);
    assert_eq!(
        restored
            .lookup_fake_ip_domain("restart.example")
            .await
            .as_deref(),
        Some("198.18.0.1")
    );
    assert_eq!(
        restored
            .lookup_fake_ip(&zero_traits::IpAddress::V4([198, 18, 0, 1]))
            .await
            .as_deref(),
        Some("restart.example")
    );
}

#[tokio::test]
async fn restores_latest_refresh_when_an_older_upsert_has_expired() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let config = config("198.18.0.0/24", 1);

    let first = build(&config, &path);
    zero_traits::DnsResolver::resolve(&first, "refresh.example")
        .await
        .expect("allocate first Fake-IP");
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    zero_traits::DnsResolver::resolve(&first, "refresh.example")
        .await
        .expect("refresh Fake-IP");
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    drop(first);

    let restored = build(&config, &path);
    assert_eq!(
        restored
            .lookup_fake_ip_domain("refresh.example")
            .await
            .as_deref(),
        Some("198.18.0.1")
    );
    assert_eq!(
        restored
            .fake_ip_stats()
            .await
            .expect("Fake-IP stats")
            .retired_addresses,
        0
    );
}

#[tokio::test]
async fn targeted_and_full_clear_are_persisted_atomically() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let config = config("198.18.0.0/24", 3_600);

    let first = build(&config, &path);
    zero_traits::DnsResolver::resolve(&first, "remove.example")
        .await
        .expect("allocate removed mapping");
    zero_traits::DnsResolver::resolve(&first, "keep.example")
        .await
        .expect("allocate retained mapping");
    let cleared = first
        .clear_fake_ip(zero_dns::FakeIpClearTarget::Domain(
            "REMOVE.EXAMPLE.".to_owned(),
        ))
        .await
        .expect("clear one mapping")
        .expect("Fake-IP enabled");
    assert_eq!(cleared.removed_mappings, 1);
    assert_eq!(cleared.removed_addresses, 1);
    assert_eq!(cleared.live_mappings, 1);
    assert_eq!(cleared.retired_addresses, 1);
    drop(first);

    let restored = build(&config, &path);
    assert_eq!(
        restored
            .fake_ip_stats()
            .await
            .expect("Fake-IP stats")
            .retired_addresses,
        1
    );
    assert!(restored
        .lookup_fake_ip_domain("remove.example")
        .await
        .is_none());
    assert_eq!(
        restored
            .lookup_fake_ip_domain("keep.example")
            .await
            .as_deref(),
        Some("198.18.0.2")
    );
    let cleared = restored
        .clear_fake_ip(zero_dns::FakeIpClearTarget::All)
        .await
        .expect("clear all mappings")
        .expect("Fake-IP enabled");
    assert_eq!(cleared.removed_mappings, 1);
    assert_eq!(cleared.live_mappings, 0);
    assert_eq!(cleared.retired_addresses, 2);
    drop(restored);

    let empty = build(&config, &path);
    assert_eq!(empty.fake_ip_stats().await.unwrap().live_mappings, 0);
    assert!(empty.lookup_fake_ip_domain("keep.example").await.is_none());
}

#[tokio::test]
async fn incompatible_pool_starts_with_an_empty_mapping_set() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let original = config("198.18.0.0/24", 3_600);
    let changed = config("198.19.0.0/24", 3_600);

    let first = build(&original, &path);
    zero_traits::DnsResolver::resolve(&first, "pool.example")
        .await
        .expect("allocate original Fake-IP");
    drop(first);

    let rebuilt = build(&changed, &path);
    assert!(rebuilt
        .lookup_fake_ip_domain("pool.example")
        .await
        .is_none());
    assert_eq!(
        zero_traits::DnsResolver::resolve(&rebuilt, "pool.example")
            .await
            .expect("allocate changed Fake-IP"),
        vec![zero_traits::IpAddress::V4([198, 19, 0, 1])]
    );
}

#[tokio::test]
async fn incompatible_hot_reload_replaces_the_persistent_allocator() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let original = config("198.18.0.0/24", 3_600);
    let changed = config("198.19.0.0/24", 3_600);
    let dns = build(&original, &path);

    zero_traits::DnsResolver::resolve(&dns, "reload-pool.example")
        .await
        .expect("allocate original Fake-IP");
    dns.reload(Some(&changed))
        .expect("replace allocator while old journal is open");
    assert_eq!(
        zero_traits::DnsResolver::resolve(&dns, "reload-pool.example")
            .await
            .expect("allocate reloaded Fake-IP"),
        vec![zero_traits::IpAddress::V4([198, 19, 0, 1])]
    );
    drop(dns);

    let restored = build(&changed, &path);
    assert_eq!(
        restored
            .lookup_fake_ip_domain("reload-pool.example")
            .await
            .as_deref(),
        Some("198.19.0.1")
    );
}

#[tokio::test]
async fn prepared_incompatible_reload_is_invisible_and_preserves_committed_journal_until_commit() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let original = config("198.18.0.0/24", 3_600);
    let changed = config("198.19.0.0/24", 3_600);
    let dns = build(&original, &path);

    zero_traits::DnsResolver::resolve(&dns, "rollback.example")
        .await
        .expect("allocate committed Fake-IP");
    let committed_journal = std::fs::read(&path).expect("read committed journal");
    let changed_dispatch = changed
        .compile_dispatch(&[], None)
        .expect("compile changed DNS dispatch");

    dns.prepare_reload_with_dispatch(Some(&changed), Some(changed_dispatch.clone()))
        .expect("prepare incompatible reload");
    assert_eq!(
        dns.lookup_fake_ip(&zero_traits::IpAddress::V4([198, 18, 0, 1]))
            .await
            .as_deref(),
        Some("rollback.example"),
        "a prepared candidate must not replace the committed resolver"
    );
    assert_eq!(
        std::fs::read(&path).expect("read journal after prepare"),
        committed_journal,
        "preparing an incompatible pool must not rewrite durable state"
    );

    dns.discard_prepared_reload();
    drop(dns);
    let restored = build(&original, &path);
    assert_eq!(
        restored
            .lookup_fake_ip(&zero_traits::IpAddress::V4([198, 18, 0, 1]))
            .await
            .as_deref(),
        Some("rollback.example"),
        "discarded candidate must preserve restart recovery"
    );

    restored
        .prepare_reload_with_dispatch(Some(&changed), Some(changed_dispatch))
        .expect("prepare committed replacement");
    restored
        .commit_prepared_reload()
        .expect("commit incompatible replacement");
    assert!(restored
        .lookup_fake_ip(&zero_traits::IpAddress::V4([198, 18, 0, 1]))
        .await
        .is_none());
    assert_eq!(
        zero_traits::DnsResolver::resolve(&restored, "replacement.example")
            .await
            .expect("allocate replacement Fake-IP"),
        vec![zero_traits::IpAddress::V4([198, 19, 0, 1])]
    );
    drop(restored);

    let committed = build(&changed, &path);
    assert_eq!(
        committed
            .lookup_fake_ip_domain("replacement.example")
            .await
            .as_deref(),
        Some("198.19.0.1")
    );
}

#[test]
fn rejects_a_second_live_owner_of_the_same_state() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let config = config("198.18.0.0/24", 3_600);
    let _first = build(&config, &path);
    let dispatch = config
        .compile_dispatch(&[], None)
        .expect("compile DNS dispatch");

    let error = zero_dns::DnsSystem::build_with_egress_dispatch_and_state(
        Some(&config),
        Some(dispatch),
        zero_platform_tokio::EgressInterfaceControl::default(),
        Some(path),
    )
    .expect_err("second owner must fail before serving Fake-IP answers");
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(error.to_string().contains("already owned"));
}

#[tokio::test]
async fn corrupt_state_is_quarantined_and_reinitialized() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    std::fs::write(&path, b"not-json\n").expect("write corrupt state");

    let dns = build(&config("198.18.0.0/24", 3_600), &path);
    assert_eq!(
        zero_traits::DnsResolver::resolve(&dns, "healthy.example")
            .await
            .expect("allocate after recovery"),
        vec![zero_traits::IpAddress::V4([198, 18, 0, 1])]
    );
    let quarantined = std::fs::read_dir(directory.path())
        .expect("list state directory")
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("fake-ip.jsonl.corrupt-")
        });
    assert!(
        quarantined,
        "corrupt state should remain available for diagnosis"
    );
}

#[tokio::test]
async fn expired_mapping_is_not_restored() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let config = config("198.18.0.0/24", 1);

    let first = build(&config, &path);
    zero_traits::DnsResolver::resolve(&first, "expired.example")
        .await
        .expect("allocate Fake-IP");
    drop(first);
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

    let rebuilt = build(&config, &path);
    assert!(rebuilt
        .lookup_fake_ip_domain("expired.example")
        .await
        .is_none());
    assert_eq!(
        rebuilt
            .fake_ip_stats()
            .await
            .expect("Fake-IP stats")
            .retired_addresses,
        1,
        "an expired persisted mapping must finish its retirement quarantine"
    );
    assert_eq!(
        zero_traits::DnsResolver::resolve(&rebuilt, "replacement.example")
            .await
            .expect("allocate around retired address"),
        vec![zero_traits::IpAddress::V4([198, 18, 0, 2])]
    );
}

#[tokio::test]
async fn migrates_v1_ipv4_state_into_dual_stack_v3_journal() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let expires_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 3_600_000;
    std::fs::write(
        &path,
        format!(
            "{{\"record\":\"header\",\"schema\":\"zero.dns.fake-ip.v1\",\"cidr\":\"198.18.0.0/24\",\"ttl_seconds\":3600,\"max_entries\":16,\"exclusions\":[]}}\n{{\"record\":\"upsert\",\"domain\":\"migrate.example\",\"ip\":[198,18,0,7],\"expires_at_unix_ms\":{expires_at_unix_ms}}}\n"
        ),
    )
    .expect("write legacy state");
    let mut config = config("198.18.0.0/24", 3_600);
    let DnsAnswerConfig::FakeIp { ipv6_cidr, .. } = &mut config.answer else {
        unreachable!()
    };
    *ipv6_cidr = Some("fd00::/120".to_owned());

    let dns = build(&config, &path);
    assert_eq!(
        dns.lookup_fake_ip(&zero_traits::IpAddress::V4([198, 18, 0, 7]))
            .await
            .as_deref(),
        Some("migrate.example")
    );
    let response = dns
        .answer_udp_query(&dns_query("migrate.example", 28))
        .await
        .expect("allocate migrated IPv6 mapping");
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    drop(dns);

    let journal = std::fs::read_to_string(path).expect("read migrated journal");
    assert!(journal
        .lines()
        .next()
        .unwrap()
        .contains("zero.dns.fake-ip.v3"));
    assert!(journal.contains("198.18.0.7"));
    assert!(journal.contains("fd00::"));
}

#[tokio::test]
async fn migrates_v2_state_into_retirement_aware_v3_journal() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let expires_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 3_600_000;
    std::fs::write(
        &path,
        format!(
            "{{\"record\":\"header\",\"schema\":\"zero.dns.fake-ip.v2\",\"cidr\":\"198.18.0.0/24\",\"ipv6_cidr\":null,\"ttl_seconds\":3600,\"max_entries\":16,\"exclusions\":[]}}\n{{\"record\":\"upsert\",\"domain\":\"migrate-v2.example\",\"ip\":\"198.18.0.9\",\"expires_at_unix_ms\":{expires_at_unix_ms}}}\n"
        ),
    )
    .expect("write v2 state");

    let dns = build(&config("198.18.0.0/24", 3_600), &path);
    assert_eq!(
        dns.lookup_fake_ip(&zero_traits::IpAddress::V4([198, 18, 0, 9]))
            .await
            .as_deref(),
        Some("migrate-v2.example")
    );
    drop(dns);

    let journal = std::fs::read_to_string(path).expect("read migrated journal");
    assert!(journal
        .lines()
        .next()
        .unwrap()
        .contains("zero.dns.fake-ip.v3"));
    assert!(journal.contains("198.18.0.9"));
}

#[tokio::test]
async fn quarantines_ambiguous_cross_domain_reuse_from_v2_state() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let expires_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 3_600_000;
    std::fs::write(
        &path,
        format!(
            "{{\"record\":\"header\",\"schema\":\"zero.dns.fake-ip.v2\",\"cidr\":\"198.18.0.0/24\",\"ipv6_cidr\":null,\"ttl_seconds\":3600,\"max_entries\":16,\"exclusions\":[]}}\n{{\"record\":\"upsert\",\"domain\":\"old.example\",\"ip\":\"198.18.0.1\",\"expires_at_unix_ms\":{expires_at_unix_ms}}}\n{{\"record\":\"upsert\",\"domain\":\"new.example\",\"ip\":\"198.18.0.1\",\"expires_at_unix_ms\":{expires_at_unix_ms}}}\n"
        ),
    )
    .expect("write ambiguous v2 state");

    let dns = build(&config("198.18.0.0/24", 3_600), &path);
    assert!(dns.lookup_fake_ip_domain("old.example").await.is_none());
    assert!(dns.lookup_fake_ip_domain("new.example").await.is_none());
    assert!(dns
        .lookup_fake_ip(&zero_traits::IpAddress::V4([198, 18, 0, 1]))
        .await
        .is_none());
    assert_eq!(
        dns.fake_ip_stats()
            .await
            .expect("Fake-IP stats")
            .retired_addresses,
        1
    );
    assert_eq!(
        zero_traits::DnsResolver::resolve(&dns, "replacement.example")
            .await
            .expect("allocate around ambiguous retired address"),
        vec![zero_traits::IpAddress::V4([198, 18, 0, 2])]
    );
}

#[tokio::test]
async fn restores_retired_address_after_admin_clear() {
    let directory = tempfile::tempdir().expect("state directory");
    let path = directory.path().join("fake-ip.jsonl");
    let config = config("198.18.0.0/24", 3_600);

    let first = build(&config, &path);
    let assigned = zero_traits::DnsResolver::resolve(&first, "removed.example")
        .await
        .expect("allocate Fake-IP");
    first
        .clear_fake_ip(zero_dns::FakeIpClearTarget::All)
        .await
        .expect("clear Fake-IP")
        .expect("Fake-IP enabled");
    drop(first);

    let restored = build(&config, &path);
    assert!(restored.lookup_fake_ip(&assigned[0]).await.is_none());
    assert_eq!(
        restored
            .fake_ip_stats()
            .await
            .expect("Fake-IP stats")
            .retired_addresses,
        1
    );
    assert_eq!(
        zero_traits::DnsResolver::resolve(&restored, "replacement.example")
            .await
            .expect("allocate replacement Fake-IP"),
        vec![zero_traits::IpAddress::V4([198, 18, 0, 2])]
    );
}

fn dns_query(domain: &str, query_type: u16) -> Vec<u8> {
    let mut query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in domain.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query
}

#[tokio::test]
async fn dual_stack_survives_reload_discard_and_reopen_with_both_retirements() {
    use zero_traits::IpAddress;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dual.jsonl");
    let mut original = config("198.18.0.0/24", 3600);
    if let DnsAnswerConfig::FakeIp { ipv6_cidr, .. } = &mut original.answer {
        *ipv6_cidr = Some("fd00::/120".into());
    }
    let dns = build(&original, &path);
    let live = [
        IpAddress::V4([198, 18, 0, 1]),
        IpAddress::V6("fd00::".parse::<std::net::Ipv6Addr>().unwrap().octets()),
    ];
    let retired = [
        IpAddress::V4([198, 18, 0, 2]),
        IpAddress::V6("fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets()),
    ];
    for name in ["live.example", "old.example"] {
        for kind in [1, 28, 1] {
            let reply = dns.answer_udp_query(&dns_query(name, kind)).await.unwrap();
            assert_eq!(&reply[6..8], &[0, 1]);
        }
    }
    dns.clear_fake_ip(zero_dns::FakeIpClearTarget::Address(retired[1]))
        .await
        .unwrap()
        .unwrap();
    dns.reload(Some(&original)).unwrap();
    let candidate = config("198.19.0.0/24", 3600);
    dns.prepare_reload_with_dispatch(
        Some(&candidate),
        Some(candidate.compile_dispatch(&[], None).unwrap()),
    )
    .unwrap();
    dns.discard_prepared_reload();
    for ip in live {
        assert_eq!(
            dns.lookup_fake_ip(&ip).await.as_deref(),
            Some("live.example")
        );
    }
    assert!(dns.close_standalone_fake_ip_journal().unwrap());
    drop(dns);
    let restarted = build(&original, &path);
    for ip in live {
        assert_eq!(
            restarted.lookup_fake_ip(&ip).await.as_deref(),
            Some("live.example")
        );
    }
    for ip in retired {
        assert!(restarted.lookup_fake_ip(&ip).await.is_none());
    }
    assert_eq!(
        restarted.fake_ip_stats().await.unwrap().retired_addresses,
        2
    );
    assert!(restarted.close_standalone_fake_ip_journal().unwrap());
}

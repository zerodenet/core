use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::persistence::{unix_time_ms, PersistedRetiredAddress};
use super::{duration_millis, AllocatorState, FakeIpCounters, RetiredAddress};

pub(super) fn expire_mappings(
    state: &mut AllocatorState,
    now: Instant,
    now_unix_ms: u64,
    retirement_ttl: Duration,
    stats: &FakeIpCounters,
) -> io::Result<()> {
    if !state.expiry.due(now) {
        return Ok(());
    }
    let mut next = crate::sweep::Sweep::default();
    let mut expired = Vec::new();
    for (domain, mapping) in &state.forward {
        if mapping.expires_at <= now {
            expired.push(domain.clone());
        } else {
            next.include(mapping.expires_at);
        }
    }
    let mut first_error = None;
    for domain in expired {
        match retire_domain(state, &domain, now, now_unix_ms, retirement_ttl) {
            Ok(_) => {
                stats.expirations.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        // On failure leave the old deadline due so retirement will retry.
        None => {
            state.expiry = next;
            Ok(())
        }
    }
}

pub(super) fn retire_domain(
    state: &mut AllocatorState,
    domain: &str,
    now: Instant,
    now_unix_ms: u64,
    retirement_ttl: Duration,
) -> io::Result<usize> {
    if state
        .persistence
        .as_ref()
        .is_some_and(|persistence| persistence.paused())
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "Fake-IP retirement is paused",
        ));
    }
    let Some(addresses) = state
        .forward
        .get(domain)
        .map(|mapping| mapping.addresses().collect::<Vec<_>>())
    else {
        return Ok(0);
    };
    let retirement = RetiredAddress {
        reusable_at: now + retirement_ttl,
        reusable_after_unix_ms: now_unix_ms.saturating_add(duration_millis(retirement_ttl)),
    };
    super::checkpoint::persist_retire(
        state,
        domain,
        &addresses,
        retirement.reusable_after_unix_ms,
    )?;
    retire_domain_in_memory(state, domain, retirement);
    Ok(addresses.len())
}

pub(super) fn retire_domain_in_memory(
    state: &mut AllocatorState,
    domain: &str,
    retirement: RetiredAddress,
) -> usize {
    let Some(mapping) = state.forward.remove(domain) else {
        return 0;
    };
    let addresses = mapping.addresses().collect::<Vec<_>>();
    state.reuse.include(retirement.reusable_at);
    for address in &addresses {
        state.reverse.remove(address);
        state.retired.insert(*address, retirement);
    }
    addresses.len()
}

pub(super) fn prune_retired(state: &mut AllocatorState, now: Instant) {
    state
        .reuse
        .prune(&mut state.retired, now, |entry| entry.reusable_at);
}

pub(super) fn restore_retired_addresses(
    state: &mut AllocatorState,
    ipv4_network: &ipnet::Ipv4Net,
    ipv6_network: Option<&ipnet::Ipv6Net>,
    retirement_ttl: Duration,
    retired: Vec<PersistedRetiredAddress>,
) -> io::Result<()> {
    let now_unix_ms = unix_time_ms()?;
    let now = Instant::now();
    for retired in retired {
        let in_pool = match retired.ip {
            IpAddr::V4(address) => {
                ipv4_network.contains(&address)
                    && address != ipv4_network.network()
                    && address != ipv4_network.broadcast()
            }
            IpAddr::V6(address) => ipv6_network.is_some_and(|network| network.contains(&address)),
        };
        if !in_pool || state.reverse.contains_key(&retired.ip) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Fake-IP state contains an invalid or live retired address",
            ));
        }
        let remaining_ms = retired
            .reusable_after_unix_ms
            .saturating_sub(now_unix_ms)
            .min(duration_millis(retirement_ttl));
        if remaining_ms == 0 {
            continue;
        }
        state
            .reuse
            .include(now + Duration::from_millis(remaining_ms));
        state.retired.insert(
            retired.ip,
            RetiredAddress {
                reusable_at: now + Duration::from_millis(remaining_ms),
                reusable_after_unix_ms: now_unix_ms.saturating_add(remaining_ms),
            },
        );
    }
    Ok(())
}

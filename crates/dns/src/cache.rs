//! Query-type-aware TTL cache with deterministic LRU eviction.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use zero_config::DnsCacheConfig;
use zero_traits::IpAddress;

use crate::coordinator::QueryScope;
use crate::message;
use crate::message::normalize_domain;
#[cfg(test)]
use crate::DnsQueryRole;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    native_node: bool,
    scope: QueryScope,
    domain: String,
    query_type: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CacheOrigin {
    pub(crate) server_tag: Option<String>,
    pub(crate) outbound: Option<String>,
    pub(crate) fallback_used: bool,
}

struct CacheEntry {
    addresses: Vec<IpAddress>,
    origin: CacheOrigin,
    raw_query: Option<crate::DnsWireResponse>,
    raw_response: Option<crate::DnsWireResponse>,
    stored_at: Instant,
    expires_at: Instant,
    last_used: u64,
}

pub(crate) struct DnsWireCacheValue {
    pub(crate) addresses: Vec<IpAddress>,
    pub(crate) origin: CacheOrigin,
    pub(crate) query: crate::DnsWireResponse,
    pub(crate) response: crate::DnsWireResponse,
    pub(crate) ttl_seconds: u32,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<CacheKey, CacheEntry>,
    clock: u64,
}

#[derive(Clone)]
pub(crate) struct DnsCache {
    native_node: bool,
    inner: Arc<DnsCacheInner>,
}

struct DnsCacheInner {
    metadata:
        std::sync::OnceLock<zero_platform_tokio::contract::component::PacketDriverMetadataView>,
    state: Mutex<CacheState>,
    max_entries: usize,
    max_ttl: Option<Duration>,
}

impl DnsCache {
    /// A distinct answer namespace under the same configured total LRU budget.
    pub(crate) fn isolated(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            native_node: true,
        }
    }
    pub(crate) fn new(config: &DnsCacheConfig) -> Self {
        Self {
            native_node: false,
            inner: Arc::new(DnsCacheInner {
                metadata: Default::default(),
                state: Mutex::new(CacheState::default()),
                max_entries: config.max_entries,
                max_ttl: config.max_ttl_seconds.map(Duration::from_secs),
            }),
        }
    }

    pub(crate) async fn clear(&self) -> usize {
        let mut state = self.inner.state.lock().await;
        let cleared = state.entries.len();
        state.entries.clear();
        state.entries.shrink_to_fit();
        cleared
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn get(
        &self,
        scope: QueryScope,
        domain: &str,
        query_type: u16,
    ) -> Option<Vec<IpAddress>> {
        self.get_with_origin(scope, domain, query_type)
            .await
            .map(|(addresses, _)| addresses)
    }

    pub(crate) async fn get_with_origin(
        &self,
        scope: QueryScope,
        domain: &str,
        query_type: u16,
    ) -> Option<(Vec<IpAddress>, CacheOrigin)> {
        let domain = normalize_domain(domain).ok()?;
        let key = CacheKey {
            native_node: self.native_node,
            scope,
            domain,
            query_type,
        };
        let _notifications;
        let mut state = self.inner.state.lock().await;
        _notifications = self
            .inner
            .metadata
            .get()
            .map(|metadata| metadata.notifications());
        let now = Instant::now();
        if state
            .entries
            .get(&key)
            .is_some_and(|entry| entry.expires_at <= now)
        {
            state.entries.remove(&key);
            return None;
        }
        state.clock = state.clock.wrapping_add(1);
        let clock = state.clock;
        let entry = state.entries.get_mut(&key)?;
        entry.last_used = clock;
        Some((entry.addresses.clone(), entry.origin.clone()))
    }

    pub(crate) async fn get_response_with_memory(
        &self,
        scope: QueryScope,
        domain: &str,
        query_type: u16,
        query: &[u8],
        memory: Option<&crate::DnsWireMemory>,
    ) -> std::io::Result<Option<crate::DnsWireResponse>> {
        if let Some(memory) = memory {
            self.bind_wire_memory(memory)?;
        }
        let Ok(domain) = normalize_domain(domain) else {
            return Ok(None);
        };
        let key = CacheKey {
            native_node: self.native_node,
            scope,
            domain,
            query_type,
        };
        let _notifications;
        let mut state = self.inner.state.lock().await;
        _notifications = self
            .inner
            .metadata
            .get()
            .map(|metadata| metadata.notifications());
        let now = Instant::now();
        if state
            .entries
            .get(&key)
            .is_some_and(|entry| entry.expires_at <= now)
        {
            state.entries.remove(&key);
            return Ok(None);
        }
        state.clock = state.clock.wrapping_add(1);
        let clock = state.clock;
        let (response, elapsed_seconds, remaining_seconds) = {
            let Some(entry) = state.entries.get(&key) else {
                return Ok(None);
            };
            let Some(cached_query) = entry.raw_query.as_deref() else {
                return Ok(None);
            };
            if cached_query.get(2..).is_none() || cached_query.get(2..) != query.get(2..) {
                return Ok(None);
            }
            (
                match entry.raw_response.clone() {
                    Some(response) => response,
                    None => return Ok(None),
                },
                now.saturating_duration_since(entry.stored_at)
                    .as_secs()
                    .min(u64::from(u32::MAX)) as u32,
                duration_seconds_ceiling(entry.expires_at.saturating_duration_since(now)),
            )
        };
        let mut response = response.mutable_copy(memory)?;
        if message::rewrite_response_ttls(
            response.as_mut(),
            elapsed_seconds,
            Some(remaining_seconds),
        )
        .is_err()
        {
            state.entries.remove(&key);
            return Ok(None);
        }
        let (Some(target), Some(id)) = (response.as_mut().get_mut(..2), query.get(..2)) else {
            return Ok(None);
        };
        target.copy_from_slice(id);
        state
            .entries
            .get_mut(&key)
            .expect("same cache membership guard")
            .last_used = clock;
        Ok(Some(response.freeze()?))
    }

    fn bind_wire_memory(&self, memory: &crate::DnsWireMemory) -> std::io::Result<()> {
        if let Err(view) = self.inner.metadata.set(memory.metadata.clone()) {
            if !self
                .inner
                .metadata
                .get()
                .is_some_and(|same| same.same_root(&view))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "DNS cache crossed its actual Host metadata Root",
                ));
            }
        }
        Ok(())
    }
    pub(crate) fn cap_wire_response_ttls(
        &self,
        response: crate::DnsWireResponse,
        memory: Option<&crate::DnsWireMemory>,
    ) -> std::io::Result<crate::DnsWireResponse> {
        if self.inner.max_ttl.is_none() {
            return Ok(response);
        }
        let mut changed = response.mutable_copy(memory)?;
        self.cap_response_ttls(changed.as_mut())?;
        changed.freeze()
    }
    pub(crate) fn cap_response_ttls(&self, response: &mut [u8]) -> std::io::Result<()> {
        let Some(max_ttl) = self.inner.max_ttl else {
            return Ok(());
        };
        let ttl_cap = max_ttl.as_secs().min(u64::from(u32::MAX)) as u32;
        message::rewrite_response_ttls(response, 0, Some(ttl_cap))
    }

    pub(crate) async fn inspect(&self, domain: &str) -> Option<(Vec<IpAddress>, u64)> {
        let domain = normalize_domain(domain).ok()?;
        let _notifications;
        let mut state = self.inner.state.lock().await;
        _notifications = self
            .inner
            .metadata
            .get()
            .map(|metadata| metadata.notifications());
        remove_expired(&mut state);
        let now = Instant::now();
        let matching = state
            .entries
            .iter()
            .filter(|(key, _)| key.domain == domain)
            .collect::<Vec<_>>();
        let ttl = matching
            .iter()
            .map(|(_, entry)| entry.expires_at.duration_since(now).as_secs())
            .min()?;
        let addresses = matching
            .into_iter()
            .flat_map(|(_, entry)| entry.addresses.iter().copied())
            .collect();
        Some((addresses, ttl))
    }

    pub(crate) async fn entries(&self, limit: usize) -> Vec<(String, Vec<IpAddress>, u64)> {
        let _notifications;
        let mut state = self.inner.state.lock().await;
        _notifications = self
            .inner
            .metadata
            .get()
            .map(|metadata| metadata.notifications());
        remove_expired(&mut state);
        let now = Instant::now();
        snapshot_entries(&state, now, limit)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn put(
        &self,
        scope: QueryScope,
        domain: &str,
        query_type: u16,
        addresses: Vec<IpAddress>,
        ttl_seconds: u32,
    ) {
        self.put_with_origin(
            scope,
            domain,
            query_type,
            addresses,
            CacheOrigin::default(),
            ttl_seconds,
        )
        .await;
    }

    pub(crate) async fn put_with_origin(
        &self,
        scope: QueryScope,
        domain: &str,
        query_type: u16,
        addresses: Vec<IpAddress>,
        origin: CacheOrigin,
        ttl_seconds: u32,
    ) {
        let Ok(domain) = normalize_domain(domain) else {
            return;
        };
        let effective_ttl = self
            .inner
            .max_ttl
            .map(|max| max.min(Duration::from_secs(u64::from(ttl_seconds))))
            .unwrap_or(Duration::from_secs(u64::from(ttl_seconds)));
        if effective_ttl.is_zero() {
            return;
        }
        self.put_entry(
            CacheKey {
                native_node: self.native_node,
                scope,
                domain,
                query_type,
            },
            addresses,
            origin,
            None,
            None,
            effective_ttl,
        )
        .await;
    }

    pub(crate) async fn put_response(
        &self,
        scope: QueryScope,
        domain: &str,
        query_type: u16,
        value: DnsWireCacheValue,
    ) {
        let Ok(domain) = normalize_domain(domain) else {
            return;
        };
        let effective_ttl = self
            .inner
            .max_ttl
            .map(|max| max.min(Duration::from_secs(u64::from(value.ttl_seconds))))
            .unwrap_or(Duration::from_secs(u64::from(value.ttl_seconds)));
        if effective_ttl.is_zero() {
            return;
        }
        self.put_entry(
            CacheKey {
                native_node: self.native_node,
                scope,
                domain,
                query_type,
            },
            value.addresses,
            value.origin,
            Some(value.query),
            Some(value.response),
            effective_ttl,
        )
        .await;
    }

    async fn put_entry(
        &self,
        key: CacheKey,
        addresses: Vec<IpAddress>,
        origin: CacheOrigin,
        raw_query: Option<crate::DnsWireResponse>,
        raw_response: Option<crate::DnsWireResponse>,
        effective_ttl: Duration,
    ) {
        let _notifications;
        let mut state = self.inner.state.lock().await;
        _notifications = self
            .inner
            .metadata
            .get()
            .map(|metadata| metadata.notifications());
        if !crate::coordinator::query_is_observed() {
            return;
        }
        remove_expired(&mut state);
        if !state.entries.contains_key(&key) && state.entries.len() >= self.inner.max_entries {
            if let Some(lru) = state
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
            {
                state.entries.remove(&lru);
            }
        }
        state.clock = state.clock.wrapping_add(1);
        let clock = state.clock;
        // Address-only refreshes must not carry forward raw wire bytes: doing
        // so would restart a response's age without receiving a fresh wire
        // response from the backend.
        let now = Instant::now();
        state.entries.insert(
            key,
            CacheEntry {
                addresses,
                origin,
                raw_query,
                raw_response,
                stored_at: now,
                expires_at: now + effective_ttl,
                last_used: clock,
            },
        );
    }
}

fn snapshot_entries(
    state: &CacheState,
    now: Instant,
    limit: usize,
) -> Vec<(String, Vec<IpAddress>, u64)> {
    snapshot_records(&state.entries, now, limit)
}

fn snapshot_records<'a>(
    entries: impl IntoIterator<Item = (&'a CacheKey, &'a CacheEntry)>,
    now: Instant,
    limit: usize,
) -> Vec<(String, Vec<IpAddress>, u64)> {
    if limit == 0 {
        return Vec::new();
    }

    let mut grouped: BTreeMap<&str, (Vec<IpAddress>, u64)> = BTreeMap::new();
    for (key, entry) in entries {
        let domain = key.domain.as_str();
        if grouped.len() == limit {
            let (&largest, _) = grouped.last_key_value().expect("nonzero limit");
            // The upper bound only decreases. Once a domain is skipped or
            // evicted, it cannot contribute to the final prefix.
            if domain > largest {
                continue;
            }
            if domain < largest && !grouped.contains_key(domain) {
                grouped.pop_last();
            }
        }
        let ttl = entry.expires_at.duration_since(now).as_secs();
        let group = grouped.entry(domain).or_insert_with(|| (Vec::new(), ttl));
        group.0.extend_from_slice(&entry.addresses);
        group.1 = group.1.min(ttl);
    }
    grouped
        .into_iter()
        .map(|(domain, (addresses, ttl))| (domain.to_owned(), addresses, ttl))
        .collect()
}

fn remove_expired(state: &mut CacheState) {
    let now = Instant::now();
    state.entries.retain(|_, entry| entry.expires_at > now);
}

fn duration_seconds_ceiling(duration: Duration) -> u32 {
    let seconds = duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() != 0));
    seconds.min(u64::from(u32::MAX)) as u32
}

#[cfg(test)]
mod tests;

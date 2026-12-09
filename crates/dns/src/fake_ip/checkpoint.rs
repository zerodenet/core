//! Borrowed complete durable state, fixed under the actual allocator guard.
//! Only a bounded pointer workspace is sorted; domains are never cloned.
use super::*;
use persistence::codec::{self, RecordRef};
use std::io::Write;
pub(super) struct Upsert<'a> {
    pub domain: &'a str,
    pub addresses: &'a [IpAddr],
    pub expires: u64,
}
pub(super) struct Retire<'a> {
    pub domain: &'a str,
    pub addresses: &'a [IpAddr],
    pub reusable_after: u64,
}
pub(super) struct Checkpoint<'a> {
    rows: Vec<(&'a String, &'a Mapping)>,
    retired: &'a HashMap<IpAddr, RetiredAddress>,
    upsert: Option<Upsert<'a>>,
    retire: Option<Retire<'a>>,
    extra_retired: Vec<(IpAddr, u64)>,
}
impl<'a> Checkpoint<'a> {
    pub fn new(
        state: &'a AllocatorState,
        upsert: Option<Upsert<'a>>,
        retire: Option<Retire<'a>>,
    ) -> io::Result<Self> {
        Self::from_maps(&state.forward, &state.retired, upsert, retire)
    }
    pub fn from_maps(
        forward: &'a HashMap<String, Mapping>,
        retired: &'a HashMap<IpAddr, RetiredAddress>,
        upsert: Option<Upsert<'a>>,
        retire: Option<Retire<'a>>,
    ) -> io::Result<Self> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(forward.len())
            .map_err(io::Error::other)?;
        rows.extend(forward.iter().filter(|(domain, _)| {
            !upsert
                .as_ref()
                .is_some_and(|update| update.domain == domain.as_str())
                && !retire
                    .as_ref()
                    .is_some_and(|update| update.domain == domain.as_str())
        }));
        rows.sort_by_key(|(_, mapping)| mapping.last_used);
        Ok(Self {
            rows,
            retired,
            upsert,
            retire,
            extra_retired: Vec::new(),
        })
    }
    pub fn encode(&self, metadata: &PersistenceMetadata, writer: &mut dyn Write) -> io::Result<()> {
        codec::write_record(
            writer,
            &RecordRef::Header {
                schema: persistence::SCHEMA,
                metadata,
            },
        )?;
        for (domain, mapping) in &self.rows {
            for ip in mapping.addresses() {
                codec::write_record(
                    writer,
                    &RecordRef::Upsert {
                        domain,
                        ip,
                        expires_at_unix_ms: mapping.expires_at_unix_ms,
                    },
                )?;
            }
        }
        if let Some(update) = &self.upsert {
            for ip in update.addresses {
                codec::write_record(
                    writer,
                    &RecordRef::Upsert {
                        domain: update.domain,
                        ip: *ip,
                        expires_at_unix_ms: update.expires,
                    },
                )?;
            }
        }
        for (ip, address) in self.retired {
            if !self
                .retire
                .as_ref()
                .is_some_and(|update| update.addresses.contains(ip))
            {
                codec::write_record(
                    writer,
                    &RecordRef::Retire {
                        ip: *ip,
                        reusable_after_unix_ms: address.reusable_after_unix_ms,
                    },
                )?;
            }
        }
        if let Some(update) = &self.retire {
            for ip in update.addresses {
                codec::write_record(
                    writer,
                    &RecordRef::Retire {
                        ip: *ip,
                        reusable_after_unix_ms: update.reusable_after,
                    },
                )?;
            }
        }
        for (ip, reusable_after_unix_ms) in &self.extra_retired {
            codec::write_record(
                writer,
                &RecordRef::Retire {
                    ip: *ip,
                    reusable_after_unix_ms: *reusable_after_unix_ms,
                },
            )?;
        }
        Ok(())
    }
    pub fn records(&self) -> usize {
        1 + self.extra_retired.len()
            + self
                .rows
                .iter()
                .map(|(_, row)| row.addresses().count())
                .sum::<usize>()
            + self
                .upsert
                .as_ref()
                .map_or(0, |update| update.addresses.len())
            + self
                .retired
                .keys()
                .filter(|ip| {
                    !self
                        .retire
                        .as_ref()
                        .is_some_and(|update| update.addresses.contains(ip))
                })
                .count()
            + self
                .retire
                .as_ref()
                .map_or(0, |update| update.addresses.len())
    }
}

pub(super) fn persist_upsert(
    state: &mut AllocatorState,
    domain: &str,
    addresses: &[IpAddr],
    expires: u64,
) -> io::Result<()> {
    persist_change(
        state,
        Some(Upsert {
            domain,
            addresses,
            expires,
        }),
        None,
    )
}
pub(super) fn persist_retire(
    state: &mut AllocatorState,
    domain: &str,
    addresses: &[IpAddr],
    reusable_after: u64,
) -> io::Result<()> {
    persist_change(
        state,
        None,
        Some(Retire {
            domain,
            addresses,
            reusable_after,
        }),
    )
}

mod clear;
mod size;
pub(super) use size::{persist_change, retired_record_bytes};

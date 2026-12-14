use super::*;

fn record_bytes(record: RecordRef<'_>) -> io::Result<usize> {
    codec::measured(|writer| codec::write_record(writer, &record))
}

pub(in crate::fake_ip) fn retired_record_bytes(ip: IpAddr, expiry: u64) -> io::Result<usize> {
    record_bytes(RecordRef::Retire {
        ip,
        reusable_after_unix_ms: expiry,
    })
}

fn overflow() -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        "Fake-IP checkpoint length overflow",
    )
}

pub(in crate::fake_ip) fn persist_change(
    state: &mut AllocatorState,
    upsert: Option<Upsert<'_>>,
    retire: Option<Retire<'_>>,
) -> io::Result<()> {
    let Some(persistence) = &state.persistence else {
        return Ok(());
    };
    let mut bytes = match state.checkpoint_bytes {
        Some(bytes) => bytes,
        None => persistence.checkpoint_bytes(&Checkpoint::new(state, None, None)?)?,
    };
    let mut remove = |domain| -> io::Result<()> {
        if let Some(old) = state.forward.get(domain) {
            for ip in old.addresses() {
                bytes = bytes
                    .checked_sub(record_bytes(RecordRef::Upsert {
                        domain,
                        ip,
                        expires_at_unix_ms: old.expires_at_unix_ms,
                    })?)
                    .ok_or_else(overflow)?;
            }
        }
        Ok(())
    };
    if let Some(update) = &upsert {
        remove(update.domain)?;
    }
    if let Some(update) = &retire {
        debug_assert!(upsert
            .as_ref()
            .is_none_or(|upsert| upsert.domain != update.domain));
        remove(update.domain)?;
    }
    let mut records = Vec::new();
    if let Some(update) = &upsert {
        records.extend(update.addresses.iter().map(|ip| RecordRef::Upsert {
            domain: update.domain,
            ip: *ip,
            expires_at_unix_ms: update.expires,
        }));
    }
    if let Some(update) = &retire {
        for &ip in update.addresses {
            if let Some(old) = state.retired.get(&ip) {
                bytes = bytes
                    .checked_sub(retired_record_bytes(ip, old.reusable_after_unix_ms)?)
                    .ok_or_else(overflow)?;
            }
            records.push(RecordRef::Retire {
                ip,
                reusable_after_unix_ms: update.reusable_after,
            });
        }
    }
    let appended = codec::measured(|writer| {
        for record in &records {
            codec::write_record(writer, record)?;
        }
        Ok(())
    })?;
    bytes = bytes.checked_add(appended).ok_or_else(overflow)?;
    // An eviction and the replacement address must commit atomically.
    let replace = upsert.is_some() && retire.is_some();
    persistence.commit_change(bytes, appended, replace, &records, || {
        Checkpoint::new(state, upsert, retire)
    })?;
    state.checkpoint_bytes = Some(bytes);
    Ok(())
}

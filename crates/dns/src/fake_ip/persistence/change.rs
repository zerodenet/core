//! Preflight the complete next checkpoint before appending any part of a change.
use super::super::checkpoint::Checkpoint;
use super::*;
impl FakeIpPersistence {
    pub(in crate::fake_ip) fn commit_change<'a>(
        &self,
        checkpoint: impl FnOnce() -> io::Result<Checkpoint<'a>>,
        records: &[codec::RecordRef<'_>],
    ) -> io::Result<()> {
        let _call = self.lease.begin()?;
        let append_bytes = codec::measured(|writer| {
            for record in records {
                write_record(writer, record)?;
            }
            Ok(())
        })?;
        let grant = self.lease.grant()?;
        let journal = self
            .lease
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.ensure_current(&journal, &grant)?;
        let total = journal.bytes.checked_add(append_bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::FileTooLarge,
                "Fake-IP append length overflow",
            )
        })?;
        drop(journal);
        // Every live row is represented in this generation's journal. Upserts
        // include BOTH families, and a retirement writes every removed address.
        // The next checkpoint is a subset of these records plus the append, so
        // the total is a conservative byte bound. Only sort and encode the full
        // state when that bound does not fit. JournalGrant checks the actual
        // file and exact encoded length before publishing either operation.
        if total > grant.max_bytes() {
            return self.replace_current(&grant, &checkpoint()?);
        }
        write_in_scope(&grant, || {
            grant.append(append_bytes, |writer| {
                codec::buffered(writer, append_bytes, |writer| {
                    for record in records {
                        write_record(writer, record)?;
                    }
                    Ok(())
                })
            })
        })?;
        let mut journal = self
            .lease
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        journal.bytes = total;
        journal.records = journal.records.saturating_add(records.len());
        Ok(())
    }
    pub(in crate::fake_ip) fn compact_checkpoint(
        &self,
        checkpoint: &Checkpoint<'_>,
    ) -> io::Result<()> {
        let _call = self.lease.begin()?;
        let grant = self.lease.grant()?;
        let journal = self
            .lease
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.ensure_current(&journal, &grant)?;
        drop(journal);
        self.replace_current(&grant, checkpoint)
    }

    // Caller holds the lease call fence, never its metadata mutex.
    fn replace_current(&self, grant: &JournalGrant, checkpoint: &Checkpoint<'_>) -> io::Result<()> {
        let bytes = self.checkpoint_bytes(checkpoint)?;
        write_in_scope(grant, || {
            grant.replace(bytes, |writer| {
                codec::buffered(writer, bytes, |writer| {
                    checkpoint.encode(&self.metadata, writer)
                })
            })
        })?;
        let mut journal = self
            .lease
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        journal.bytes = bytes;
        journal.records = checkpoint.records();
        Ok(())
    }
    pub(in crate::fake_ip) fn rebind_checkpoint(
        &mut self,
        checkpoint: &Checkpoint<'_>,
    ) -> io::Result<()> {
        let _call = self.lease.begin()?;
        let grant = self.lease.grant()?;
        let journal = self
            .lease
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let generation = journal
            .generation
            .checked_add(1)
            .ok_or_else(lease::generation_exhausted)?;
        if !self.lease.matches(&grant) {
            return Err(stale());
        }
        let bytes = codec::measured(|writer| checkpoint.encode(&self.metadata, writer))?;
        drop(journal);
        grant.replace(bytes, |writer| {
            codec::buffered(writer, bytes, |writer| {
                checkpoint.encode(&self.metadata, writer)
            })
        })?;
        let mut journal = self
            .lease
            .journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        journal.generation = generation;
        journal.ready = true;
        journal.bytes = bytes;
        journal.records = checkpoint.records();
        self.generation = generation;
        Ok(())
    }
    pub(in crate::fake_ip) fn checkpoint_bytes(
        &self,
        checkpoint: &Checkpoint<'_>,
    ) -> io::Result<usize> {
        codec::measured(|writer| checkpoint.encode(&self.metadata, writer))
    }
}
// The Host runs query tasks on its multithread runtime. Let Tokio hand
// off that worker during synchronous native I/O, without spawning a detached
// writer or releasing the allocator before the durable result is known.
// Standalone callers may be in a LocalSet or outside Tokio altogether.
fn write_in_scope(grant: &JournalGrant, write: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    if grant.host_scope().is_some()
        && tokio::runtime::Handle::try_current().is_ok_and(|handle| {
            handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        })
    {
        tokio::task::block_in_place(write)
    } else {
        write()
    }
}

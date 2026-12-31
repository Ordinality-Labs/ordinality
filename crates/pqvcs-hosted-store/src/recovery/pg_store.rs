#[cfg(feature = "postgres")]
use pqvcs_server_error::StorageFailure;

#[cfg(feature = "postgres")]
use crate::pool::{DurableTx, PooledClient};
#[cfg(feature = "postgres")]
use crate::{sha384, PgHostedStore, CORRUPT, MAX_ID_BYTES};

#[cfg(feature = "postgres")]
use super::types::{
    SealedJournalEntry, SealedSnapshot, SnapshotManifest, WrappedRecoveryKey, MAX_RECOVERY_BYTES,
    MAX_RECOVERY_JOURNAL_ENTRIES, MAX_STORED_JOURNAL_ENTRY_BYTES, SIGNATURE_LIMIT,
};
#[cfg(feature = "postgres")]
use super::workflow::{
    recovery_genesis, validate_wrapped_key, CustodyReceipt, ReadyRestore,
    RecoveryJournalDigestLookup, RecoveryJournalHead, RecoveryStore,
};

#[cfg(feature = "postgres")]
fn validate_entry(scope: &[u8; 48], entry: &SealedJournalEntry) -> Result<(), StorageFailure> {
    if &entry.scope != scope {
        return Err(StorageFailure::PermissionDenied);
    }
    if entry.sequence == 0
        || entry.key_version == 0
        || entry.ciphertext.is_empty()
        || entry.ciphertext.len() > MAX_RECOVERY_BYTES
        || entry.canonical_bytes().len() > MAX_STORED_JOURNAL_ENTRY_BYTES
    {
        return Err(StorageFailure::BoundsExceeded);
    }
    if sha384(&entry.canonical_bytes()) != entry.entry_hash {
        return Err(CORRUPT);
    }
    i64_exact(entry.sequence)?;
    i64_exact(entry.key_version)?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn validate_snapshot(scope: &[u8; 48], snapshot: &SealedSnapshot) -> Result<(), StorageFailure> {
    if &snapshot.manifest.scope != scope {
        return Err(StorageFailure::PermissionDenied);
    }
    if snapshot.manifest.schema_version != 1
        || snapshot.manifest.key_version == 0
        || snapshot.ciphertext.is_empty()
        || snapshot.ciphertext.len() > MAX_RECOVERY_BYTES
        || usize::try_from(snapshot.manifest.ciphertext_len).ok() != Some(snapshot.ciphertext.len())
        || sha384(&snapshot.ciphertext) != snapshot.manifest.ciphertext_digest
        || snapshot.signature.is_empty()
        || snapshot.signature.len() > SIGNATURE_LIMIT
    {
        return Err(StorageFailure::BoundsExceeded);
    }
    i64_exact(snapshot.manifest.sequence)?;
    i64_exact(snapshot.manifest.key_version)?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn validate_receipt(receipt: &CustodyReceipt) -> Result<(), StorageFailure> {
    if receipt.as_bytes().is_empty() || receipt.as_bytes().len() > SIGNATURE_LIMIT {
        Err(StorageFailure::BoundsExceeded)
    } else {
        Ok(())
    }
}

#[cfg(feature = "postgres")]
fn i64_exact(value: u64) -> Result<i64, StorageFailure> {
    i64::try_from(value).map_err(|_| StorageFailure::BoundsExceeded)
}

#[cfg(feature = "postgres")]
fn u64_exact(value: i64) -> Result<u64, StorageFailure> {
    u64::try_from(value).map_err(|_| CORRUPT)
}

#[cfg(feature = "postgres")]
fn array48(bytes: &[u8]) -> Result<[u8; 48], StorageFailure> {
    bytes.try_into().map_err(|_| CORRUPT)
}

#[cfg(feature = "postgres")]
fn lock_scope(tx: &mut DurableTx<'_>, scope: &[u8; 48]) -> Result<(), StorageFailure> {
    let lock = i64::from_be_bytes(scope[..8].try_into().map_err(|_| CORRUPT)?);
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock])?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn insert_genesis_head(tx: &mut DurableTx<'_>, scope: &[u8; 48]) -> Result<(), StorageFailure> {
    let hash = recovery_genesis(scope).to_vec();
    tx.execute(
        "INSERT INTO pqvcs_hosted_store.recovery_heads(scope_key,sequence,hash,writer_fence) VALUES($1,0,$2,0) ON CONFLICT(scope_key) DO NOTHING",
        &[&&scope[..], &hash],
    )?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn read_head_tx(
    tx: &mut DurableTx<'_>,
    scope: &[u8; 48],
) -> Result<(RecoveryJournalHead, u64), StorageFailure> {
    let row = tx.query_opt(
        "SELECT sequence,hash,writer_fence FROM pqvcs_hosted_store.recovery_heads WHERE scope_key=$1 FOR UPDATE",
        &[&&scope[..]],
    )?;
    let Some(row) = row else {
        return Ok((
            RecoveryJournalHead {
                sequence: 0,
                hash: recovery_genesis(scope),
            },
            0,
        ));
    };
    let sequence = u64_exact(row.get::<_, i64>(0))?;
    let hash = array48(&row.get::<_, Vec<u8>>(1))?;
    let writer_fence = u64_exact(row.get::<_, i64>(2))?;
    Ok((RecoveryJournalHead { sequence, hash }, writer_fence))
}

#[cfg(feature = "postgres")]
fn ensure_head_tx(
    tx: &mut DurableTx<'_>,
    scope: &[u8; 48],
) -> Result<(RecoveryJournalHead, u64), StorageFailure> {
    insert_genesis_head(tx, scope)?;
    read_head_tx(tx, scope)
}

#[cfg(feature = "postgres")]
fn entry_from_bytes(bytes: &[u8]) -> Result<SealedJournalEntry, StorageFailure> {
    let entry = SealedJournalEntry::decode(bytes).map_err(|_| CORRUPT)?;
    if entry.canonical_bytes() != bytes || sha384(bytes) != entry.entry_hash {
        return Err(CORRUPT);
    }
    Ok(entry)
}

#[cfg(feature = "postgres")]
fn snapshot_from_row(
    scope: &[u8; 48],
    snapshot_id: &[u8; 48],
    manifest_bytes: Vec<u8>,
    signature: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<SealedSnapshot, StorageFailure> {
    let manifest = SnapshotManifest::decode(&manifest_bytes).map_err(|_| CORRUPT)?;
    if manifest.canonical_bytes() != manifest_bytes || &manifest.id() != snapshot_id {
        return Err(CORRUPT);
    }
    let snapshot = SealedSnapshot {
        manifest,
        signature,
        ciphertext,
    };
    validate_snapshot(scope, &snapshot)?;
    Ok(snapshot)
}

#[cfg(feature = "postgres")]
fn key_matches(
    key: &WrappedRecoveryKey,
    previous: i64,
    wrapped: &[u8],
    receipt: &[u8],
) -> Result<bool, StorageFailure> {
    Ok(u64_exact(previous)? == key.previous_version
        && wrapped == key.wrapped_key
        && receipt == key.custody_receipt)
}

#[cfg(feature = "postgres")]
fn read_recovery_head_on(
    client: &mut PooledClient,
    scope: &[u8; 48],
) -> Result<RecoveryJournalHead, StorageFailure> {
    let row = client.query_opt(
        "SELECT sequence,hash FROM pqvcs_hosted_store.recovery_heads WHERE scope_key=$1",
        &[&&scope[..]],
    )?;
    let Some(row) = row else {
        return Ok(RecoveryJournalHead {
            sequence: 0,
            hash: recovery_genesis(scope),
        });
    };
    Ok(RecoveryJournalHead {
        sequence: u64_exact(row.get::<_, i64>(0))?,
        hash: array48(&row.get::<_, Vec<u8>>(1))?,
    })
}

#[cfg(feature = "postgres")]
fn read_recovery_journal_on(
    client: &mut PooledClient,
    scope: &[u8; 48],
    first: u64,
    last: u64,
) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
    if first == 0 || last < first {
        return Err(StorageFailure::BoundsExceeded);
    }
    let count = last - first + 1;
    if count > MAX_RECOVERY_JOURNAL_ENTRIES as u64 {
        return Err(StorageFailure::BoundsExceeded);
    }
    let first_i64 = i64_exact(first)?;
    let last_i64 = i64_exact(last)?;
    let rows = client.query(
        "SELECT sequence,entry FROM pqvcs_hosted_store.recovery_journal WHERE scope_key=$1 AND sequence>=$2 AND sequence<=$3 ORDER BY sequence",
        &[&&scope[..], &first_i64, &last_i64],
    )?;
    if rows.len() != usize::try_from(count).map_err(|_| StorageFailure::BoundsExceeded)? {
        return Err(CORRUPT);
    }
    let mut entries = Vec::with_capacity(rows.len());
    for (index, row) in rows.into_iter().enumerate() {
        let expected = first + index as u64;
        if u64_exact(row.get::<_, i64>(0))? != expected {
            return Err(CORRUPT);
        }
        let entry = entry_from_bytes(&row.get::<_, Vec<u8>>(1))?;
        validate_entry(scope, &entry)?;
        if entry.sequence != expected {
            return Err(CORRUPT);
        }
        entries.push(entry);
    }
    Ok(entries)
}

#[cfg(feature = "postgres")]
impl PgHostedStore {
    fn append_recovery_journal_inner(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
        coverage_digest: Option<&[u8; 48]>,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        validate_entry(&self.scope_key, entry)?;
        validate_receipt(receipt)?;
        let entry_bytes = entry.canonical_bytes();
        let receipt_bytes = receipt.as_bytes().to_vec();
        let sequence_i64 = i64_exact(entry.sequence)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let (head, _) = ensure_head_tx(&mut tx, &self.scope_key)?;
        if entry.sequence <= head.sequence {
            let row = tx.query_opt(
                "SELECT entry FROM pqvcs_hosted_store.recovery_journal WHERE scope_key=$1 AND sequence=$2",
                &[&&self.scope_key[..], &sequence_i64],
            )?;
            let exact = row
                .map(|row| entry_from_bytes(&row.get::<_, Vec<u8>>(0)))
                .transpose()?
                .as_ref()
                == Some(entry);
            if entry.sequence == head.sequence && exact {
                if let Some(digest) = coverage_digest {
                    tx.execute(
                        "INSERT INTO pqvcs_hosted_store.recovery_journal_digests(scope_key,coverage_digest,sequence) \
                         VALUES($1,$2,$3) ON CONFLICT(scope_key,coverage_digest) DO NOTHING",
                        &[&&self.scope_key[..], &&digest[..], &sequence_i64],
                    )?;
                }
                tx.commit()?;
                return Ok(head);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        if entry.sequence != head.sequence + 1 {
            return Err(StorageFailure::GenerationMismatch {
                expected: head.sequence + 1,
                actual: entry.sequence,
            });
        }
        if entry.previous_hash != head.hash {
            return Err(CORRUPT);
        }
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_journal(scope_key,sequence,entry_hash,entry,custody_receipt) VALUES($1,$2,$3,$4,$5)",
            &[&&self.scope_key[..], &sequence_i64, &&entry.entry_hash[..], &entry_bytes, &receipt_bytes],
        )?;
        let changed = tx.execute(
            "UPDATE pqvcs_hosted_store.recovery_heads SET sequence=$2,hash=$3 WHERE scope_key=$1",
            &[&&self.scope_key[..], &sequence_i64, &&entry.entry_hash[..]],
        )?;
        if changed != 1 {
            return Err(CORRUPT);
        }
        if let Some(digest) = coverage_digest {
            tx.execute(
                "INSERT INTO pqvcs_hosted_store.recovery_journal_digests(scope_key,coverage_digest,sequence) \
                 VALUES($1,$2,$3) ON CONFLICT(scope_key,coverage_digest) DO NOTHING",
                &[&&self.scope_key[..], &&digest[..], &sequence_i64],
            )?;
        }
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let stored =
            read_recovery_journal_on(&mut fresh, &self.scope_key, entry.sequence, entry.sequence)?;
        let new_head = read_recovery_head_on(&mut fresh, &self.scope_key)?;
        if stored.as_slice() != std::slice::from_ref(entry)
            || new_head.sequence != entry.sequence
            || new_head.hash != entry.entry_hash
        {
            return Err(CORRUPT);
        }
        Ok(new_head)
    }
}

#[cfg(feature = "postgres")]
impl RecoveryStore for PgHostedStore {
    fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
        let mut fresh = self.checkout()?;
        read_recovery_head_on(&mut fresh, &self.scope_key)
    }

    fn append_recovery_journal(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        self.append_recovery_journal_inner(entry, receipt, None)
    }

    fn append_recovery_journal_with_digest(
        &mut self,
        entry: &SealedJournalEntry,
        receipt: &CustodyReceipt,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalHead, StorageFailure> {
        self.append_recovery_journal_inner(entry, receipt, Some(coverage_digest))
    }

    fn lookup_recovery_journal_digest(
        &mut self,
        coverage_digest: &[u8; 48],
    ) -> Result<RecoveryJournalDigestLookup, StorageFailure> {
        let mut fresh = self.checkout()?;
        let row = fresh.query_one(
            "SELECT \
             (SELECT sequence FROM pqvcs_hosted_store.recovery_journal_digests WHERE scope_key=$1 AND coverage_digest=$2), \
             (SELECT MIN(sequence) FROM pqvcs_hosted_store.recovery_journal_digests WHERE scope_key=$1)",
            &[&&self.scope_key[..], &&coverage_digest[..]],
        )?;
        let matched_sequence = row.get::<_, Option<i64>>(0).map(u64_exact).transpose()?;
        let lowest_indexed_sequence = row.get::<_, Option<i64>>(1).map(u64_exact).transpose()?;
        if matched_sequence == Some(0) || lowest_indexed_sequence == Some(0) {
            return Err(CORRUPT);
        }
        Ok(RecoveryJournalDigestLookup {
            matched_sequence,
            lowest_indexed_sequence,
        })
    }

    fn record_recovery_journal_digests(
        &mut self,
        entries: &[([u8; 48], u64)],
    ) -> Result<(), StorageFailure> {
        if entries.is_empty() {
            return Ok(());
        }
        if entries.len() > MAX_RECOVERY_JOURNAL_ENTRIES {
            return Err(StorageFailure::BoundsExceeded);
        }
        let mut digests = Vec::with_capacity(entries.len());
        let mut sequences = Vec::with_capacity(entries.len());
        for (digest, sequence) in entries {
            if *sequence == 0 {
                return Err(StorageFailure::BoundsExceeded);
            }
            digests.push(digest.as_slice());
            sequences.push(i64_exact(*sequence)?);
        }
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_journal_digests(scope_key,coverage_digest,sequence) \
             SELECT $1,u.coverage_digest,u.sequence \
             FROM unnest($2::bytea[],$3::bigint[]) AS u(coverage_digest,sequence) \
             ON CONFLICT(scope_key,coverage_digest) DO NOTHING",
            &[&&self.scope_key[..], &digests, &sequences],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn store_recovery_snapshot(
        &mut self,
        snapshot: &SealedSnapshot,
        receipt: &CustodyReceipt,
    ) -> Result<[u8; 48], StorageFailure> {
        validate_snapshot(&self.scope_key, snapshot)?;
        validate_receipt(receipt)?;
        let id = snapshot.manifest.id();
        let manifest_bytes = snapshot.manifest.canonical_bytes();
        let receipt_bytes = receipt.as_bytes().to_vec();
        let sequence_i64 = i64_exact(snapshot.manifest.sequence)?;
        let key_version_i64 = i64_exact(snapshot.manifest.key_version)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let existing = tx.query_opt(
            "SELECT manifest,signature,ciphertext FROM pqvcs_hosted_store.recovery_snapshots WHERE scope_key=$1 AND snapshot_id=$2",
            &[&&self.scope_key[..], &&id[..]],
        )?;
        if let Some(row) = existing {
            let stored =
                snapshot_from_row(&self.scope_key, &id, row.get(0), row.get(1), row.get(2))?;
            if stored == *snapshot {
                tx.commit()?;
                return Ok(id);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        let (head, _) = ensure_head_tx(&mut tx, &self.scope_key)?;
        if head.sequence != snapshot.manifest.sequence {
            return Err(StorageFailure::GenerationMismatch {
                expected: head.sequence,
                actual: snapshot.manifest.sequence,
            });
        }
        if head.hash != snapshot.manifest.journal_head {
            return Err(CORRUPT);
        }
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_snapshots(scope_key,snapshot_id,sequence,key_version,manifest,signature,ciphertext,custody_receipt) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            &[&&self.scope_key[..], &&id[..], &sequence_i64, &key_version_i64, &manifest_bytes, &snapshot.signature, &snapshot.ciphertext, &receipt_bytes],
        )?;
        tx.commit()?;
        let _hold = self.hold_for_independent_verification(client);
        match self.load_recovery_snapshot(&id)? {
            Some(stored) if stored == *snapshot => Ok(id),
            _ => Err(CORRUPT),
        }
    }

    fn load_recovery_snapshot(
        &mut self,
        snapshot_id: &[u8; 48],
    ) -> Result<Option<SealedSnapshot>, StorageFailure> {
        let mut fresh = self.checkout()?;
        let row = fresh.query_opt(
            "SELECT manifest,signature,ciphertext FROM pqvcs_hosted_store.recovery_snapshots WHERE scope_key=$1 AND snapshot_id=$2",
            &[&&self.scope_key[..], &&snapshot_id[..]],
        )?;
        row.map(|row| {
            snapshot_from_row(
                &self.scope_key,
                snapshot_id,
                row.get(0),
                row.get(1),
                row.get(2),
            )
        })
        .transpose()
    }

    fn read_recovery_journal(
        &mut self,
        first: u64,
        last: u64,
    ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
        let mut fresh = self.checkout()?;
        read_recovery_journal_on(&mut fresh, &self.scope_key, first, last)
    }

    fn record_recovery_key_rotation(
        &mut self,
        key: &WrappedRecoveryKey,
    ) -> Result<(), StorageFailure> {
        if validate_wrapped_key(&self.scope_key, key).is_err() {
            return Err(StorageFailure::BoundsExceeded);
        }
        let version_i64 = i64_exact(key.version)?;
        let previous_i64 = i64_exact(key.previous_version)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let existing = tx.query_opt(
            "SELECT previous_version,wrapped_key,custody_receipt FROM pqvcs_hosted_store.recovery_keys WHERE scope_key=$1 AND version=$2",
            &[&&self.scope_key[..], &version_i64],
        )?;
        if let Some(row) = existing {
            if key_matches(
                key,
                row.get(0),
                &row.get::<_, Vec<u8>>(1),
                &row.get::<_, Vec<u8>>(2),
            )? {
                tx.commit()?;
                return Ok(());
            }
            return Err(StorageFailure::AlreadyExists);
        }
        let latest = tx
            .query_one(
                "SELECT max(version) FROM pqvcs_hosted_store.recovery_keys WHERE scope_key=$1",
                &[&&self.scope_key[..]],
            )?
            .get::<_, Option<i64>>(0);
        if let Some(latest) = latest
            && key.previous_version != u64_exact(latest)?
        {
            return Err(StorageFailure::GenerationMismatch {
                expected: u64_exact(latest)?,
                actual: key.previous_version,
            });
        }
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_keys(scope_key,version,previous_version,wrapped_key,custody_receipt) VALUES($1,$2,$3,$4,$5)",
            &[&&self.scope_key[..], &version_i64, &previous_i64, &key.wrapped_key, &key.custody_receipt],
        )?;
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let row = fresh
            .query_opt(
                "SELECT previous_version,wrapped_key,custody_receipt FROM pqvcs_hosted_store.recovery_keys WHERE scope_key=$1 AND version=$2",
                &[&&self.scope_key[..], &version_i64],
            )?
            .ok_or(CORRUPT)?;
        if key_matches(
            key,
            row.get(0),
            &row.get::<_, Vec<u8>>(1),
            &row.get::<_, Vec<u8>>(2),
        )? {
            Ok(())
        } else {
            Err(CORRUPT)
        }
    }

    fn begin_quarantine_restore(
        &mut self,
        restore_id: &[u8],
        snapshot_id: &[u8; 48],
    ) -> Result<u64, StorageFailure> {
        if restore_id.is_empty() || restore_id.len() > MAX_ID_BYTES {
            return Err(StorageFailure::BoundsExceeded);
        }
        let restore = restore_id.to_vec();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let _ = ensure_head_tx(&mut tx, &self.scope_key)?;
        let existing = tx.query_opt(
            "SELECT snapshot_id,fence,status FROM pqvcs_hosted_store.recovery_restores WHERE scope_key=$1 AND restore_id=$2 FOR UPDATE",
            &[&&self.scope_key[..], &restore],
        )?;
        if let Some(row) = existing {
            let stored_id = array48(&row.get::<_, Vec<u8>>(0))?;
            let fence = u64_exact(row.get::<_, i64>(1))?;
            let status = row.get::<_, i16>(2);
            if stored_id == *snapshot_id && (status == 0 || status == 1) {
                tx.commit()?;
                return Ok(fence);
            }
            return Err(StorageFailure::AlreadyExists);
        }
        let fence = crate::fresh_fence(&mut tx)?;
        let fence_i64 = i64_exact(fence)?;
        let changed = tx.execute(
            "UPDATE pqvcs_hosted_store.recovery_heads SET writer_fence=$2 WHERE scope_key=$1",
            &[&&self.scope_key[..], &fence_i64],
        )?;
        if changed != 1 {
            return Err(CORRUPT);
        }
        tx.execute(
            "INSERT INTO pqvcs_hosted_store.recovery_restores(scope_key,restore_id,snapshot_id,fence,status) VALUES($1,$2,$3,$4,0)",
            &[&&self.scope_key[..], &restore, &&snapshot_id[..], &fence_i64],
        )?;
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let row = fresh.query_one(
            "SELECT fence FROM pqvcs_hosted_store.recovery_restores WHERE scope_key=$1 AND restore_id=$2 AND snapshot_id=$3 AND status=0",
            &[&&self.scope_key[..], &restore, &&snapshot_id[..]],
        )?;
        if u64_exact(row.get::<_, i64>(0))? == fence {
            Ok(fence)
        } else {
            Err(CORRUPT)
        }
    }

    fn mark_quarantine_restore_checked(
        &mut self,
        ready: &ReadyRestore,
    ) -> Result<(), StorageFailure> {
        if ready.restore_id.is_empty()
            || ready.restore_id.len() > MAX_ID_BYTES
            || ready.fence == 0
            || ready.key_version == 0
        {
            return Err(StorageFailure::BoundsExceeded);
        }
        i64_exact(ready.sequence)?;
        i64_exact(ready.key_version)?;
        let sequence_i64 = i64_exact(ready.sequence)?;
        let key_version_i64 = i64_exact(ready.key_version)?;
        let restore = ready.restore_id.clone();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let (_, writer_fence) = read_head_tx(&mut tx, &self.scope_key)?;
        let row = tx
            .query_opt(
                "SELECT snapshot_id,fence,status,sequence,key_version,evidence_digest FROM pqvcs_hosted_store.recovery_restores WHERE scope_key=$1 AND restore_id=$2 FOR UPDATE",
                &[&&self.scope_key[..], &restore],
            )?
            .ok_or(StorageFailure::NotFound)?;
        if array48(&row.get::<_, Vec<u8>>(0))? != ready.snapshot_id {
            return Err(StorageFailure::AlreadyExists);
        }
        if u64_exact(row.get::<_, i64>(1))? != ready.fence {
            return Err(StorageFailure::FenceMismatch {
                expected: ready.fence,
                actual: u64_exact(row.get::<_, i64>(1))?,
            });
        }
        let status = row.get::<_, i16>(2);
        if status == 1 {
            let sequence_matches =
                row.get::<_, Option<i64>>(3).map(u64_exact).transpose()? == Some(ready.sequence);
            let key_matches =
                row.get::<_, Option<i64>>(4).map(u64_exact).transpose()? == Some(ready.key_version);
            let evidence_matches =
                row.get::<_, Option<Vec<u8>>>(5).as_deref() == Some(&ready.evidence_digest[..]);
            if sequence_matches && key_matches && evidence_matches {
                tx.commit()?;
                return Ok(());
            }
            return Err(StorageFailure::AlreadyExists);
        }
        if status != 0 {
            return Err(CORRUPT);
        }
        if writer_fence != ready.fence {
            return Err(StorageFailure::FenceMismatch {
                expected: ready.fence,
                actual: writer_fence,
            });
        }
        tx.execute(
            "UPDATE pqvcs_hosted_store.recovery_restores SET status=1,sequence=$3,key_version=$4,evidence_digest=$5 WHERE scope_key=$1 AND restore_id=$2 AND status=0",
            &[&&self.scope_key[..], &restore, &sequence_i64, &key_version_i64, &&ready.evidence_digest[..]],
        )?;
        tx.commit()?;
        Ok(())
    }
}

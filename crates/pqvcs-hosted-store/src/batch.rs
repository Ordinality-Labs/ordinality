//! Batched SQL planning and verification helpers for [`crate::PgHostedStore`].

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::{CreateExclusiveOutcome, FenceToken, StoragePath};
use pqvcs_wire::sha384;

use crate::{
    check_file, verify_created_batch_metadata, ExpectedBatchObject, ObservedBatchRow,
    PgHostedStore, CORRUPT, UNAVAILABLE, VERIFY_CREATED_BATCH_SQL,
};

impl PgHostedStore {
    pub(crate) fn barriers(&self, directories: &[&StoragePath]) -> Result<(), StorageFailure> {
        let prefixes = deduplicate_barrier_prefixes(directories);
        if prefixes.is_empty() {
            return Ok(());
        }
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let rows = tx.query(
            INSERT_BARRIERS_BATCH_SQL,
            &[&&self.scope_key[..], &prefixes],
        )?;
        let barrier_ids: Vec<i64> = rows.into_iter().map(|row| row.get(0)).collect();
        if barrier_ids.len() != prefixes.len() {
            return Err(CORRUPT);
        }
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let found_count: i64 = fresh
            .query_one(
                VERIFY_BARRIERS_BATCH_SQL,
                &[&&self.scope_key[..], &barrier_ids],
            )?
            .get(0);
        if usize::try_from(found_count).ok() == Some(barrier_ids.len()) {
            Ok(())
        } else {
            Err(UNAVAILABLE)
        }
    }

    pub(crate) fn create_exclusive_batch_impl(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let plan = plan_exclusive_batch(items, self.config.max_object_bytes)?;

        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;

        let chunk_digests: Vec<&[u8]> = plan
            .unique_chunks
            .iter()
            .map(|(digest, _)| digest.as_slice())
            .collect();
        let chunk_bodies: Vec<&[u8]> = plan.unique_chunks.iter().map(|(_, body)| *body).collect();
        let inserted_chunks = tx.execute(
            INSERT_CHUNKS_BATCH_SQL,
            &[&&self.scope_key[..], &chunk_digests, &chunk_bodies],
        )?;
        let expected_chunks = u64::try_from(plan.unique_chunks.len()).map_err(|_| CORRUPT)?;
        if inserted_chunks < expected_chunks {
            let rows = tx.query(
                VERIFY_EXISTING_CHUNKS_SQL,
                &[&&self.scope_key[..], &chunk_digests],
            )?;
            let observed: Vec<(Vec<u8>, i32)> = rows
                .into_iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect();
            verify_existing_chunk_lengths(&plan.unique_chunks, &observed)?;
        } else if inserted_chunks != expected_chunks {
            return Err(CORRUPT);
        }

        let object_count =
            i64::try_from(plan.unique_objects.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
        let fence_rows = tx.query(ALLOCATE_FENCES_BATCH_SQL, &[&object_count])?;
        if fence_rows.len() != plan.unique_objects.len() {
            return Err(CORRUPT);
        }
        let mut fences = Vec::with_capacity(fence_rows.len());
        let mut fence_bytes = Vec::with_capacity(fence_rows.len());
        for row in fence_rows {
            let value: i64 = row.get(0);
            let fence = u64::try_from(value).map_err(|_| StorageFailure::BoundsExceeded)?;
            fences.push(fence);
            fence_bytes.push(fence.to_be_bytes().to_vec());
        }

        let obj_paths: Vec<&[u8]> = plan
            .unique_objects
            .iter()
            .map(|entry| entry.path_bytes.as_slice())
            .collect();
        let obj_digests: Vec<&[u8]> = plan
            .unique_objects
            .iter()
            .map(|entry| entry.digest.as_slice())
            .collect();
        let inserted_rows = tx.query(
            INSERT_OBJECTS_BATCH_SQL,
            &[
                &&self.scope_key[..],
                &&0u64.to_be_bytes()[..],
                &obj_paths,
                &obj_digests,
                &fence_bytes,
            ],
        )?;
        let inserted_paths: Vec<Vec<u8>> =
            inserted_rows.into_iter().map(|row| row.get(0)).collect();
        let (outcomes, created) =
            reconcile_batch_outcomes(plan.input_len, plan.unique_objects, &fences, inserted_paths)?;

        if created.is_empty() {
            return Ok(outcomes);
        }

        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let created_paths: Vec<Vec<u8>> = created
            .iter()
            .map(|entry| entry.path_bytes.clone())
            .collect();
        let rows = fresh.query(
            VERIFY_CREATED_BATCH_SQL,
            &[&&self.scope_key[..], &created_paths],
        )?;
        let observed: Vec<ObservedBatchRow> = rows
            .into_iter()
            .map(|row| ObservedBatchRow {
                path_bytes: row.get(0),
                generation: row.get(1),
                fence: row.get(2),
                digest: row.get(3),
            })
            .collect();
        verify_created_batch_metadata(&created, &observed)?;
        Ok(outcomes)
    }
}

pub(crate) const INSERT_BARRIERS_BATCH_SQL: &str =
    "INSERT INTO pqvcs_hosted_store.barriers(scope_key,prefix) \
     SELECT $1,u.prefix \
     FROM unnest($2::bytea[]) WITH ORDINALITY AS u(prefix,ord) \
     ORDER BY u.ord \
     RETURNING barrier_id";

pub(crate) const VERIFY_BARRIERS_BATCH_SQL: &str =
    "SELECT count(*)::bigint FROM pqvcs_hosted_store.barriers \
     WHERE scope_key=$1 AND barrier_id = ANY($2::bigint[])";

pub(crate) const INSERT_CHUNKS_BATCH_SQL: &str =
    "INSERT INTO pqvcs_hosted_store.chunks(scope_key,digest,body) \
     SELECT $1,u.digest,u.body \
     FROM unnest($2::bytea[],$3::bytea[]) AS u(digest,body) \
     ON CONFLICT(scope_key,digest) DO NOTHING";

pub(crate) const VERIFY_EXISTING_CHUNKS_SQL: &str =
    "SELECT digest,octet_length(body) FROM pqvcs_hosted_store.chunks \
     WHERE scope_key=$1 AND digest = ANY($2::bytea[])";

pub(crate) const ALLOCATE_FENCES_BATCH_SQL: &str =
    "SELECT nextval('pqvcs_hosted_store.fence_seq') FROM generate_series(1,$1::bigint)";

pub(crate) const INSERT_OBJECTS_BATCH_SQL: &str =
    "INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) \
     SELECT $1,u.path,u.digest,$2,u.fence \
     FROM unnest($3::bytea[],$4::bytea[],$5::bytea[]) WITH ORDINALITY AS u(path,digest,fence,ord) \
     ORDER BY u.ord \
     ON CONFLICT(scope_key,path) DO NOTHING \
     RETURNING path";

pub(crate) struct PlannedBatchObject {
    pub(crate) input_index: usize,
    pub(crate) path_bytes: Vec<u8>,
    pub(crate) digest: [u8; 48],
}

pub(crate) struct ExclusiveBatchPlan<'a> {
    pub(crate) input_len: usize,
    pub(crate) unique_chunks: Vec<([u8; 48], &'a [u8])>,
    pub(crate) unique_objects: Vec<PlannedBatchObject>,
}

pub(crate) fn deduplicate_barrier_prefixes(directories: &[&StoragePath]) -> Vec<Vec<u8>> {
    let unique: BTreeSet<Vec<u8>> = directories
        .iter()
        .map(|directory| directory.as_bytes())
        .collect();
    unique.into_iter().collect()
}

pub(crate) fn plan_exclusive_batch<'a>(
    items: &[(&StoragePath, &'a [u8])],
    max_object_bytes: usize,
) -> Result<ExclusiveBatchPlan<'a>, StorageFailure> {
    let mut seen_paths: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut chunks_by_digest: BTreeMap<[u8; 48], &'a [u8]> = BTreeMap::new();
    let mut unique_objects = Vec::with_capacity(items.len());

    for (input_index, (path, bytes)) in items.iter().enumerate() {
        check_file(path)?;
        if bytes.len() > max_object_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        let path_bytes = path.as_bytes();
        if seen_paths.insert(path_bytes.clone()) {
            let digest = sha384(bytes);
            chunks_by_digest.entry(digest).or_insert(*bytes);
            unique_objects.push(PlannedBatchObject {
                input_index,
                path_bytes,
                digest,
            });
        }
    }

    Ok(ExclusiveBatchPlan {
        input_len: items.len(),
        unique_chunks: chunks_by_digest.into_iter().collect(),
        unique_objects,
    })
}

pub(crate) fn verify_existing_chunk_lengths(
    expected_chunks: &[([u8; 48], &[u8])],
    observed_rows: &[(Vec<u8>, i32)],
) -> Result<(), StorageFailure> {
    if observed_rows.len() != expected_chunks.len() {
        return Err(CORRUPT);
    }
    let mut by_digest: BTreeMap<&[u8], usize> = BTreeMap::new();
    for (digest, octet_len) in observed_rows {
        let len = usize::try_from(*octet_len).map_err(|_| CORRUPT)?;
        if by_digest.insert(digest.as_slice(), len).is_some() {
            return Err(CORRUPT);
        }
    }
    for (digest, bytes) in expected_chunks {
        if by_digest.get(digest.as_slice()).copied() != Some(bytes.len()) {
            return Err(CORRUPT);
        }
    }
    Ok(())
}

pub(crate) fn reconcile_batch_outcomes(
    input_len: usize,
    unique_objects: Vec<PlannedBatchObject>,
    fences: &[u64],
    inserted_paths: Vec<Vec<u8>>,
) -> Result<(Vec<CreateExclusiveOutcome>, Vec<ExpectedBatchObject>), StorageFailure> {
    if unique_objects.len() != fences.len() {
        return Err(CORRUPT);
    }
    let mut inserted_set: BTreeSet<Vec<u8>> = BTreeSet::new();
    for path in inserted_paths {
        if !inserted_set.insert(path) {
            return Err(CORRUPT);
        }
    }

    let mut outcomes = vec![CreateExclusiveOutcome::AlreadyExists; input_len];
    let mut created = Vec::with_capacity(inserted_set.len());
    for (obj, &fence) in unique_objects.into_iter().zip(fences.iter()) {
        if inserted_set.contains(&obj.path_bytes) {
            let slot = outcomes.get_mut(obj.input_index).ok_or(CORRUPT)?;
            *slot = CreateExclusiveOutcome::Created;
            created.push(ExpectedBatchObject {
                path_bytes: obj.path_bytes,
                digest: obj.digest,
                fence: FenceToken::new(fence),
            });
        }
    }

    if created.len() != inserted_set.len() {
        return Err(CORRUPT);
    }

    Ok((outcomes, created))
}

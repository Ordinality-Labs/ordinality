//! Imported `.ordb` change-bundle attribution indexing and undo helpers.

use std::collections::HashMap;
use std::fs;
use std::io;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{op_type, LocalOperationRecord, StoredRecord};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire::change_bundle::{
    decode_change_bundle, ChangeBundleBudget, DEFAULT_MAX_BUNDLE_BYTES,
};

use super::{IndexData, IndexedOp};
use crate::repo::Repo;

/// Original verified attribution for a Revision imported via `op_type::BUNDLE_IMPORT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedCreator {
    /// Original signer's Key_ID (device key or agent key).
    pub signer: KeyId,
    /// Original agent run ID, if created by an agent.
    pub run: Option<Vec<u8>>,
    /// Original delegation Entry_ID, if created by an agent.
    pub delegation: Option<Vec<u8>>,
    /// Original operation type.
    pub op_type: u64,
    /// Original client time in milliseconds since the Unix epoch.
    pub client_time: u64,
    /// Position of the local `BUNDLE_IMPORT` operation that imported this Revision.
    pub import_position: usize,
}

/// Whether `op` is a view-changing non-undo Operation that `ord undo` can
/// target and that supersedes earlier undos for `ord redo`.
pub(super) fn is_undoable_op(op: &IndexedOp) -> bool {
    match op.op_type {
        op_type::SNAPSHOT
        | op_type::SAVE
        | op_type::RESTORE
        | op_type::UNDO_RUN
        | op_type::REBASE
        | op_type::MERGE
        | op_type::DUPLICATE
        | op_type::TAG
        | op_type::BUNDLE_IMPORT => true,
        op_type::GIT_IMPORT => op.input_view.as_ref() != Some(&op.output_view),
        _ => false,
    }
}

/// Populates [`IndexData::imported_creators`] from `.ord/bundles/*.ordb`
/// provenance archives for revisions whose creator in `.ord/oplog` is a
/// `BUNDLE_IMPORT` operation.
///
/// Full cryptographic verification of these archives is performed by
/// `ord verify` and `ord bundle import`; `OpIndex` only decodes them for
/// read-only attribution indexing.
pub(super) fn load_imported_creators(repo: &Repo, index: &mut IndexData) {
    if !index
        .ops
        .iter()
        .any(|op| op.op_type == op_type::BUNDLE_IMPORT)
    {
        return;
    }
    let dir = repo.dir().join("bundles");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(_) => return,
    };
    let mut paths: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ordb"))
        .collect();
    paths.sort();

    let mut imported_positions: HashMap<ObjectId, usize> = HashMap::new();
    let mut first_import_pos: Option<usize> = None;
    for op in &index.ops {
        if op.op_type == op_type::BUNDLE_IMPORT {
            first_import_pos.get_or_insert(op.position);
            for rev in &op.created {
                imported_positions.entry(rev.clone()).or_insert(op.position);
            }
        }
    }
    let Some(default_import_pos) = first_import_pos else {
        return;
    };

    let max_bytes = u64::try_from(DEFAULT_MAX_BUNDLE_BYTES).unwrap_or(u64::MAX);
    let budget = ChangeBundleBudget::default();

    for path in paths {
        let Ok(BoundedFile::Bytes(bytes)) = regular_file::read_bounded(&path, max_bytes) else {
            continue;
        };
        let Ok(decoded) = decode_change_bundle(&bytes, budget) else {
            continue;
        };
        for raw_op in &decoded.bundle.operations {
            let Ok(stored) = StoredRecord::decode(raw_op) else {
                continue;
            };
            let Ok(signed) = stored.to_signed::<LocalOperationRecord>() else {
                continue;
            };
            let Ok(rec) = signed.decode_record() else {
                continue;
            };
            if matches!(
                rec.operation_type,
                op_type::GIT_IMPORT | op_type::GIT_EXPORT
            ) {
                continue;
            }
            for rev in rec.outputs.iter().skip(1) {
                if index.revision_creator.contains_key(rev)
                    || index.imported_creators.contains_key(rev)
                {
                    continue;
                }
                let import_position = imported_positions
                    .get(rev)
                    .copied()
                    .unwrap_or(default_import_pos);
                index.imported_creators.insert(
                    rev.clone(),
                    ImportedCreator {
                        signer: rec.signer,
                        run: rec.agent_run.clone(),
                        delegation: rec.delegation.clone(),
                        op_type: rec.operation_type,
                        client_time: rec.client_time,
                        import_position,
                    },
                );
            }
        }
    }
}

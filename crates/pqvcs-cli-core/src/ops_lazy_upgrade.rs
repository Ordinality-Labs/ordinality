//! In-place read-only to writable upgrade for [`crate::ops::OpIndex`].

use std::sync::OnceLock;

use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::OpIndex;
use crate::ops_checkpoint_codec::decode_checkpoint_body;
use crate::ops_lazy::{FullIndex, LazyReadOnlyIndex, OpIndexState};

impl OpIndex {
    /// Attempts to upgrade a read-only [`OpIndex`] to a writable [`OpIndex`]
    /// in place under [`crate::repo::LockMode::Write`] without re-reading
    /// `.ord/opindex.cache` from disk or re-parsing `.ord/oplog` from byte 0.
    ///
    /// Returns `Ok(Some((idx, report)))` when the index came from a matching
    /// checkpoint with no unrecovered tail bytes and no uncheckpointed tail
    /// operations, and `.ord/oplog`'s file identity and length are unchanged
    /// after acquiring the write lock. Returns `Ok(None)` whenever `.ord/oplog`
    /// changed concurrently or the index cannot be upgraded in place, signaling
    /// the caller to fall back to [`Self::open`].
    pub fn try_upgrade_to_write(
        self,
        repo: &crate::repo::Repo,
    ) -> Result<Option<(Self, pqvcs_kernel::log::OpenReport)>, CliError> {
        use crate::ops_checkpoint_guard::{
            current_time_ns, is_settled, stat_matches, stat_matches_and_settled,
            verify_unsettled_tail_from_file, ChainDigestState,
        };
        use crate::repo::LockMode;

        if repo.lock_mode() != LockMode::Write {
            return Err(KernelError::InvalidParams(
                "upgrading the operation log for writing requires LockMode::Write",
            )
            .into());
        }
        let OpIndexState::Lazy(lazy) = self.state else {
            return Ok(None);
        };
        let LazyReadOnlyIndex {
            header,
            ckpt_file,
            oplog_path,
            oplog_end,
            oplog_stat,
            alg,
            tail_frames,
            tail_ops,
            full,
            ..
        } = *lazy;
        if !tail_ops.is_empty()
            || !tail_frames.is_empty()
            || header.oplog_offset == 0
            || oplog_end != header.oplog_offset
            || self.log_file_len != header.oplog_offset
        {
            return Ok(None);
        }
        let Some(pre_stat) = oplog_stat else {
            return Ok(None);
        };

        let _oplog_lock = repo.lock_oplog(LockMode::Write)?;
        let Ok((file, metadata)) =
            pqvcs_kernel::regular_file::open_with_metadata(&oplog_path, true)
        else {
            return Ok(None);
        };
        if repo
            .verify_opened_oplog_owner(&oplog_path, &file, &metadata)
            .is_err()
        {
            return Ok(None);
        }
        if metadata.len() != header.oplog_offset || !stat_matches(pre_stat, &file, &metadata) {
            return Ok(None);
        }

        let (frames, index) = match full.into_inner() {
            Some(Ok(loaded)) => (loaded.log.frames().to_vec(), loaded.index),
            Some(Err(_)) => return Ok(None),
            None => {
                let Some(decoded) = decode_checkpoint_body(alg, &header, &ckpt_file) else {
                    return Ok(None);
                };
                decoded
            }
        };

        let (settled_prefix_offset, settled_prefix_digest, needs_settle) =
            if stat_matches_and_settled(header.stat, header.written_ns, &file, &metadata) {
                (header.oplog_offset, header.chain_digest.clone(), false)
            } else if stat_matches(header.stat, &file, &metadata) {
                if !verify_unsettled_tail_from_file(
                    &file,
                    alg,
                    header.oplog_offset,
                    header.settled_prefix_offset,
                    &header.settled_prefix_digest,
                    &header.chain_digest,
                    &frames,
                ) {
                    return Ok(None);
                }
                if is_settled(header.stat, current_time_ns()) {
                    (header.oplog_offset, header.chain_digest.clone(), true)
                } else {
                    (
                        header.settled_prefix_offset,
                        header.settled_prefix_digest,
                        true,
                    )
                }
            } else {
                return Ok(None);
            };

        let log = OpLogFile::from_writable_parts(oplog_path, file, frames, header.oplog_offset);
        let chain_state = Some(ChainDigestState {
            oplog_offset: header.oplog_offset,
            digest: header.chain_digest,
            settled_prefix_offset,
            settled_prefix_digest,
            needs_settle,
        });
        let report = pqvcs_kernel::log::OpenReport {
            discarded_tail_bytes: 0,
            discarded_tail_offset: header.oplog_offset,
            sidecar: None,
        };
        Ok(Some((
            Self {
                state: OpIndexState::Eager(Box::new(FullIndex { log, index })),
                store: self.store,
                hydrated: OnceLock::new(),
                log_file_len: header.oplog_offset,
                chain_state,
                git_recovery_interference: self.git_recovery_interference,
            },
            report,
        )))
    }
}

//! Lazy Git mapping and observed-identity lookups for [`super::Listing`].

use std::collections::{BTreeMap, HashMap};

use pqvcs_cli_git::git::mapping::{self, Mapping};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitCommitRecord, GitId, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::format::{
    ensure_git_sync_record, resolve_git_operation_info, CachedReadStore, GitOperationInfo,
    ObservedIdentity,
};
use super::{Listing, MappingReaderState};
use crate::error::CliError;
use crate::ops::IndexedOp;

impl<S: ObjectStore> Listing<'_, S> {
    fn get_git_object(&mut self, id: &ObjectId) -> Result<Vec<u8>, CliError> {
        if let Some(bytes) = self.git_object_cache.remove(id) {
            return Ok(bytes);
        }
        Ok(self.store.get(id)?)
    }

    fn probe_git_mapping_reader(&mut self) -> Result<bool, CliError> {
        if matches!(self.git_mapping_reader, MappingReaderState::Unprobed) {
            self.git_mapping_reader = match mapping::open_cache_reader(self.repo, self.idx, None)? {
                Some(reader) => MappingReaderState::Open(Box::new(reader)),
                None => MappingReaderState::Unavailable,
            };
        }
        Ok(matches!(
            self.git_mapping_reader,
            MappingReaderState::Open(_)
        ))
    }

    /// Reads resolved remote-tracking branches from the v3 cache header when
    /// current, falling back to full read-only mapping replay otherwise.
    pub(super) fn git_remote_branches(&mut self) -> Result<BTreeMap<Vec<u8>, ObjectId>, CliError> {
        if self.idx.git_sync_entries().is_empty() {
            return Ok(BTreeMap::new());
        }
        if let Some(mapping) = &self.git_mapping {
            return Ok(mapping.remote_branches());
        }
        if self.probe_git_mapping_reader()?
            && let MappingReaderState::Open(reader) = &self.git_mapping_reader
        {
            return Ok(reader.remote_branches().clone());
        }
        Ok(self.ensure_git_mapping()?.remote_branches())
    }

    /// Resolves the most recently recorded Git commit ID for `id` via the
    /// indexed v3 cache reader when current, falling back to full replay.
    pub(super) fn git_for_revision(&mut self, id: &ObjectId) -> Result<Option<GitId>, CliError> {
        if self.idx.git_sync_entries().is_empty() {
            return Ok(None);
        }
        if let Some(mapping) = &self.git_mapping {
            return Ok(mapping.git_for_revision(id).cloned());
        }
        if self.probe_git_mapping_reader()?
            && let MappingReaderState::Open(reader) = &mut self.git_mapping_reader
        {
            match reader.lookup_by_revision(id) {
                Ok(entry) => return Ok(entry.map(|e| e.git_id)),
                Err(_) => self.git_mapping_reader = MappingReaderState::Unavailable,
            }
        }
        Ok(self.ensure_git_mapping()?.git_for_revision(id).cloned())
    }

    /// Loads the full Git revision-to-commit mapping read-only.
    pub(in crate::commands) fn ensure_git_mapping(&mut self) -> Result<&Mapping, CliError> {
        if self.git_mapping.is_none() {
            let cached_store = CachedReadStore::new(self.store, &mut self.git_object_cache);
            let loaded = mapping::load_read_only_with_store(self.repo, &cached_store, self.idx)?;
            self.git_mapping = Some(loaded);
        }
        self.git_mapping
            .as_ref()
            .ok_or(CliError::GitData("git mapping not loaded"))
    }

    /// Resolves unverified Git author and committer claims lazily for `id`
    /// using the indexed v3 cache reader when current, or a lazily built
    /// per-sync `HashMap` fallback otherwise.
    pub(super) fn observed_identity(
        &mut self,
        id: &ObjectId,
    ) -> Result<Option<&ObservedIdentity>, CliError> {
        if self.observed_identities.contains_key(id) {
            return Ok(self.observed_identities.get(id).and_then(Option::as_ref));
        }
        let Some(op) = self.idx.creator(id) else {
            return Ok(None);
        };
        if op.op_type != op_type::GIT_IMPORT {
            return Ok(None);
        }
        let mut resolved = None;
        if self.probe_git_mapping_reader()?
            && let MappingReaderState::Open(reader) = &mut self.git_mapping_reader
        {
            match reader.lookup_by_revision(id) {
                Ok(Some(entry)) if entry.has_observed_record => {
                    resolved = Some((reader.object_format(), entry.commit_record_id));
                }
                Ok(Some(_)) => {}
                Ok(None) => return Ok(None),
                Err(_) => self.git_mapping_reader = MappingReaderState::Unavailable,
            }
        }
        let (sync_format, commit_id) = match resolved {
            Some(pair) => pair,
            None => {
                let sync_id = self
                    .operation_details(op.position)?
                    .outputs
                    .get(1)
                    .cloned()
                    .ok_or(CliError::GitData(
                        "git sync operation has no Git_Sync_Record output",
                    ))?;
                self.ensure_git_sync_record(&sync_id)?;
                let sync = self
                    .git_sync_records
                    .get(&sync_id)
                    .ok_or(CliError::GitData("git sync record not loaded"))?;
                if sync.revisions.len() != sync.commits.len() {
                    return Err(CliError::GitData(
                        "git import sync record revisions do not match its commits in order",
                    ));
                }
                let sync_format = sync.format;
                let rev_map = self
                    .git_sync_revision_maps
                    .entry(sync_id.clone())
                    .or_insert_with(|| {
                        let mut map = HashMap::with_capacity(sync.revisions.len());
                        for (rev, commit) in sync.revisions.iter().zip(&sync.commits) {
                            map.entry(rev.clone()).or_insert_with(|| commit.clone());
                        }
                        map
                    });
                let Some(commit_id) = rev_map.get(id).cloned() else {
                    return Ok(None);
                };
                (sync_format, commit_id)
            }
        };
        let commit_bytes = self.get_git_object(&commit_id)?;
        let commit = GitCommitRecord::decode(&commit_bytes).map_err(KernelError::from)?;
        if &commit.revision != id {
            return Err(CliError::GitData(
                "git import sync record revisions do not match its commits in order",
            ));
        }
        let identity = if commit.origin == Origin::Observed {
            let parsed = parse_commit_body(sync_format, &commit.body).map_err(KernelError::from)?;
            Some(ObservedIdentity {
                author: parsed.author.to_vec(),
                committer: parsed.committer.to_vec(),
            })
        } else {
            None
        };
        self.observed_identities.insert(id.clone(), identity);
        Ok(self.observed_identities.get(id).and_then(Option::as_ref))
    }

    fn ensure_git_sync_record(&mut self, sync_id: &ObjectId) -> Result<(), CliError> {
        let cached_store = CachedReadStore::new(self.store, &mut self.git_object_cache);
        ensure_git_sync_record(&cached_store, sync_id, &mut self.git_sync_records)
    }

    /// Loads operation-level Git import/export summary on demand from adjacent sync records.
    pub(in crate::commands) fn git_operation_info(
        &mut self,
        op: &IndexedOp,
    ) -> Result<Option<&GitOperationInfo>, CliError> {
        if !matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            return Ok(None);
        }
        if !self.git_operations.contains_key(&op.position) {
            let cached_store = CachedReadStore::new(self.store, &mut self.git_object_cache);
            let info = resolve_git_operation_info(
                &cached_store,
                self.idx,
                op.position,
                &mut self.git_sync_positions,
                &mut self.git_sync_records,
            )?;
            self.git_operations.insert(op.position, info);
        }
        Ok(self.git_operations.get(&op.position))
    }
}

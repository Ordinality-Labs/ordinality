//! Shared read-only [`Listing`] context for formatting revisions, signers,
//! Git correspondence, and revset evaluation across inspect command crates.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;

use pqvcs_cli_bridge_api::inspect::{load_mapping_read_only, GitMappingView, GitOperationSummary};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    parse_commit_body, GitCommitRecord, GitId, GitSyncRecord, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::KernelError;

use crate::commands::log_helpers::{
    hex_prefix, prefix, read_workload, CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX,
};
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::Repo;
use crate::revset::RevsetContext;
use crate::term::{format_timestamp, Presentation, Style, MIN_UNIQUE_PREFIX};
use crate::trust::TrustStore;

/// Escaped branch, remote-tracking, tag, and conflict badges attached to a revision row.
#[derive(Debug, Default, Clone, Copy)]
pub struct RowDecorations<'a> {
    /// Escaped local branch names pointing to the revision.
    pub branches: &'a [String],
    /// Escaped remote-tracking branch names pointing to the revision.
    pub remotes: &'a [String],
    /// Escaped tag names pointing to the revision.
    pub tags: &'a [String],
    /// Whether the revision tree contains unresolved conflicts.
    pub has_conflict: bool,
}

/// Unverified Git author and committer identity bytes parsed from an observed commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedIdentity {
    /// Raw Git `author` header bytes.
    pub author: Vec<u8>,
    /// Raw Git `committer` header bytes.
    pub committer: Vec<u8>,
}

/// Lazily loaded per-operation delegation Entry_ID and outputs.
#[derive(Debug, Clone)]
pub struct OperationDetails {
    /// Delegation Entry_ID named by the operation, if any.
    pub delegation: Option<Vec<u8>>,
    /// Output object IDs recorded on the operation.
    pub outputs: Vec<ObjectId>,
}

struct CachedReadStore<'a, S> {
    inner: &'a S,
    cache: RefCell<&'a mut HashMap<ObjectId, Vec<u8>>>,
}

impl<'a, S> CachedReadStore<'a, S> {
    fn new(inner: &'a S, cache: &'a mut HashMap<ObjectId, Vec<u8>>) -> Self {
        Self {
            inner,
            cache: RefCell::new(cache),
        }
    }
}

impl<S: ObjectStore> ObjectStore for CachedReadStore<'_, S> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        if let Some(bytes) = self.cache.borrow().get(id) {
            return Ok(bytes.clone());
        }
        let bytes = self.inner.get(id)?;
        self.cache.borrow_mut().insert(id.clone(), bytes.clone());
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.cache.borrow().contains_key(id) {
            return Ok(true);
        }
        self.inner.contains(id)
    }
}

/// A repository opened for listing: the replayed Operation_Log, plus lazily
/// loaded per-operation details (Delegation and outputs) fetched on demand.
pub struct Listing<'a, S: ObjectStore = FsStore> {
    repo: &'a Repo,
    store: &'a S,
    /// Replayed Operation_Log index.
    pub idx: &'a OpIndex,
    /// This computer's Device_Key, when it has one.
    you: Option<KeyId>,
    /// Merged user-global and repo-local signer labels and trust state.
    trust: TrustStore,
    /// Lazily loaded per-position Delegation Entry_ID and outputs.
    details: HashMap<usize, OperationDetails>,
    /// Workload IDs by Run_ID, `None` when the run's Delegation can't vouch
    /// for one.
    workloads: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// Lazily loaded Git correspondence (reusing `.ord/git/mapping-cache`).
    git_mapping: Option<Box<dyn GitMappingView>>,
    /// Decoded `GitSyncRecord` objects cached by `sync_id` for lazy identity lookups.
    git_sync_records: HashMap<ObjectId, GitSyncRecord>,
    /// Lazily resolved Git author and committer claims per revision.
    observed_identities: HashMap<ObjectId, Option<ObservedIdentity>>,
    /// Lazily built operation positions corresponding 1:1 with `idx.git_syncs()`.
    git_sync_positions: Option<Vec<usize>>,
    /// Lazily loaded Git import/export summaries by Operation position.
    git_operations: HashMap<usize, GitOperationSummary>,
    /// Read-through cache of Git objects read by this listing so cold-cache
    /// fallbacks and lazy lookups never read the same object twice.
    git_object_cache: HashMap<ObjectId, Vec<u8>>,
    /// Terminal presentation settings (color, pager, timestamp format).
    presentation: Presentation,
    /// Reference timestamp in milliseconds since Unix epoch for relative times.
    now_ms: u64,
}

impl<S: ObjectStore> fmt::Debug for Listing<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listing")
            .field("repo", &self.repo.dir())
            .field("you", &self.you)
            .field("presentation", &self.presentation)
            .field("now_ms", &self.now_ms)
            .finish_non_exhaustive()
    }
}

impl<'a> Listing<'a, FsStore> {
    /// Reads each Operation's time and Delegation from the index's replay;
    /// `find_you` supplies the Device_Key's Key_ID. Uses plain UTC presentation.
    pub fn open(
        repo: &'a Repo,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
    ) -> Result<Self, CliError> {
        Self::open_with_store(repo, repo.store(), idx, find_you)
    }

    /// Reads each Operation's time and Delegation from the index's replay with
    /// explicit terminal presentation settings.
    pub fn open_with_presentation(
        repo: &'a Repo,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
        presentation: Presentation,
    ) -> Result<Self, CliError> {
        Self::open_with_store_and_presentation(repo, repo.store(), idx, find_you, presentation)
    }
}

impl<'a, S: ObjectStore> Listing<'a, S> {
    /// Opens a listing backed by `store` without eagerly reading Git objects.
    pub fn open_with_store(
        repo: &'a Repo,
        store: &'a S,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
    ) -> Result<Self, CliError> {
        Self::open_with_store_and_presentation(repo, store, idx, find_you, Presentation::plain())
    }

    /// Opens a listing backed by `store` with explicit terminal presentation
    /// settings without eagerly reading Git objects.
    pub fn open_with_store_and_presentation(
        repo: &'a Repo,
        store: &'a S,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
        presentation: Presentation,
    ) -> Result<Self, CliError> {
        let trust = TrustStore::load_merged_or_warn(repo);
        Ok(Self {
            repo,
            store,
            idx,
            you: find_you(repo),
            trust,
            details: HashMap::new(),
            workloads: HashMap::new(),
            git_mapping: None,
            git_sync_records: HashMap::new(),
            observed_identities: HashMap::new(),
            git_sync_positions: None,
            git_operations: HashMap::new(),
            git_object_cache: HashMap::new(),
            presentation,
            now_ms: SystemClock.now(),
        })
    }

    /// The opened repository handle.
    pub fn repo(&self) -> &'a Repo {
        self.repo
    }

    /// The object store backing this listing.
    pub fn store(&self) -> &'a S {
        self.store
    }

    /// This computer's Device_Key ID, if available.
    pub fn you(&self) -> Option<&KeyId> {
        self.you.as_ref()
    }

    /// The merged trust store for this repository.
    pub fn trust(&self) -> &TrustStore {
        &self.trust
    }

    /// Loads and caches the Delegation Entry_ID and outputs for the operation
    /// at `position` on demand.
    pub fn operation_details(&mut self, position: usize) -> Result<&OperationDetails, CliError> {
        if !self.details.contains_key(&position) {
            let corrupt = || KernelError::Corrupt {
                index: u64::try_from(position).unwrap_or(u64::MAX),
            };
            let record = self.idx.operation(position).map_err(|err| match err {
                KernelError::Io(source) => CliError::Kernel(KernelError::Io(source)),
                _ => corrupt().into(),
            })?;
            self.details.insert(
                position,
                OperationDetails {
                    delegation: record.delegation,
                    outputs: record.outputs,
                },
            );
        }
        self.details.get(&position).ok_or_else(|| {
            KernelError::Corrupt {
                index: u64::try_from(position).unwrap_or(u64::MAX),
            }
            .into()
        })
    }

    /// The resolved terminal presentation settings for this listing.
    pub fn presentation(&self) -> Presentation {
        self.presentation
    }

    /// Reference timestamp in milliseconds since Unix epoch for relative times.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    fn get_git_object(&mut self, id: &ObjectId) -> Result<Vec<u8>, CliError> {
        if let Some(bytes) = self.git_object_cache.get(id) {
            return Ok(bytes.clone());
        }
        let bytes = self.store.get(id)?;
        self.git_object_cache.insert(id.clone(), bytes.clone());
        Ok(bytes)
    }

    /// Loads the Git revision-to-commit mapping read-only, reusing
    /// `.ord/git/mapping-cache` in O(1) when current.
    pub fn ensure_git_mapping(&mut self) -> Result<&dyn GitMappingView, CliError> {
        self.ensure_git_mapping_inner(None)
    }

    /// Like [`Self::ensure_git_mapping`], reusing a pre-read `.ord/git/config`
    /// [`ObjectFormat`] so `.ord/git/config` is not read again.
    pub fn ensure_git_mapping_with_format(
        &mut self,
        config_format: Option<ObjectFormat>,
    ) -> Result<&dyn GitMappingView, CliError> {
        self.ensure_git_mapping_inner(Some(config_format))
    }

    fn ensure_git_mapping_inner(
        &mut self,
        config_format: Option<Option<ObjectFormat>>,
    ) -> Result<&dyn GitMappingView, CliError> {
        if self.git_mapping.is_none() {
            let cached_store = CachedReadStore::new(self.store, &mut self.git_object_cache);
            let loaded = load_mapping_read_only(self.repo, &cached_store, self.idx, config_format)?;
            self.git_mapping = Some(loaded);
        }
        self.git_mapping
            .as_deref()
            .ok_or(CliError::GitData("git mapping not loaded"))
    }

    /// Resolves unverified Git author and committer claims lazily for `id`
    /// using its creating `GIT_IMPORT` operation and positional `GitCommitRecord`.
    pub fn observed_identity(
        &mut self,
        id: &ObjectId,
    ) -> Result<Option<&ObservedIdentity>, CliError> {
        if self.observed_identities.contains_key(id) {
            return Ok(self.observed_identities.get(id).and_then(Option::as_ref));
        }
        let Some(op) = self.idx.creator(id) else {
            self.observed_identities.insert(id.clone(), None);
            return Ok(None);
        };
        if op.op_type != op_type::GIT_IMPORT {
            self.observed_identities.insert(id.clone(), None);
            return Ok(None);
        }
        let sync_id = self
            .operation_details(op.position)?
            .outputs
            .get(1)
            .cloned()
            .ok_or(CliError::GitData(
                "git sync operation has no Git_Sync_Record output",
            ))?;
        if !self.git_sync_records.contains_key(&sync_id) {
            let bytes = self.get_git_object(&sync_id)?;
            let sync = GitSyncRecord::decode(&bytes).map_err(KernelError::from)?;
            self.git_sync_records.insert(sync_id.clone(), sync);
        }
        let (sync_format, commit_id) = {
            let sync = self
                .git_sync_records
                .get(&sync_id)
                .ok_or(CliError::GitData("git sync record not loaded"))?;
            if sync.revisions.len() != sync.commits.len() {
                return Err(CliError::GitData(
                    "git import sync record revisions do not match its commits in order",
                ));
            }
            let Some(pos) = sync.revisions.iter().position(|rev| rev == id) else {
                self.observed_identities.insert(id.clone(), None);
                return Ok(None);
            };
            let commit_id = sync.commits.get(pos).cloned().ok_or(CliError::GitData(
                "git import sync record revisions do not match its commits in order",
            ))?;
            (sync.format, commit_id)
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

    /// Returns the Git import/export summary for `op` if it is a Git sync operation,
    /// loading only its `GitSyncRecord` and immediate predecessor on demand.
    pub fn git_operation_info(
        &mut self,
        op: &IndexedOp,
    ) -> Result<Option<&GitOperationSummary>, CliError> {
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

    /// `<Change_ID prefix> <Revision prefix> <time> <signer>[ [tag]]  <description>`
    /// for a Revision.
    pub fn revision_row(&mut self, id: &ObjectId, change: &Change) -> Result<String, CliError> {
        self.revision_row_with_prefixes(
            id,
            change,
            RowDecorations::default(),
            MIN_UNIQUE_PREFIX,
            MIN_UNIQUE_PREFIX,
        )
    }

    /// Formats a revision row with optional escaped branch, remote-tracking,
    /// tag, and conflict decorations and precomputed shortest-unique prefix lengths.
    pub fn revision_row_with_prefixes(
        &mut self,
        id: &ObjectId,
        change: &Change,
        decorations: RowDecorations<'_>,
        change_unique_len: usize,
        rev_unique_len: usize,
    ) -> Result<String, CliError> {
        let RowDecorations {
            branches,
            remotes,
            tags,
            has_conflict,
        } = decorations;
        let (time, signer, tag) = self.revision_origin(id, change);
        let style = self.presentation.style();
        let time_mode = self.presentation.time;
        let now_ms = self.now_ms;
        let change_full = change.id.render();
        let change_styled = style.format_unique_prefix(
            prefix(&change_full, CHANGE_PREFIX),
            change_unique_len,
            Style::change_id_unique,
        );
        let rev_full = hex::encode(id.digest());
        let rev_styled = style.format_unique_prefix(
            prefix(&rev_full, HEX_PREFIX),
            rev_unique_len,
            Style::revision_id_unique,
        );
        let git = self
            .ensure_git_mapping()?
            .git_for_revision(id)
            .map_or_else(String::new, |git| {
                format!(
                    " {}",
                    style.dim(&format!("git:{}", hex_prefix(git.bytes(), HEX_PREFIX)))
                )
            });
        let time_styled = style.timestamp(&format_timestamp(time, time_mode, now_ms));
        let signer_styled = style.signer(&signer);
        let tag_styled = if tag.is_empty() {
            String::new()
        } else {
            format!(" {}", style.warning(tag.trim_start()))
        };
        let conflict_badge = if has_conflict {
            format!(" {}", style.conflict("[conflict]"))
        } else {
            String::new()
        };
        let branch_badge = if branches.is_empty() {
            String::new()
        } else {
            format!(
                " {}",
                style.branch_badge(&format!("[{}]", branches.join(", ")))
            )
        };
        let remote_badge = if remotes.is_empty() {
            String::new()
        } else {
            format!(
                " {}",
                style.branch_badge(&format!("[{}]", remotes.join(", ")))
            )
        };
        let tag_badge = if tags.is_empty() {
            String::new()
        } else {
            format!(" {}", style.branch_badge(&format!("[{}]", tags.join(", "))))
        };
        let mut row = format!(
            "{change_styled} {rev_styled}{git} {time_styled} {signer_styled}{tag_styled}{conflict_badge}{branch_badge}{remote_badge}{tag_badge}",
        );
        if let Some(identity) = self.observed_identity(id)? {
            row.push_str("  git author ");
            row.push_str(&escape(&identity.author));
            row.push_str(" (unverified); git committer ");
            row.push_str(&escape(&identity.committer));
            row.push_str(" (unverified)");
        }
        // Nothing follows an empty description, so no line ends in spaces
        // that could be mistaken for part of one.
        if !change.description.is_empty() {
            row.push_str("  ");
            row.push_str(&escape(&change.description));
        }
        Ok(row)
    }

    /// The signer label of a Revision (without needing its `Change` object).
    pub fn revision_signer(&mut self, id: &ObjectId) -> String {
        match self.idx.creator(id) {
            Some(op) => self.signer(op),
            None => "unknown signer".to_owned(),
        }
    }

    /// The time, signer and tag of a Revision: its own time, and the signer
    /// of the Operation that created it. The tag names a rescue or run closed
    /// Operation.
    pub fn revision_origin(
        &mut self,
        id: &ObjectId,
        change: &Change,
    ) -> (u64, String, &'static str) {
        let Some(op) = self.idx.creator(id) else {
            return (change.time, "unknown signer".to_owned(), "");
        };
        let tag = match op.op_type {
            op_type::RESCUE => " [rescue]",
            op_type::RUN_CLOSED => " [run closed]",
            _ => "",
        };
        (change.time, self.signer(op), tag)
    }

    /// An Operation's signer as listings show it (Requirement 15.2).
    pub fn signer(&mut self, op: &IndexedOp) -> String {
        if let Some(run) = &op.run {
            let run_prefix = hex_prefix(run, RUN_PREFIX);
            return match self.workload(op, run) {
                Some(workload) => format!("agent {run_prefix} {}", escape(&workload)),
                None => format!("agent {run_prefix} (workload unknown)"),
            };
        }
        let key = hex_prefix(op.signer.as_bytes(), HEX_PREFIX);
        let is_you = self.you.as_ref() == Some(&op.signer);
        if let Some(label) = self.trust.label(&op.signer) {
            let escaped = escape(label.as_bytes());
            if is_you {
                format!("you ({escaped}) {key}")
            } else {
                format!("{escaped} {key}")
            }
        } else if is_you {
            format!("you {key}")
        } else {
            format!("other device {key}")
        }
    }

    /// The workload ID of the Delegation `op` names, read from the run's
    /// `delegation` file, if that file is the one `op` names.
    pub fn workload(&mut self, op: &IndexedOp, run: &[u8]) -> Option<Vec<u8>> {
        if let Some(known) = self.workloads.get(run) {
            return known.clone();
        }
        let named = self
            .operation_details(op.position)
            .ok()
            .and_then(|d| d.delegation.clone());
        let found = named.and_then(|named| read_workload(self.repo, run, &named));
        self.workloads.insert(run.to_vec(), found.clone());
        found
    }

    /// An Operation's client time.
    pub fn time(&self, op: &IndexedOp) -> u64 {
        op.client_time
    }

    /// The current View, or `None` when the log is empty.
    pub fn view(&self) -> Result<Option<View>, CliError> {
        let Some(id) = self.idx.current_view() else {
            return Ok(None);
        };
        let bytes = self.store.get(id)?;
        Ok(Some(View::decode(&bytes).map_err(KernelError::from)?))
    }

    /// The Change stored at `id`.
    pub fn change(&self, id: &ObjectId) -> Result<Change, CliError> {
        let bytes = self.store.get(id)?;
        Ok(Change::decode(&bytes).map_err(KernelError::from)?)
    }
}

impl<S: ObjectStore> RevsetContext for Listing<'_, S> {
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
        let signer = self.revision_signer(id);
        let mut fields = vec![signer];
        if let Some(identity) = self.observed_identity(id)? {
            fields.push(utf8_or_escape(&identity.author).into_owned());
        }
        Ok(fields)
    }

    fn is_mine(&mut self, id: &ObjectId) -> Result<bool, CliError> {
        let Some(op) = self.idx.creator(id) else {
            return Ok(false);
        };
        Ok(op.run.is_none() && self.you.as_ref() == Some(&op.signer))
    }

    fn agent_fields(&mut self, id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        let Some(op) = self.idx.creator(id) else {
            return Ok(None);
        };
        let Some(run) = op.run.clone() else {
            return Ok(None);
        };
        let mut fields = vec![hex::encode(&run), self.signer(op)];
        if let Some(workload) = self.workload(op, &run) {
            fields.push(utf8_or_escape(&workload).into_owned());
        }
        Ok(Some(fields))
    }
}

fn changed_git_refs(previous: Option<&GitSyncRecord>, current: &GitSyncRecord) -> Vec<Vec<u8>> {
    let before: BTreeMap<&[u8], &GitId> = previous.map_or_else(BTreeMap::new, |sync| {
        sync.refs()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after: BTreeMap<&[u8], &GitId> = current
        .refs()
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();
    let mut refs: Vec<Vec<u8>> = after
        .iter()
        .filter(|(name, id)| before.get(*name) != Some(*id))
        .map(|(name, _)| (*name).to_vec())
        .chain(
            before
                .keys()
                .filter(|name| !after.contains_key(*name))
                .map(|name| (*name).to_vec()),
        )
        .collect();
    refs.sort();
    if previous.is_none_or(|sync| {
        sync.head != current.head || sync.workspace_heads() != current.workspace_heads()
    }) {
        let mut out = vec![b"HEAD".to_vec()];
        out.extend(refs);
        out
    } else {
        refs
    }
}

fn ensure_git_sync_record(
    store: &impl ObjectStore,
    sync_id: &ObjectId,
    git_sync_records: &mut HashMap<ObjectId, GitSyncRecord>,
) -> Result<(), CliError> {
    if !git_sync_records.contains_key(sync_id) {
        let bytes = store.get(sync_id)?;
        let sync = GitSyncRecord::decode(&bytes).map_err(KernelError::from)?;
        git_sync_records.insert(sync_id.clone(), sync);
    }
    Ok(())
}

fn resolve_git_operation_info(
    store: &impl ObjectStore,
    idx: &OpIndex,
    op_position: usize,
    git_sync_positions: &mut Option<Vec<usize>>,
    git_sync_records: &mut HashMap<ObjectId, GitSyncRecord>,
) -> Result<GitOperationSummary, CliError> {
    let missing = || CliError::GitData("git sync operation has no Git_Sync_Record output");
    let positions = match git_sync_positions {
        Some(positions) => positions,
        None => {
            let collected: Vec<usize> = idx
                .ops()
                .iter()
                .filter(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
                .map(|op| op.position)
                .collect();
            if collected.len() != idx.git_syncs().len() {
                return Err(missing());
            }
            git_sync_positions.insert(collected)
        }
    };
    let sync_index = positions
        .binary_search(&op_position)
        .map_err(|_| missing())?;
    let sync_id = idx.git_syncs().get(sync_index).ok_or_else(missing)?;
    let prev_sync_id = sync_index
        .checked_sub(1)
        .and_then(|prev| idx.git_syncs().get(prev));
    ensure_git_sync_record(store, sync_id, git_sync_records)?;
    if let Some(prev_id) = prev_sync_id {
        ensure_git_sync_record(store, prev_id, git_sync_records)?;
    }
    let sync = git_sync_records
        .get(sync_id)
        .ok_or(CliError::GitData("git sync record not loaded"))?;
    let previous = match prev_sync_id {
        Some(prev_id) => Some(
            git_sync_records
                .get(prev_id)
                .ok_or(CliError::GitData("git sync record not loaded"))?,
        ),
        None => None,
    };
    Ok(GitOperationSummary {
        commits: sync.commits.len(),
        refs_since_previous_sync: changed_git_refs(previous, sync),
    })
}

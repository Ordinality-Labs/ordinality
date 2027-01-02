//! Signer and local/Git operation summary formatting for [`super`].

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::log_helpers::{
    hex_prefix, prefix, read_workload, CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX,
};
use crate::display::escape;
use crate::error::CliError;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::Repo;
use crate::trust::TrustStore;
use crate::wc::tree::TreeCache;

struct OpRecordDetails {
    delegation: Option<Vec<u8>>,
    outputs: Vec<ObjectId>,
}

pub(super) struct OpSummaryFormatter<'a> {
    repo: &'a Repo,
    idx: &'a OpIndex,
    you: Option<KeyId>,
    trust: TrustStore,
    tree_cache: TreeCache<'a>,
    details: HashMap<usize, OpRecordDetails>,
    workloads: HashMap<Vec<u8>, Option<Vec<u8>>>,
    git_sync_positions: Option<Vec<usize>>,
    git_sync_records: HashMap<ObjectId, GitSyncRecord>,
}

impl<'a> OpSummaryFormatter<'a> {
    pub(super) fn new(
        repo: &'a Repo,
        idx: &'a OpIndex,
        you: Option<KeyId>,
        trust: TrustStore,
    ) -> Self {
        Self {
            repo,
            idx,
            you,
            trust,
            tree_cache: TreeCache::new(repo.store()),
            details: HashMap::new(),
            workloads: HashMap::new(),
            git_sync_positions: None,
            git_sync_records: HashMap::new(),
        }
    }

    fn record_details(&mut self, position: usize) -> Result<&OpRecordDetails, CliError> {
        if !self.details.contains_key(&position) {
            let corrupt = || KernelError::Corrupt {
                index: u64::try_from(position).unwrap_or(u64::MAX),
            };
            let stored = self.idx.record(position)?;
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .and_then(|signed| signed.decode_record())
                .map_err(|_| corrupt())?;
            self.details.insert(
                position,
                OpRecordDetails {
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

    fn workload(&mut self, op: &IndexedOp, run: &[u8]) -> Option<Vec<u8>> {
        if let Some(cached) = self.workloads.get(run) {
            return cached.clone();
        }
        let delegation = self
            .record_details(op.position)
            .ok()
            .and_then(|d| d.delegation.clone())?;
        let found = read_workload(self.repo, run, &delegation);
        self.workloads.insert(run.to_vec(), found.clone());
        found
    }

    pub(super) fn signer(&mut self, op: &IndexedOp) -> String {
        if let Some(run) = op.run.clone() {
            let run_prefix = hex_prefix(&run, RUN_PREFIX);
            return match self.workload(op, &run) {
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

    pub(super) fn detail(&mut self, op: &IndexedOp) -> Result<String, CliError> {
        if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            return Ok(self
                .render_git_summary(op)?
                .map_or_else(String::new, |s| format!("  {s}")));
        }
        let fallback_created;
        let created: &[ObjectId] = if !op.created.is_empty() {
            op.created.as_slice()
        } else {
            fallback_created = self
                .record_details(op.position)?
                .outputs
                .get(1..)
                .unwrap_or(&[])
                .to_vec();
            &fallback_created
        };
        Ok(
            render_local_operation(self.repo, &mut self.tree_cache, created)
                .map_or_else(String::new, |s| format!("  {s}")),
        )
    }

    fn render_git_summary(&mut self, op: &IndexedOp) -> Result<Option<String>, CliError> {
        let missing = || CliError::GitData("git sync operation has no Git_Sync_Record output");
        let positions = match self.git_sync_positions {
            Some(ref positions) => positions,
            None => {
                let collected: Vec<usize> = self
                    .idx
                    .ops()
                    .iter()
                    .filter(|o| matches!(o.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
                    .map(|o| o.position)
                    .collect();
                if collected.len() != self.idx.git_syncs().len() {
                    return Err(missing());
                }
                self.git_sync_positions.insert(collected)
            }
        };
        let Ok(sync_index) = positions.binary_search(&op.position) else {
            return Err(missing());
        };
        let sync_id = self
            .idx
            .git_syncs()
            .get(sync_index)
            .ok_or_else(missing)?
            .clone();
        let prev_sync_id = sync_index
            .checked_sub(1)
            .and_then(|prev| self.idx.git_syncs().get(prev))
            .cloned();
        self.ensure_git_sync_record(&sync_id)?;
        if let Some(ref prev_id) = prev_sync_id {
            self.ensure_git_sync_record(prev_id)?;
        }
        let sync = self
            .git_sync_records
            .get(&sync_id)
            .ok_or(CliError::GitData("git sync record not loaded"))?;
        let previous = match prev_sync_id {
            Some(ref prev_id) => Some(
                self.git_sync_records
                    .get(prev_id)
                    .ok_or(CliError::GitData("git sync record not loaded"))?,
            ),
            None => None,
        };
        let verb = if op.op_type == op_type::GIT_IMPORT {
            "imported"
        } else {
            "exported"
        };
        let commits = sync.commits.len();
        let word = if commits == 1 { "commit" } else { "commits" };
        let changed = changed_git_refs(previous, sync);
        let refs = if changed.is_empty() {
            "none".to_owned()
        } else {
            changed
                .iter()
                .map(|r| escape(r))
                .collect::<Vec<_>>()
                .join(", ")
        };
        Ok(Some(format!(
            "{verb} {commits} {word}; ref changes since previous sync: {refs}"
        )))
    }

    fn ensure_git_sync_record(&mut self, sync_id: &ObjectId) -> Result<(), CliError> {
        if !self.git_sync_records.contains_key(sync_id) {
            let bytes = self.repo.store().get(sync_id)?;
            let sync = GitSyncRecord::decode(&bytes).map_err(KernelError::from)?;
            self.git_sync_records.insert(sync_id.clone(), sync);
        }
        Ok(())
    }
}

fn render_local_operation(
    repo: &Repo,
    tree_cache: &mut TreeCache<'_>,
    created: &[ObjectId],
) -> Option<String> {
    let primary_id = created.first()?;
    let bytes = repo.store().get(primary_id).ok()?;
    let change = Change::decode(&bytes).ok()?;
    let rendered_id = change.id.render();
    let change_prefix = prefix(&rendered_id, CHANGE_PREFIX);
    let rev_prefix = hex_prefix(primary_id.digest(), HEX_PREFIX);

    let file_count = if let Some(parent_id) = change.parents.first() {
        repo.store()
            .get(parent_id)
            .ok()
            .and_then(|parent_bytes| Change::decode(&parent_bytes).ok())
            .and_then(|parent| tree_cache.diff_trees(&parent.tree, &change.tree).ok())
            .map(|diff| diff.len())
    } else {
        tree_cache.leaf_count(&change.tree).ok()
    };

    let mut summary = format!("{change_prefix} {rev_prefix}");
    if let Some(count) = file_count {
        let word = if count == 1 { "file" } else { "files" };
        let _ = write!(summary, " ({count} {word})");
    }
    if !change.description.is_empty() {
        summary.push(' ');
        summary.push_str(&escape(&change.description));
    }
    Some(summary)
}

fn changed_git_refs(previous: Option<&GitSyncRecord>, current: &GitSyncRecord) -> Vec<Vec<u8>> {
    let before: BTreeMap<&[u8], _> = previous.map_or_else(BTreeMap::new, |sync| {
        sync.refs()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after: BTreeMap<&[u8], _> = current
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

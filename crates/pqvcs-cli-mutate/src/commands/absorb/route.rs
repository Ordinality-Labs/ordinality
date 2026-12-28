//! Conservative blame-based hunk extraction and target routing for `ord absorb`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use pqvcs_cli_engine::commands::apply_core::hunk::ExactHunkValidator;
use pqvcs_cli_engine::commands::apply_core::parser::{Hunk, HunkLine, HunkLineKind};
use pqvcs_cli_engine::commands::diff_core::plan_tree_diffs;
use pqvcs_cli_engine::commands::file_blame::{
    blame_dag, BlamePath, BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES,
};
use pqvcs_cli_engine::commands::file_diff::{match_lines, DEFAULT_CONTEXT_LINES};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind};
use pqvcs_kernel::store::ObjectStore;

use super::super::integrate::{ensure_no_existing_conflicts, rev_prefix};
use super::ancestry::{get_or_load_change, AncestryResolver, TargetScope};
use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::merge::{is_utf8_text, looks_binary, split_lines};
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

/// Deterministic skip reason for an unabsorbed file or hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SkipReason {
    NewFile,
    DeletedFile,
    BinaryFile,
    NonRegularFile,
    ModeChange,
    Ambiguous,
    MultipleOwners,
    ImmutableTarget,
    OutOfScope,
    NonMatching,
}

impl SkipReason {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::NewFile => "new_file",
            Self::DeletedFile => "deleted_file",
            Self::BinaryFile => "binary_file",
            Self::NonRegularFile => "non_regular_file",
            Self::ModeChange => "mode_change",
            Self::Ambiguous => "ambiguous",
            Self::MultipleOwners => "multi_owner",
            Self::ImmutableTarget => "immutable_target",
            Self::OutOfScope => "out_of_scope",
            Self::NonMatching => "non_matching",
        }
    }
}

/// One hunk routed to a mutable target revision.
#[derive(Debug, Clone)]
pub(super) struct AbsorbHunkRecord {
    pub(super) path: Vec<u8>,
    pub(super) header: String,
    pub(super) old_start: usize,
    pub(super) old_count: usize,
    pub(super) new_start: usize,
    pub(super) new_count: usize,
    pub(super) target_revision: ObjectId,
    pub(super) target_change_id: ChangeId,
    pub(super) new_target_revision: Option<ObjectId>,
}

/// One file or hunk skipped and left intact in the source revision.
#[derive(Debug, Clone)]
pub(super) struct SkippedHunkRecord {
    pub(super) path: Vec<u8>,
    pub(super) header: Option<String>,
    pub(super) old_start: Option<usize>,
    pub(super) old_count: Option<usize>,
    pub(super) new_start: Option<usize>,
    pub(super) new_count: Option<usize>,
    pub(super) reason: SkipReason,
    pub(super) detail: String,
}

/// Routing result across all modified files in the source revision.
pub(super) struct RoutingResult {
    pub(super) absorbed_hunks: Vec<AbsorbHunkRecord>,
    pub(super) skipped_hunks: Vec<SkippedHunkRecord>,
    pub(super) target_hunks: HashMap<ObjectId, BTreeMap<Vec<u8>, Vec<Hunk>>>,
    pub(super) remaining_source_patches: BTreeMap<Vec<u8>, Option<Entry>>,
}

#[derive(Debug, Clone, Copy)]
struct RawChange {
    old_start: usize,
    old_end: usize,
    new_start: usize,
    new_end: usize,
}

impl RawChange {
    fn old_count(self) -> usize {
        self.old_end.saturating_sub(self.old_start)
    }

    fn new_count(self) -> usize {
        self.new_end.saturating_sub(self.new_start)
    }

    fn display_old_start(self) -> usize {
        if self.old_count() == 0 {
            self.old_start
        } else {
            self.old_start.saturating_add(1)
        }
    }

    fn display_new_start(self) -> usize {
        if self.new_count() == 0 {
            self.new_start
        } else {
            self.new_start.saturating_add(1)
        }
    }

    fn display_header(self) -> String {
        format!(
            "@@ -{},{} +{},{} @@",
            self.display_old_start(),
            self.old_count(),
            self.display_new_start(),
            self.new_count(),
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plan_file_hunks(
    repo: &Repo,
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    active_wc: &ObjectId,
    parent_id: &ObjectId,
    parent_tree: &ObjectId,
    source_tree: &ObjectId,
    repo_paths: &[Vec<u8>],
    scope: &TargetScope,
    ancestry: &mut AncestryResolver,
) -> Result<RoutingResult, CliError> {
    let hash_alg = repo.config().hash;
    let folding = repo.config().name_folding();
    let planned = plan_tree_diffs(
        store,
        Some(parent_tree),
        source_tree,
        repo_paths,
        folding,
        None,
        None,
    )?;

    let mut absorbed_hunks = Vec::new();
    let mut skipped_hunks = Vec::new();
    let mut target_hunks: HashMap<ObjectId, BTreeMap<Vec<u8>, Vec<Hunk>>> = HashMap::new();
    let mut remaining_source_patches: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();

    let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);
    let mut checked_targets: HashSet<ObjectId> = HashSet::new();

    for entry in planned {
        match (entry.before, entry.after) {
            (None, Some(_)) => {
                skipped_hunks.push(SkippedHunkRecord::whole_file(
                    entry.path,
                    SkipReason::NewFile,
                    "newly created file has no ancestor lines to blame".to_owned(),
                ));
            }
            (Some(_), None) => {
                skipped_hunks.push(SkippedHunkRecord::whole_file(
                    entry.path,
                    SkipReason::DeletedFile,
                    "deleted file is not absorbed".to_owned(),
                ));
            }
            (Some(before), Some(after)) if !is_regular(before.kind) || !is_regular(after.kind) => {
                skipped_hunks.push(SkippedHunkRecord::whole_file(
                    entry.path,
                    SkipReason::NonRegularFile,
                    "non-regular file entry is not absorbed".to_owned(),
                ));
            }
            (Some(before), Some(after)) if before.target == after.target => {
                skipped_hunks.push(SkippedHunkRecord::whole_file(
                    entry.path,
                    SkipReason::ModeChange,
                    "file mode change is not absorbed".to_owned(),
                ));
            }
            (Some(before), Some(after)) => {
                let before_bytes = read_file(store, &before.target)?;
                let after_bytes = read_file(store, &after.target)?;
                if looks_binary(&before_bytes)
                    || looks_binary(&after_bytes)
                    || !is_utf8_text(&before_bytes)
                    || !is_utf8_text(&after_bytes)
                {
                    skipped_hunks.push(SkippedHunkRecord::whole_file(
                        entry.path,
                        SkipReason::BinaryFile,
                        "binary or non-UTF-8 file is not absorbed".to_owned(),
                    ));
                    continue;
                }

                let old_lines = split_lines(&before_bytes);
                let new_lines = split_lines(&after_bytes);
                let changes = extract_raw_changes(&old_lines, &new_lines);
                if changes.is_empty() {
                    continue;
                }

                // Mark which parent lines are modified so context expansion never overlaps an edit.
                let mut modified_old = vec![false; old_lines.len()];
                for ch in &changes {
                    for flag in modified_old
                        .get_mut(ch.old_start..ch.old_end)
                        .into_iter()
                        .flatten()
                    {
                        *flag = true;
                    }
                }

                let segments: Vec<Vec<u8>> = entry
                    .path
                    .split(|&b| b == b'/')
                    .map(|seg| seg.to_vec())
                    .collect();
                blob_cache.insert(before.target.clone(), Rc::new(before_bytes.clone()));
                let blamed = blame_dag(
                    store,
                    change_cache,
                    tree_cache,
                    &mut blob_cache,
                    parent_id,
                    BlamePath {
                        names: &segments,
                        folding,
                    },
                    0..old_lines.len(),
                )?;

                // Cache one incremental exact-match validator per (owner, path).
                let mut target_validators: HashMap<ObjectId, Option<ExactHunkValidator>> =
                    HashMap::new();
                // Track accepted hunks per target revision for final materialization.
                let mut accepted_for_target: HashMap<ObjectId, Vec<Hunk>> = HashMap::new();
                let mut skipped_changes: Vec<RawChange> = Vec::new();
                let mut absorbed_any_in_file = false;

                for ch in changes {
                    let owner = match resolve_hunk_owner(ch, &blamed) {
                        Ok(owner) => owner,
                        Err((reason, detail)) => {
                            skipped_hunks.push(SkippedHunkRecord::for_change(
                                entry.path.clone(),
                                ch,
                                reason,
                                detail,
                            ));
                            skipped_changes.push(ch);
                            continue;
                        }
                    };

                    let scope_rejection = match scope {
                        TargetScope::Explicit(allowed) => {
                            if allowed.contains(&owner) {
                                None
                            } else {
                                Some((
                                    SkipReason::OutOfScope,
                                    format!(
                                        "blamed revision {} is outside the mutable target set",
                                        rev_prefix(&owner)
                                    ),
                                ))
                            }
                        }
                        TargetScope::AllAncestors => None,
                        TargetScope::NonRemote => {
                            if ancestry.is_remote_immutable(store, change_cache, &owner)? {
                                Some((
                                    SkipReason::ImmutableTarget,
                                    format!(
                                        "blamed revision {} is reachable from a remote-tracking branch",
                                        rev_prefix(&owner)
                                    ),
                                ))
                            } else {
                                None
                            }
                        }
                    };
                    if let Some((reason, detail)) = scope_rejection {
                        skipped_hunks.push(SkippedHunkRecord::for_change(
                            entry.path.clone(),
                            ch,
                            reason,
                            detail,
                        ));
                        skipped_changes.push(ch);
                        continue;
                    }

                    let target_change = get_or_load_change(store, change_cache, &owner)?;
                    if checked_targets.insert(owner.clone()) {
                        ensure_no_existing_conflicts(
                            tree_cache,
                            &owner,
                            &target_change,
                            active_wc,
                            "absorb into",
                        )?;
                    }

                    if !target_validators.contains_key(&owner) {
                        let loaded = load_target_utf8_file(
                            store,
                            tree_cache,
                            &target_change.tree,
                            &segments,
                            folding,
                        )?;
                        target_validators
                            .insert(owner.clone(), loaded.map(ExactHunkValidator::new));
                    }
                    let Some(validator) =
                        target_validators.get_mut(&owner).and_then(Option::as_mut)
                    else {
                        skipped_hunks.push(SkippedHunkRecord::for_change(
                            entry.path.clone(),
                            ch,
                            SkipReason::NonMatching,
                            format!(
                                "target revision {} does not contain a matching UTF-8 text file",
                                rev_prefix(&owner)
                            ),
                        ));
                        skipped_changes.push(ch);
                        continue;
                    };

                    let (hunk, ctx_count) = build_contextual_hunk(
                        store,
                        change_cache,
                        ancestry,
                        &owner,
                        ch,
                        &old_lines,
                        &new_lines,
                        &modified_old,
                        &blamed,
                    )?;

                    // Reject zero-context hunks whose old lines match multiple locations in target.
                    if ctx_count == 0 {
                        let needle = old_lines.get(ch.old_start..ch.old_end).unwrap_or_default();
                        let matches = validator.count_exact_occurrences(needle);
                        if matches > 1 {
                            skipped_hunks.push(SkippedHunkRecord::for_change(
                                entry.path.clone(),
                                ch,
                                SkipReason::Ambiguous,
                                format!(
                                    "zero-context hunk matches {matches} locations in target revision {}",
                                    rev_prefix(&owner)
                                ),
                            ));
                            skipped_changes.push(ch);
                            continue;
                        }
                    }

                    if let Err(err) = validator.validate_next(&hunk) {
                        skipped_hunks.push(SkippedHunkRecord::for_change(
                            entry.path.clone(),
                            ch,
                            SkipReason::NonMatching,
                            format!(
                                "exact hunk match failed on target revision {}: {}",
                                rev_prefix(&owner),
                                err.reason
                            ),
                        ));
                        skipped_changes.push(ch);
                        continue;
                    }
                    accepted_for_target
                        .entry(owner.clone())
                        .or_default()
                        .push(hunk);

                    absorbed_any_in_file = true;
                    absorbed_hunks.push(AbsorbHunkRecord {
                        path: entry.path.clone(),
                        header: ch.display_header(),
                        old_start: ch.display_old_start(),
                        old_count: ch.old_count(),
                        new_start: ch.display_new_start(),
                        new_count: ch.new_count(),
                        target_revision: owner.clone(),
                        target_change_id: target_change.id,
                        new_target_revision: None,
                    });
                }

                if absorbed_any_in_file {
                    for (target_rev, hunks) in accepted_for_target {
                        if !hunks.is_empty() {
                            target_hunks
                                .entry(target_rev)
                                .or_default()
                                .insert(entry.path.clone(), hunks);
                        }
                    }

                    if skipped_changes.is_empty() {
                        // All text hunks absorbed; preserve any mode change on the source entry.
                        remaining_source_patches.insert(
                            entry.path,
                            Some(Entry {
                                kind: after.kind,
                                target: before.target,
                            }),
                        );
                    } else {
                        let rem_bytes =
                            materialize_changes(&old_lines, &new_lines, &skipped_changes);
                        let rem_blob =
                            store_file(store, hash_alg, &rem_bytes, &ChunkerParams::default())?;
                        remaining_source_patches.insert(
                            entry.path,
                            Some(Entry {
                                kind: after.kind,
                                target: rem_blob,
                            }),
                        );
                    }
                }
            }
            (None, None) => {}
        }
    }

    Ok(RoutingResult {
        absorbed_hunks,
        skipped_hunks,
        target_hunks,
        remaining_source_patches,
    })
}

impl SkippedHunkRecord {
    fn whole_file(path: Vec<u8>, reason: SkipReason, detail: String) -> Self {
        Self {
            path,
            header: None,
            old_start: None,
            old_count: None,
            new_start: None,
            new_count: None,
            reason,
            detail,
        }
    }

    fn for_change(path: Vec<u8>, ch: RawChange, reason: SkipReason, detail: String) -> Self {
        Self {
            path,
            header: Some(ch.display_header()),
            old_start: Some(ch.display_old_start()),
            old_count: Some(ch.old_count()),
            new_start: Some(ch.display_new_start()),
            new_count: Some(ch.new_count()),
            reason,
            detail,
        }
    }
}

fn is_regular(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

fn extract_raw_changes(old_lines: &[&[u8]], new_lines: &[&[u8]]) -> Vec<RawChange> {
    let matches = match_lines(old_lines, new_lines);
    let mut changes = Vec::new();
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;

    for (m_old, m_new) in matches {
        if old_pos < m_old || new_pos < m_new {
            changes.push(RawChange {
                old_start: old_pos,
                old_end: m_old,
                new_start: new_pos,
                new_end: m_new,
            });
        }
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    if old_pos < old_lines.len() || new_pos < new_lines.len() {
        changes.push(RawChange {
            old_start: old_pos,
            old_end: old_lines.len(),
            new_start: new_pos,
            new_end: new_lines.len(),
        });
    }
    changes
}

fn resolve_hunk_owner(
    ch: RawChange,
    blamed: &[Option<ObjectId>],
) -> Result<ObjectId, (SkipReason, String)> {
    if ch.old_count() > 0 {
        let mut owner: Option<&ObjectId> = None;
        for line_idx in ch.old_start..ch.old_end {
            let Some(Some(rev)) = blamed.get(line_idx) else {
                return Err((
                    SkipReason::Ambiguous,
                    "deleted or modified line has no blamed revision".to_owned(),
                ));
            };
            match owner {
                None => owner = Some(rev),
                Some(prev) if prev == rev => {}
                Some(prev) => {
                    return Err((
                        SkipReason::MultipleOwners,
                        format!(
                            "hunk spans lines from multiple revisions ({} and {})",
                            rev_prefix(prev),
                            rev_prefix(rev)
                        ),
                    ));
                }
            }
        }
        owner.cloned().ok_or_else(|| {
            (
                SkipReason::Ambiguous,
                "hunk has no attributable lines".to_owned(),
            )
        })
    } else {
        // Pure insertion: require immediate surrounding boundary lines to agree on one owner.
        if blamed.is_empty() {
            return Err((
                SkipReason::Ambiguous,
                "pure insertion into empty file has no ancestor lines to blame".to_owned(),
            ));
        }
        let before = ch
            .old_start
            .checked_sub(1)
            .and_then(|idx| blamed.get(idx))
            .and_then(Option::as_ref);
        let after = blamed.get(ch.old_start).and_then(Option::as_ref);
        match (before, after) {
            (Some(a), Some(b)) if a == b => Ok(a.clone()),
            (Some(a), Some(b)) => Err((
                SkipReason::Ambiguous,
                format!(
                    "pure insertion sits between lines from different revisions ({} and {})",
                    rev_prefix(a),
                    rev_prefix(b)
                ),
            )),
            (Some(a), None) | (None, Some(a)) => Ok(a.clone()),
            (None, None) => Err((
                SkipReason::Ambiguous,
                "pure insertion has no attributable adjacent lines".to_owned(),
            )),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_contextual_hunk(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    ancestry: &mut AncestryResolver,
    target_owner: &ObjectId,
    ch: RawChange,
    old_lines: &[&[u8]],
    new_lines: &[&[u8]],
    modified_old: &[bool],
    blamed: &[Option<ObjectId>],
) -> Result<(Hunk, usize), CliError> {
    let mut lead_start = ch.old_start;
    let mut lead_count = 0usize;
    while lead_count < DEFAULT_CONTEXT_LINES && lead_start > 0 {
        let cand = lead_start.saturating_sub(1);
        if modified_old.get(cand).copied().unwrap_or(true) {
            break;
        }
        let Some(Some(owner)) = blamed.get(cand) else {
            break;
        };
        if !ancestry.is_ancestor(store, change_cache, owner, target_owner)? {
            break;
        }
        lead_start = cand;
        lead_count = lead_count.saturating_add(1);
    }

    let mut trail_end = ch.old_end;
    let mut trail_count = 0usize;
    while trail_count < DEFAULT_CONTEXT_LINES && trail_end < old_lines.len() {
        let cand = trail_end;
        if modified_old.get(cand).copied().unwrap_or(true) {
            break;
        }
        let Some(Some(owner)) = blamed.get(cand) else {
            break;
        };
        if !ancestry.is_ancestor(store, change_cache, owner, target_owner)? {
            break;
        }
        trail_end = trail_end.saturating_add(1);
        trail_count = trail_count.saturating_add(1);
    }

    let mut lines = Vec::with_capacity(
        lead_count
            .saturating_add(ch.old_count())
            .saturating_add(ch.new_count())
            .saturating_add(trail_count),
    );
    for idx in lead_start..ch.old_start {
        if let Some(raw) = old_lines.get(idx) {
            lines.push(raw_line_to_hunk_line(HunkLineKind::Context, raw));
        }
    }
    for idx in ch.old_start..ch.old_end {
        if let Some(raw) = old_lines.get(idx) {
            lines.push(raw_line_to_hunk_line(HunkLineKind::Delete, raw));
        }
    }
    for idx in ch.new_start..ch.new_end {
        if let Some(raw) = new_lines.get(idx) {
            lines.push(raw_line_to_hunk_line(HunkLineKind::Add, raw));
        }
    }
    for idx in ch.old_end..trail_end {
        if let Some(raw) = old_lines.get(idx) {
            lines.push(raw_line_to_hunk_line(HunkLineKind::Context, raw));
        }
    }

    let old_count = trail_end.saturating_sub(lead_start);
    let new_count = lead_count
        .saturating_add(ch.new_count())
        .saturating_add(trail_count);
    let old_start = if old_count == 0 {
        lead_start
    } else {
        lead_start.saturating_add(1)
    };
    let new_start_0 = ch.new_start.saturating_sub(lead_count);
    let new_start = if new_count == 0 {
        new_start_0
    } else {
        new_start_0.saturating_add(1)
    };
    let header = format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@");

    Ok((
        Hunk {
            header,
            old_start,
            old_count,
            new_start,
            new_count,
            lines,
        },
        lead_count.saturating_add(trail_count),
    ))
}

fn raw_line_to_hunk_line(kind: HunkLineKind, raw: &[u8]) -> HunkLine {
    if let Some(stripped) = raw.strip_suffix(b"\n") {
        HunkLine {
            kind,
            content: stripped.to_vec(),
            has_newline: true,
        }
    } else {
        HunkLine {
            kind,
            content: raw.to_vec(),
            has_newline: false,
        }
    }
}

fn materialize_changes(old_lines: &[&[u8]], new_lines: &[&[u8]], changes: &[RawChange]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for ch in changes {
        if let Some(unchanged) = old_lines.get(cursor..ch.old_start) {
            for line in unchanged {
                out.extend_from_slice(line);
            }
        }
        if let Some(added) = new_lines.get(ch.new_start..ch.new_end) {
            for line in added {
                out.extend_from_slice(line);
            }
        }
        cursor = ch.old_end;
    }
    if let Some(tail) = old_lines.get(cursor..) {
        for line in tail {
            out.extend_from_slice(line);
        }
    }
    out
}

fn load_target_utf8_file(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    tree_id: &ObjectId,
    segments: &[Vec<u8>],
    folding: crate::wc::portable::NameFolding,
) -> Result<Option<Vec<u8>>, CliError> {
    let Some((kind, blob_id)) =
        pqvcs_cli_core::tree_path::lookup_cached(tree_cache, tree_id, segments, folding)?
    else {
        return Ok(None);
    };
    if !is_regular(kind) {
        return Ok(None);
    }
    let bytes = read_file(store, &blob_id)?;
    if looks_binary(&bytes) || !is_utf8_text(&bytes) {
        return Ok(None);
    }
    Ok(Some(bytes))
}

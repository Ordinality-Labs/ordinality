//! `ord apply [OPTIONS] [PATCH...]` — native zero-dependency unified diff
//! application with read-only `--check`/`--dry-run`, agent scope enforcement,
//! `--3way` conflict fallback, `--save`, and `--json`.

pub(crate) mod binary;
pub(crate) mod hunk;
pub(crate) mod parser;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::agent::enforce_agent_scope;
use crate::commands::dry_run::run_dry_run;
use crate::commands::integrate::{after_snapshot, load_change};
use crate::commands::save::{
    id_prefix, print_snapshot_warnings, stage_save_objects_in_batch, write_stdout,
};
use crate::commands::undo::refuse_git_in_progress;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::merge::looks_binary;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::merge_trees;

use self::binary::{apply_binary_block, BinaryBlockKind};
use self::hunk::{
    apply_hunks_exact, expected_deleted_file, materialize_created_file,
    synthesize_absent_file_three_way, synthesize_three_way,
};
use self::parser::{parse_patch, FilePatch, PatchOp};

const CHANGE_PREFIX_CHARS: usize = 8;

/// Arguments of `ord apply`.
#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Strip <N> leading path components from patch file paths (default: 1).
    #[arg(short = 'p', long = "strip", default_value_t = 1, value_name = "N")]
    pub strip: usize,
    /// Apply the patch in reverse (invert additions and deletions).
    #[arg(long)]
    pub reverse: bool,
    /// Check whether the patch applies cleanly without modifying the repository or working copy.
    #[arg(long)]
    pub check: bool,
    /// Preview planned file changes without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Fall back to 3-way merge when hunks do not match exactly, recording unresolved hunks as conflicts.
    #[arg(long = "3way")]
    pub three_way: bool,
    /// Describe and save the applied change in a single signed save operation.
    #[arg(long)]
    pub save: bool,
    /// Description for the saved change (requires `--save`).
    #[arg(short = 'm', long = "message", value_name = "TEXT", requires = "save")]
    pub message: Option<String>,
    /// Skip pre-save hooks when `--save` is used (allowed for human device signers only; refused in `ord agent` runs).
    #[arg(long, requires = "save")]
    pub no_verify: bool,
    /// Allow apply during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
    /// Patch file(s) to apply (`-` or omitted reads standard input).
    #[arg(value_name = "PATCH")]
    pub patches: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileOutcomeStatus {
    Created,
    Modified,
    Deleted,
    Renamed,
    Copied,
    Conflicted,
}

impl FileOutcomeStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Renamed => "renamed",
            Self::Copied => "copied",
            Self::Conflicted => "conflicted",
        }
    }
}

#[derive(Debug, Clone)]
struct FileOutcome {
    path: Vec<u8>,
    old_path: Option<Vec<u8>>,
    status: FileOutcomeStatus,
    hunks: usize,
    binary: bool,
}

#[derive(Debug)]
struct ApplyPlan {
    current: Change,
    target_tree: ObjectId,
    files: Vec<FileOutcome>,
    conflicts: Vec<Vec<u8>>,
    hunks_applied: usize,
    hunks_conflicted: usize,
}

/// Applies one or more unified diff patches to the working copy.
pub fn apply(args: &ApplyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let raw_inputs = read_patch_inputs(args, ctx)?;
    let patches = parse_all_patches(&raw_inputs, args.strip, args.reverse)?;
    let target_paths = collect_target_paths(&patches);

    if args.check || args.dry_run {
        return apply_dry_run(args, ctx, &patches, &target_paths);
    }

    let key_store = KeyStore::device_default()?;
    let mut repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;

    let now = SystemClock.now();
    let signer_preview = LazySigner::new(&repo, &key_store, now)?;
    if signer_preview.is_agent() {
        enforce_agent_scope(&repo, signer_preview.resolve()?, &target_paths, now)?;
    }

    if args.save {
        let signer_kind = if signer_preview.is_agent() {
            crate::hooks::SignerKind::Agent
        } else {
            crate::hooks::SignerKind::Device
        };
        drop(signer_preview);
        if args.no_verify {
            if signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }
            eprintln!("ord: warning: skipping pre-save hooks (--no-verify)");
        } else {
            let colocated = crate::git::colocate::is_colocated(&repo);
            if crate::hooks::has_pre_save_hooks(repo.root(), repo.config(), colocated)? {
                let repo_root = repo.root().to_path_buf();
                let config = repo.config().clone();
                drop(repo);
                crate::hooks::run_pre_save(&repo_root, &config, colocated, signer_kind)?;
                repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
                refuse_git_in_progress(&repo, args.force)?;
            }
        }
    }

    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if signer.is_agent() {
        enforce_agent_scope(&repo, signer.resolve()?, &target_paths, SystemClock.now())?;
    }

    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "apply needs the init operation first",
        ))
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
    let view =
        load_view(repo.store(), &view_id).map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let hash_alg = repo.config().hash;
    let plan = repo
        .with_store_batch(|batch| plan_apply(batch, hash_alg, &view, &patches, args.three_way))
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let old_tree = plan.current.tree.clone();
    let new_tree = plan.target_tree.clone();
    let needs_checkout = old_tree != new_tree;

    let (op, saved_change_id) = if args.save {
        let description = args.message.as_deref().unwrap_or("").as_bytes().to_vec();
        let save_time = SystemClock.now();
        let updated_current = Change {
            id: plan.current.id,
            parents: plan.current.parents.clone(),
            predecessors: plan.current.predecessors.clone(),
            tree: new_tree.clone(),
            description: plan.current.description.clone(),
            time: plan.current.time,
        };
        let (described, next, next_view) = repo
            .with_store_batch(|batch| {
                stage_save_objects_in_batch(
                    &repo,
                    &idx,
                    batch,
                    &view,
                    &view.working_copy,
                    &updated_current,
                    &description,
                    save_time,
                )
            })
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

        if needs_checkout {
            checkout::begin(&repo, &old_tree, &new_tree)
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        }
        let op = record(
            &repo,
            &mut idx,
            signer
                .resolve()
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?,
            op_type::SAVE,
            &next_view,
            &[described, next],
            None,
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        let short_change: String = plan
            .current
            .id
            .render()
            .chars()
            .take(CHANGE_PREFIX_CHARS)
            .collect();
        (op, Some(short_change))
    } else {
        let updated_change = Change {
            id: plan.current.id,
            parents: plan.current.parents.clone(),
            predecessors: vec![view.working_copy.clone()],
            tree: new_tree.clone(),
            description: plan.current.description.clone(),
            time: SystemClock.now(),
        };
        let updated_rev = repo
            .store()
            .put(&updated_change.encode().map_err(CliError::from)?)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
        let next_view = View::new_with_tags(
            updated_rev.clone(),
            view.branches().to_vec(),
            view.tags().to_vec(),
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;

        if needs_checkout {
            checkout::begin(&repo, &old_tree, &new_tree)
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        }
        let op = record(
            &repo,
            &mut idx,
            signer
                .resolve()
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?,
            op_type::RESTORE,
            &next_view,
            std::slice::from_ref(&updated_rev),
            None,
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        (op, None)
    };

    if needs_checkout {
        checkout::checkout(&repo, &mut idx, &signer, &old_tree, &new_tree).map_err(|source| {
            CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            }
        })?;
    }

    let output = if args.json {
        render_apply_json(
            "apply",
            args,
            &plan,
            Some(op.render()),
            saved_change_id.as_deref(),
        )
    } else {
        render_apply_human("applied", args, &plan, saved_change_id.as_deref())
    };

    write_stdout(&output)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn apply_dry_run(
    args: &ApplyArgs,
    ctx: &RunContext,
    patches: &[FilePatch],
    target_paths: &[Vec<u8>],
) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord apply", |state| {
        if let Ok(key_store) = KeyStore::device_default() {
            let now = SystemClock.now();
            if let Ok(signer) = LazySigner::new(state.repo, &key_store, now) {
                if signer.is_agent() {
                    enforce_agent_scope(state.repo, signer.resolve()?, target_paths, now)?;
                }
            }
        }
        let view = state.effective_view()?;
        let plan = plan_apply(
            state.overlay,
            state.repo.config().hash,
            &view,
            patches,
            args.three_way,
        )?;
        let mode = if args.check { "check" } else { "dry_run" };
        let output = if args.json {
            render_apply_json(mode, args, &plan, None, None)
        } else {
            let verb = if args.check {
                "check ok"
            } else {
                "would apply"
            };
            render_apply_human(verb, args, &plan, None)
        };
        write_stdout(&output)
    })
}

fn read_patch_inputs(args: &ApplyArgs, ctx: &RunContext) -> Result<Vec<Vec<u8>>, CliError> {
    if args.patches.is_empty() {
        return Ok(vec![read_stdin_bytes()?]);
    }
    let mut inputs = Vec::with_capacity(args.patches.len());
    let mut stdin_read = false;
    for raw_path in &args.patches {
        if raw_path == Path::new("-") {
            if stdin_read {
                return Err(CliError::Apply(
                    "standard input ('-') may only be specified once".to_owned(),
                ));
            }
            stdin_read = true;
            inputs.push(read_stdin_bytes()?);
        } else {
            let resolved = ctx.resolve_external(raw_path);
            let bytes = fs::read(&resolved).map_err(|source| CliError::Io {
                path: resolved,
                source,
            })?;
            inputs.push(bytes);
        }
    }
    Ok(inputs)
}

fn read_stdin_bytes() -> Result<Vec<u8>, CliError> {
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<stdin>"),
            source,
        })?;
    Ok(buf)
}

fn parse_all_patches(
    raw_inputs: &[Vec<u8>],
    strip: usize,
    reverse: bool,
) -> Result<Vec<FilePatch>, CliError> {
    let mut all = Vec::new();
    let iter: Box<dyn Iterator<Item = &Vec<u8>>> = if reverse {
        Box::new(raw_inputs.iter().rev())
    } else {
        Box::new(raw_inputs.iter())
    };
    for bytes in iter {
        let mut parsed = parse_patch(bytes, strip, reverse)?;
        all.append(&mut parsed);
    }
    Ok(all)
}

fn collect_target_paths(patches: &[FilePatch]) -> Vec<Vec<u8>> {
    let mut seen = BTreeSet::new();
    for patch in patches {
        seen.insert(patch.path.clone());
        if let Some(ref old_path) = patch.old_path {
            seen.insert(old_path.clone());
        }
    }
    seen.into_iter().collect()
}

#[derive(Debug, Clone)]
enum StagedFile {
    Present { bytes: Vec<u8>, kind: EntryKind },
    Absent,
}

#[derive(Debug, Clone)]
struct FileOutcomeRecord {
    status: FileOutcomeStatus,
    old_path: Option<Vec<u8>>,
    hunks: usize,
    binary: bool,
}

fn effective_kind(base: EntryKind, mode_executable: Option<bool>) -> EntryKind {
    match mode_executable {
        Some(true) => EntryKind::Executable,
        Some(false) => EntryKind::File,
        None => base,
    }
}

fn plan_apply(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    view: &View,
    patches: &[FilePatch],
    three_way: bool,
) -> Result<ApplyPlan, CliError> {
    let current = load_change(store, &view.working_copy)?;
    let mut cache = TreeCache::new(store);
    let mut staged: BTreeMap<Vec<u8>, StagedFile> = BTreeMap::new();
    let mut exact_changes: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    let mut three_way_base: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    let mut three_way_theirs: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    let mut file_records: BTreeMap<Vec<u8>, FileOutcomeRecord> = BTreeMap::new();
    let mut hunks_applied = 0usize;
    let mut hunks_conflicted = 0usize;

    for fp in patches {
        let is_binary = fp.binary.is_some();
        let allow_binary_target = is_binary || fp.hunks.is_empty();
        let hunk_count = fp.hunks.len();

        match fp.op {
            PatchOp::Create => {
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &fp.path,
                    allow_binary_target,
                )?;
                let created_bytes = if let Some(ref bp) = fp.binary {
                    apply_binary_block(&bp.forward, None)?
                } else {
                    materialize_created_file(&fp.hunks).map_err(|err| {
                        CliError::Apply(format!(
                            "patch failed for {} ({}): {}",
                            escape(&fp.path),
                            err.header,
                            err.reason
                        ))
                    })?
                };
                let kind = if fp.executable {
                    EntryKind::Executable
                } else {
                    EntryKind::File
                };
                match existing {
                    StagedFile::Absent => {
                        let blob_id =
                            store_file(store, hash_alg, &created_bytes, &ChunkerParams::default())?;
                        exact_changes.insert(
                            fp.path.clone(),
                            Some(Entry {
                                kind,
                                target: blob_id,
                            }),
                        );
                        staged.insert(
                            fp.path.clone(),
                            StagedFile::Present {
                                bytes: created_bytes,
                                kind,
                            },
                        );
                        hunks_applied = hunks_applied.saturating_add(hunk_count);
                        record_file_outcome(
                            &mut file_records,
                            &fp.path,
                            None,
                            FileOutcomeStatus::Created,
                            hunk_count,
                            is_binary,
                        );
                    }
                    StagedFile::Present { .. } => {
                        if !three_way {
                            return Err(CliError::Apply(format!(
                                "patch failed for {}: file already exists",
                                escape(&fp.path)
                            )));
                        }
                        let blob_id =
                            store_file(store, hash_alg, &created_bytes, &ChunkerParams::default())?;
                        three_way_base.insert(fp.path.clone(), None);
                        three_way_theirs.insert(
                            fp.path.clone(),
                            Some(Entry {
                                kind,
                                target: blob_id,
                            }),
                        );
                        hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                        record_file_outcome(
                            &mut file_records,
                            &fp.path,
                            None,
                            FileOutcomeStatus::Conflicted,
                            hunk_count,
                            is_binary,
                        );
                    }
                }
            }
            PatchOp::Delete => {
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &fp.path,
                    allow_binary_target || fp.old_path.is_some(),
                )?;
                let expected_bytes = if let Some(ref bp) = fp.binary {
                    match &bp.reverse {
                        Some(rev) if rev.kind == BinaryBlockKind::Literal => Some(rev.data.clone()),
                        _ => None,
                    }
                } else if let Some(ref src_path) = fp.old_path {
                    // Reversed copy: reconstruct expected copied bytes from source when present.
                    let src = load_staged_entry(
                        &mut cache,
                        store,
                        &current.tree,
                        &mut staged,
                        src_path,
                        true,
                    )?;
                    match src {
                        StagedFile::Present { bytes, .. } if fp.hunks.is_empty() => Some(bytes),
                        StagedFile::Present { bytes, .. } => {
                            apply_hunks_exact(&bytes, &fp.hunks).ok()
                        }
                        StagedFile::Absent => None,
                    }
                } else {
                    Some(expected_deleted_file(&fp.hunks).map_err(|err| {
                        CliError::Apply(format!(
                            "patch failed for {} ({}): {}",
                            escape(&fp.path),
                            err.header,
                            err.reason
                        ))
                    })?)
                };

                match existing {
                    StagedFile::Absent => {
                        if !three_way {
                            return Err(CliError::Apply(format!(
                                "patch failed for {}: file does not exist",
                                escape(&fp.path)
                            )));
                        }
                        record_file_outcome(
                            &mut file_records,
                            &fp.path,
                            None,
                            FileOutcomeStatus::Deleted,
                            hunk_count,
                            is_binary,
                        );
                    }
                    StagedFile::Present { bytes, kind } => {
                        let matches_expected =
                            expected_bytes.as_ref().is_none_or(|exp| bytes == *exp);
                        if matches_expected {
                            exact_changes.insert(fp.path.clone(), None);
                            staged.insert(fp.path.clone(), StagedFile::Absent);
                            hunks_applied = hunks_applied.saturating_add(hunk_count);
                            record_file_outcome(
                                &mut file_records,
                                &fp.path,
                                None,
                                FileOutcomeStatus::Deleted,
                                hunk_count,
                                is_binary,
                            );
                        } else if !three_way {
                            let header = fp.hunks.first().map_or("delete", |h| h.header.as_str());
                            return Err(CliError::Apply(format!(
                                "patch failed for {} ({header}): working copy content does not match deleted lines",
                                escape(&fp.path)
                            )));
                        } else if let Some(exp) = expected_bytes {
                            let base_blob =
                                store_file(store, hash_alg, &exp, &ChunkerParams::default())?;
                            three_way_base.insert(
                                fp.path.clone(),
                                Some(Entry {
                                    kind,
                                    target: base_blob,
                                }),
                            );
                            three_way_theirs.insert(fp.path.clone(), None);
                            hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                            record_file_outcome(
                                &mut file_records,
                                &fp.path,
                                None,
                                FileOutcomeStatus::Conflicted,
                                hunk_count,
                                is_binary,
                            );
                        }
                    }
                }
            }
            PatchOp::Modify => {
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &fp.path,
                    allow_binary_target,
                )?;
                match existing {
                    StagedFile::Absent => {
                        if !three_way || is_binary {
                            return Err(CliError::Apply(format!(
                                "patch failed for {}: file does not exist",
                                escape(&fp.path)
                            )));
                        }
                        let (base_bytes, theirs_bytes) =
                            synthesize_absent_file_three_way(&fp.hunks);
                        let base_blob =
                            store_file(store, hash_alg, &base_bytes, &ChunkerParams::default())?;
                        let theirs_blob =
                            store_file(store, hash_alg, &theirs_bytes, &ChunkerParams::default())?;
                        three_way_base.insert(
                            fp.path.clone(),
                            Some(Entry {
                                kind: EntryKind::File,
                                target: base_blob,
                            }),
                        );
                        three_way_theirs.insert(
                            fp.path.clone(),
                            Some(Entry {
                                kind: EntryKind::File,
                                target: theirs_blob,
                            }),
                        );
                        hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                        record_file_outcome(
                            &mut file_records,
                            &fp.path,
                            None,
                            FileOutcomeStatus::Conflicted,
                            hunk_count,
                            false,
                        );
                    }
                    StagedFile::Present { bytes, kind } => {
                        let new_kind = effective_kind(kind, fp.mode_executable);
                        if let Some(ref bp) = fp.binary {
                            let updated_bytes = apply_binary_block(&bp.forward, Some(&bytes))?;
                            let blob_id = store_file(
                                store,
                                hash_alg,
                                &updated_bytes,
                                &ChunkerParams::default(),
                            )?;
                            exact_changes.insert(
                                fp.path.clone(),
                                Some(Entry {
                                    kind: new_kind,
                                    target: blob_id,
                                }),
                            );
                            staged.insert(
                                fp.path.clone(),
                                StagedFile::Present {
                                    bytes: updated_bytes,
                                    kind: new_kind,
                                },
                            );
                            record_file_outcome(
                                &mut file_records,
                                &fp.path,
                                None,
                                FileOutcomeStatus::Modified,
                                0,
                                true,
                            );
                        } else {
                            match apply_hunks_exact(&bytes, &fp.hunks) {
                                Ok(updated_bytes) => {
                                    let blob_id = store_file(
                                        store,
                                        hash_alg,
                                        &updated_bytes,
                                        &ChunkerParams::default(),
                                    )?;
                                    exact_changes.insert(
                                        fp.path.clone(),
                                        Some(Entry {
                                            kind: new_kind,
                                            target: blob_id,
                                        }),
                                    );
                                    staged.insert(
                                        fp.path.clone(),
                                        StagedFile::Present {
                                            bytes: updated_bytes,
                                            kind: new_kind,
                                        },
                                    );
                                    hunks_applied = hunks_applied.saturating_add(hunk_count);
                                    record_file_outcome(
                                        &mut file_records,
                                        &fp.path,
                                        None,
                                        FileOutcomeStatus::Modified,
                                        hunk_count,
                                        false,
                                    );
                                }
                                Err(failure) => {
                                    if !three_way {
                                        return Err(CliError::Apply(format!(
                                            "patch failed for {} (hunk {}, {}): {}",
                                            escape(&fp.path),
                                            failure.hunk_index,
                                            failure.header,
                                            failure.reason
                                        )));
                                    }
                                    let (base_bytes, theirs_bytes) =
                                        synthesize_three_way(&bytes, &fp.hunks);
                                    let base_blob = store_file(
                                        store,
                                        hash_alg,
                                        &base_bytes,
                                        &ChunkerParams::default(),
                                    )?;
                                    let theirs_blob = store_file(
                                        store,
                                        hash_alg,
                                        &theirs_bytes,
                                        &ChunkerParams::default(),
                                    )?;
                                    three_way_base.insert(
                                        fp.path.clone(),
                                        Some(Entry {
                                            kind,
                                            target: base_blob,
                                        }),
                                    );
                                    three_way_theirs.insert(
                                        fp.path.clone(),
                                        Some(Entry {
                                            kind: new_kind,
                                            target: theirs_blob,
                                        }),
                                    );
                                    hunks_conflicted =
                                        hunks_conflicted.saturating_add(hunk_count.max(1));
                                    record_file_outcome(
                                        &mut file_records,
                                        &fp.path,
                                        None,
                                        FileOutcomeStatus::Modified,
                                        hunk_count,
                                        false,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            PatchOp::Rename | PatchOp::Copy => {
                let is_rename = fp.op == PatchOp::Rename;
                let src_path = fp.old_path.as_deref().ok_or_else(|| {
                    CliError::Apply(format!(
                        "patch failed for {}: missing source path",
                        escape(&fp.path)
                    ))
                })?;
                let src_state = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    src_path,
                    allow_binary_target,
                )?;
                let StagedFile::Present { bytes, kind } = src_state else {
                    return Err(CliError::Apply(format!(
                        "patch failed for {}: source file '{}' does not exist",
                        escape(&fp.path),
                        escape(src_path)
                    )));
                };
                if src_path != fp.path.as_slice() {
                    let dst_state = load_staged_entry(
                        &mut cache,
                        store,
                        &current.tree,
                        &mut staged,
                        &fp.path,
                        true,
                    )?;
                    if matches!(dst_state, StagedFile::Present { .. }) {
                        return Err(CliError::Apply(format!(
                            "patch failed for {}: destination file already exists",
                            escape(&fp.path)
                        )));
                    }
                }
                let updated_bytes = if let Some(ref bp) = fp.binary {
                    apply_binary_block(&bp.forward, Some(&bytes))?
                } else if !fp.hunks.is_empty() {
                    apply_hunks_exact(&bytes, &fp.hunks).map_err(|failure| {
                        CliError::Apply(format!(
                            "patch failed for {} (hunk {}, {}): {}",
                            escape(&fp.path),
                            failure.hunk_index,
                            failure.header,
                            failure.reason
                        ))
                    })?
                } else {
                    bytes
                };
                let new_kind = effective_kind(kind, fp.mode_executable);
                let blob_id =
                    store_file(store, hash_alg, &updated_bytes, &ChunkerParams::default())?;
                if is_rename && src_path != fp.path.as_slice() {
                    exact_changes.insert(src_path.to_vec(), None);
                    staged.insert(src_path.to_vec(), StagedFile::Absent);
                }
                exact_changes.insert(
                    fp.path.clone(),
                    Some(Entry {
                        kind: new_kind,
                        target: blob_id,
                    }),
                );
                staged.insert(
                    fp.path.clone(),
                    StagedFile::Present {
                        bytes: updated_bytes,
                        kind: new_kind,
                    },
                );
                hunks_applied = hunks_applied.saturating_add(hunk_count);
                record_file_outcome(
                    &mut file_records,
                    &fp.path,
                    Some(src_path.to_vec()),
                    if is_rename {
                        FileOutcomeStatus::Renamed
                    } else {
                        FileOutcomeStatus::Copied
                    },
                    hunk_count,
                    is_binary,
                );
            }
        }
    }

    let (target_tree, conflicts) = if three_way_theirs.is_empty() {
        let tree = cache.patch_tree(store, &current.tree, &exact_changes)?;
        (tree, Vec::new())
    } else {
        let base_tree = cache.patch_tree(store, &current.tree, &three_way_base)?;
        let mut combined_theirs = exact_changes;
        for (path, entry) in three_way_theirs {
            combined_theirs.insert(path, entry);
        }
        let theirs_tree = cache.patch_tree(store, &current.tree, &combined_theirs)?;
        let merged = merge_trees(
            store,
            hash_alg,
            &base_tree,
            &current.tree,
            &theirs_tree,
            ConflictOrigin::Merge,
        )?;
        (merged.tree, merged.conflicts)
    };

    let conflict_set: BTreeSet<&[u8]> = conflicts.iter().map(Vec::as_slice).collect();
    let files = file_records
        .into_iter()
        .map(|(path, rec)| {
            let final_status = if conflict_set.contains(path.as_slice()) {
                FileOutcomeStatus::Conflicted
            } else {
                rec.status
            };
            FileOutcome {
                path,
                old_path: rec.old_path,
                status: final_status,
                hunks: rec.hunks,
                binary: rec.binary,
            }
        })
        .collect();

    Ok(ApplyPlan {
        current,
        target_tree,
        files,
        conflicts,
        hunks_applied,
        hunks_conflicted,
    })
}

fn load_staged_entry(
    cache: &mut TreeCache<'_>,
    store: &dyn ObjectStore,
    root: &ObjectId,
    staged: &mut BTreeMap<Vec<u8>, StagedFile>,
    path: &[u8],
    allow_binary: bool,
) -> Result<StagedFile, CliError> {
    if let Some(existing) = staged.get(path) {
        if !allow_binary {
            if let StagedFile::Present { bytes, .. } = existing {
                if looks_binary(bytes) {
                    return Err(CliError::Apply(format!(
                        "cannot apply text patch to binary file: {}",
                        escape(path)
                    )));
                }
            }
        }
        return Ok(existing.clone());
    }
    let state = match cache.entry_at(root, path)? {
        None => StagedFile::Absent,
        Some(entry) => match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                if !allow_binary && looks_binary(&bytes) {
                    return Err(CliError::Apply(format!(
                        "cannot apply text patch to binary file: {}",
                        escape(path)
                    )));
                }
                StagedFile::Present {
                    bytes,
                    kind: entry.kind,
                }
            }
            EntryKind::Conflict => {
                return Err(CliError::PathConflicted(path.to_vec()));
            }
            EntryKind::Symlink => {
                return Err(CliError::Apply(format!(
                    "cannot apply text patch to symlink: {}",
                    escape(path)
                )));
            }
            EntryKind::Directory => {
                return Err(CliError::Apply(format!(
                    "cannot apply patch to directory: {}",
                    escape(path)
                )));
            }
            EntryKind::Submodule => {
                return Err(CliError::Apply(format!(
                    "cannot apply text patch to submodule: {}",
                    escape(path)
                )));
            }
        },
    };
    staged.insert(path.to_vec(), state.clone());
    Ok(state)
}

fn record_file_outcome(
    records: &mut BTreeMap<Vec<u8>, FileOutcomeRecord>,
    path: &[u8],
    old_path: Option<Vec<u8>>,
    status: FileOutcomeStatus,
    hunks: usize,
    binary: bool,
) {
    if let Some(entry) = records.get_mut(path) {
        entry.status = status;
        if old_path.is_some() {
            entry.old_path = old_path;
        }
        entry.hunks = entry.hunks.saturating_add(hunks);
        entry.binary |= binary;
    } else {
        records.insert(
            path.to_vec(),
            FileOutcomeRecord {
                status,
                old_path,
                hunks,
                binary,
            },
        );
    }
}

fn render_apply_human(
    verb: &str,
    args: &ApplyArgs,
    plan: &ApplyPlan,
    saved_change_id: Option<&str>,
) -> String {
    let mut out = String::new();
    let count = plan.files.len();
    let noun = if count == 1 { "file" } else { "files" };
    if let Some(change_id) = saved_change_id {
        let _ = writeln!(out, "{verb} patch to {count} {noun} (saved {change_id})");
    } else if args.save {
        let _ = writeln!(out, "{verb} patch to {count} {noun} (with --save)");
    } else {
        let _ = writeln!(out, "{verb} patch to {count} {noun}");
    }
    for file in &plan.files {
        let label = match &file.old_path {
            Some(old) => format!("{} -> {}", escape(old), escape(&file.path)),
            None => escape(&file.path),
        };
        if file.binary {
            let _ = writeln!(out, "  {} {} (binary)", file.status.as_str(), label);
        } else {
            let _ = writeln!(
                out,
                "  {} {} ({} {})",
                file.status.as_str(),
                label,
                file.hunks,
                if file.hunks == 1 { "hunk" } else { "hunks" }
            );
        }
    }
    if !plan.conflicts.is_empty() {
        let _ = writeln!(
            out,
            "conflicts ({}) recorded; run 'ord resolve --list' to inspect and resolve:",
            plan.conflicts.len()
        );
        for path in &plan.conflicts {
            let _ = writeln!(out, "  conflict {}", escape(path));
        }
    }
    out
}

fn render_apply_json(
    mode: &str,
    args: &ApplyArgs,
    plan: &ApplyPlan,
    op_id: Option<String>,
    saved_change_id: Option<&str>,
) -> String {
    let files_json = plan
        .files
        .iter()
        .map(|file| {
            let mut fields = vec![
                ("path", Json::text(escape(&file.path))),
                ("status", Json::text(file.status.as_str())),
                ("hunks", Json::Number(file.hunks as u64)),
            ];
            if let Some(ref old_path) = file.old_path {
                fields.push(("old_path", Json::text(escape(old_path))));
            }
            if file.binary {
                fields.push(("binary", Json::Bool(true)));
            }
            Json::Object(fields)
        })
        .collect();
    let conflicts_json = plan
        .conflicts
        .iter()
        .map(|path| Json::text(escape(path)))
        .collect();
    let data = Json::Object(vec![
        ("mode", Json::text(mode)),
        ("saved", Json::Bool(args.save && mode == "apply")),
        ("three_way", Json::Bool(args.three_way)),
        ("reverse", Json::Bool(args.reverse)),
        ("strip", Json::Number(args.strip as u64)),
        ("op_id", op_id.map_or(Json::Null, Json::text)),
        ("change_id", saved_change_id.map_or(Json::Null, Json::text)),
        ("hunks_applied", Json::Number(plan.hunks_applied as u64)),
        (
            "hunks_conflicted",
            Json::Number(plan.hunks_conflicted as u64),
        ),
        ("files", Json::Array(files_json)),
        ("conflicts", Json::Array(conflicts_json)),
    ]);
    json::success("apply", data)
}

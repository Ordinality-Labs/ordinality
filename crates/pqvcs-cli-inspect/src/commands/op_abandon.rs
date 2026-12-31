//! `ord op abandon`: prefix compaction of `.ord/oplog` with a signed
//! `CHECKPOINT` (25) operation record.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;

use clap::Args;
use pqvcs_cli_core::keys::{device_signer, ensure_signer_file};
use pqvcs_cli_core::ops::{invalidate_checkpoint_cache, IndexedOp, OpIndex};
use pqvcs_cli_core::repo::{LockMode, LockProbeStatus, Repo};
use pqvcs_cli_git::git::mapping as git_mapping;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{
    op_id, op_type, CheckpointAgentRun, CheckpointPrunedRef, CheckpointStash, LocalOperationRecord,
    OpCheckpointState, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

mod support;
use support::{compute_checkpoint_git_state, render_summary, write_summary_json};

use super::gc::guard::in_agent_env;
use super::log::hex_prefix;
use super::orphan::{self, OrphanItem};
use super::{open_index_read_only, open_index_write, RunContext};
use crate::error::CliError;
use crate::json;
use crate::op_resolve::resolve_op_or_latest;
use crate::revset::{self, DateBound};

/// Arguments of `ord op abandon`.
#[derive(Debug, Args)]
pub struct OpAbandonArgs {
    /// Operation range to abandon (prefix before `<OP>`, `..<OP>`, or through `..=<OP>`).
    #[arg(value_name = "RANGE")]
    pub range: Option<String>,
    /// Abandon operations strictly older than this UTC date/time or relative duration (e.g. `2026-12-01`, `30d`).
    #[arg(long, value_name = "DATE")]
    pub before: Option<String>,
    /// Keep at most the most recent `COUNT` operations, abandoning older ones.
    #[arg(long, value_name = "COUNT")]
    pub keep: Option<usize>,
    /// Preview which operations would be pruned without acquiring a write lock or modifying `.ord/oplog`.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Override open agent run, active stash, and blocking orphan guards (human-only; refused inside `ord agent` runs).
    #[arg(long)]
    pub force: bool,
}

/// Summary of what `ord op abandon` did (or would do under `--dry-run`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpAbandonSummary {
    /// Whether this was a read-only `--dry-run`.
    pub dry_run: bool,
    /// Number of operations pruned from the prefix of `.ord/oplog`.
    pub ops_pruned: u64,
    /// Number of surviving operations retained after the checkpoint.
    pub ops_kept: u64,
    /// `Op_ID` of the newly signed `CHECKPOINT` operation, if compaction ran.
    pub checkpoint_op_id: Option<ObjectId>,
    /// Byte length of `.ord/oplog` before compaction.
    pub oplog_bytes_before: u64,
    /// Byte length of `.ord/oplog` after compaction (same as before on `--dry-run`).
    pub oplog_bytes_after: u64,
    /// Whether default safety guards would block a non-`--force` run.
    pub guard_blocked: bool,
}

/// Selector describing which prefix of `.ord/oplog` to abandon.
#[derive(Debug, Clone)]
pub(crate) enum AbandonSelector {
    Range(String),
    Before(String),
    Keep(usize),
}

struct Blockers {
    open_runs: Vec<Vec<u8>>,
    active_stashes: Vec<ObjectId>,
    orphans: Vec<OrphanItem>,
}

impl Blockers {
    fn is_empty(&self) -> bool {
        self.open_runs.is_empty() && self.active_stashes.is_empty() && self.orphans.is_empty()
    }
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn validate_selector(args: &OpAbandonArgs) -> Result<AbandonSelector, CliError> {
    let count = usize::from(args.range.is_some())
        .saturating_add(usize::from(args.before.is_some()))
        .saturating_add(usize::from(args.keep.is_some()));
    if count == 0 {
        return Err(KernelError::InvalidParams(
            "specify an operation range, --before <DATE>, or --keep <COUNT>",
        )
        .into());
    }
    if count > 1 {
        return Err(KernelError::InvalidParams(
            "specify only one of RANGE, --before <DATE>, or --keep <COUNT>",
        )
        .into());
    }
    if let Some(range) = &args.range {
        Ok(AbandonSelector::Range(range.clone()))
    } else if let Some(before) = &args.before {
        Ok(AbandonSelector::Before(before.clone()))
    } else if let Some(keep) = args.keep {
        Ok(AbandonSelector::Keep(keep))
    } else {
        Err(KernelError::InvalidParams("missing abandon selector").into())
    }
}

/// Runs `ord op abandon`.
pub(super) fn op_abandon(args: &OpAbandonArgs, ctx: &RunContext) -> Result<(), CliError> {
    let selector = validate_selector(args)?;
    if in_agent_env() && (args.force || !args.dry_run) {
        return Err(CliError::AgentOpAbandon);
    }
    let lock_mode = if args.dry_run {
        LockMode::Read
    } else {
        LockMode::Write
    };
    let repo = ctx.open_repo(lock_mode)?;
    let summary = abandon_ops_in_repo(
        &repo,
        &selector,
        SystemClock.now(),
        args.dry_run,
        args.force,
        ctx.key_store_dir(),
    )?;
    if ctx.is_json() {
        json::print_success_stream(ctx, "op abandon", |w| write_summary_json(w, &summary))?;
    } else {
        ctx.print_human(&render_summary(&summary, ctx.presentation().style()))?;
    }
    Ok(())
}

/// Executes or previews checkpointed `.ord/oplog` prefix compaction on an
/// already-opened `repo`.
///
/// Shared by `ord op abandon` and `ord gc --prune-ops-before <DATE>`.
pub(crate) fn abandon_ops_in_repo(
    repo: &Repo,
    selector: &AbandonSelector,
    now_ms: u64,
    dry_run: bool,
    force: bool,
    key_store_dir: Option<&Path>,
) -> Result<OpAbandonSummary, CliError> {
    if in_agent_env() && (force || !dry_run) {
        return Err(CliError::AgentOpAbandon);
    }
    let idx = if dry_run {
        open_index_read_only(repo)?
    } else {
        open_index_write(repo)?
    };
    let ops = idx.ops();
    let oplog_path = repo.dir().join("oplog");
    let oplog_bytes_before = fs::metadata(&oplog_path)
        .map_err(|source| CliError::Io {
            path: oplog_path.clone(),
            source,
        })?
        .len();
    if ops.is_empty() {
        return Ok(OpAbandonSummary {
            dry_run,
            ops_pruned: 0,
            ops_kept: 0,
            checkpoint_op_id: None,
            oplog_bytes_before,
            oplog_bytes_after: oplog_bytes_before,
            guard_blocked: false,
        });
    }

    let prior_checkpoint = idx.checkpoint_state()?;
    let cutoff = resolve_cutoff(&idx, selector, now_ms)?;
    if cutoff == 0 {
        return Ok(OpAbandonSummary {
            dry_run,
            ops_pruned: 0,
            ops_kept: to_u64(ops.len()),
            checkpoint_op_id: None,
            oplog_bytes_before,
            oplog_bytes_after: oplog_bytes_before,
            guard_blocked: false,
        });
    }

    let blockers = detect_blockers(repo, &idx, prior_checkpoint.as_ref(), cutoff)?;
    let guard_blocked = !blockers.is_empty();
    if !dry_run && guard_blocked && !force {
        return Err(CliError::OpAbandonBlocked(format_blockers(&blockers)));
    }

    let ops_kept = to_u64(ops.len().saturating_sub(cutoff));
    let ops_pruned = to_u64(cutoff);
    if dry_run {
        return Ok(OpAbandonSummary {
            dry_run: true,
            ops_pruned,
            ops_kept,
            checkpoint_op_id: None,
            oplog_bytes_before,
            oplog_bytes_after: oplog_bytes_before,
            guard_blocked,
        });
    }

    let (checkpoint_stored, checkpoint_id, surviving_stored) = build_compaction_records(
        repo,
        &idx,
        prior_checkpoint.as_ref(),
        cutoff,
        now_ms,
        key_store_dir,
    )?;

    // Drop index/file handles before replacing `.ord/oplog` (required on Windows).
    drop(idx);

    let oplog_bytes_after =
        OpLogFile::compact_with_checkpoint(&oplog_path, &checkpoint_stored, &surviving_stored)?;
    invalidate_checkpoint_cache(repo)?;
    invalidate_git_mapping_cache(repo)?;

    Ok(OpAbandonSummary {
        dry_run: false,
        ops_pruned,
        ops_kept,
        checkpoint_op_id: Some(checkpoint_id),
        oplog_bytes_before,
        oplog_bytes_after,
        guard_blocked,
    })
}

/// Computes the number of prefix operations `0..cutoff` that would be pruned.
pub(crate) fn resolve_cutoff(
    idx: &OpIndex,
    selector: &AbandonSelector,
    now_ms: u64,
) -> Result<usize, CliError> {
    let ops = idx.ops();
    let raw_cutoff = match selector {
        AbandonSelector::Keep(count) => ops.len().saturating_sub(*count),
        AbandonSelector::Before(date_spec) => {
            let cutoff_ms = revset::parse_date_spec(date_spec)?.to_millis(now_ms, DateBound::Start);
            ops.iter()
                .position(|op| op.client_time >= cutoff_ms)
                .unwrap_or(ops.len())
        }
        AbandonSelector::Range(spec) => resolve_range_cutoff(idx, spec)?,
    };
    if raw_cutoff == 1
        && ops
            .first()
            .is_some_and(|op| op.op_type == op_type::CHECKPOINT)
    {
        return Ok(0);
    }
    Ok(raw_cutoff)
}

fn resolve_range_cutoff(idx: &OpIndex, spec: &str) -> Result<usize, CliError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(KernelError::InvalidParams("operation range cannot be empty").into());
    }
    if let Some((left, right)) = trimmed.split_once("..=") {
        ensure_prefix_start(idx, left)?;
        let target = resolve_op_or_latest(idx, right.trim())?;
        return Ok(target.position.saturating_add(1));
    }
    if let Some((left, right)) = trimmed.split_once("..") {
        ensure_prefix_start(idx, left)?;
        if right.trim().is_empty() {
            return Ok(idx.ops().len());
        }
        let target = resolve_op_or_latest(idx, right.trim())?;
        return Ok(target.position);
    }
    let target = resolve_op_or_latest(idx, trimmed)?;
    Ok(target.position)
}

fn ensure_prefix_start(idx: &OpIndex, left: &str) -> Result<(), CliError> {
    let trimmed = left.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let start = resolve_op_or_latest(idx, trimmed)?;
    if start.position != 0 {
        return Err(KernelError::InvalidParams(
            "only prefix ranges starting at the beginning of the operation log can be abandoned",
        )
        .into());
    }
    Ok(())
}

fn detect_blockers(
    repo: &Repo,
    idx: &OpIndex,
    prior: Option<&OpCheckpointState>,
    cutoff: usize,
) -> Result<Blockers, CliError> {
    let ops = idx.ops();
    // 1. Open agent runs whose RUN_START lies in `0..cutoff` (or prior checkpoint).
    let mut run_starts: BTreeMap<Vec<u8>, (ObjectId, bool)> = BTreeMap::new();
    if let Some(ckpt) = prior {
        for run in &ckpt.open_agent_runs {
            run_starts.insert(run.run_id.clone(), (run.start_op_id.clone(), true));
        }
    }
    for op in ops {
        match op.op_type {
            op_type::RUN_START => {
                if let Some(run_id) = &op.run {
                    run_starts.insert(run_id.clone(), (op.op_id.clone(), op.position < cutoff));
                }
            }
            op_type::RUN_END => {
                if let Some(run_id) = &op.run {
                    run_starts.remove(run_id);
                }
            }
            op_type::RUN_CLOSED => {
                if let Some(target_start) = &op.second_input {
                    run_starts.retain(|_, (start_id, _)| start_id != target_start);
                }
            }
            _ => {}
        }
    }
    let open_runs: Vec<Vec<u8>> = run_starts
        .into_iter()
        .filter(|(_, (_, in_pruned))| *in_pruned)
        .map(|(run_id, _)| run_id)
        .collect();

    // 2. Active stashes whose STASH_PUSH lies in `0..cutoff` (or prior checkpoint).
    let mut stashes: Vec<(ObjectId, bool)> = Vec::new();
    if let Some(ckpt) = prior {
        for stash in &ckpt.active_stashes {
            stashes.push((stash.push_op_id.clone(), true));
        }
    }
    for op in ops {
        if op.undone {
            continue;
        }
        match op.op_type {
            op_type::STASH_PUSH => {
                stashes.push((op.op_id.clone(), op.position < cutoff));
            }
            op_type::STASH_POP | op_type::STASH_DROP => {
                if let Some(target_op) = &op.second_input {
                    stashes.retain(|(id, _)| id != target_op);
                }
            }
            _ => {}
        }
    }
    let active_stashes: Vec<ObjectId> = stashes
        .into_iter()
        .filter(|(_, in_pruned)| *in_pruned)
        .map(|(id, _)| id)
        .collect();

    // 3. Shared read-only orphan scan.
    let orphan_report = orphan::scan_repo(repo, idx, LockProbeStatus::Available, None)?;
    let orphans: Vec<OrphanItem> = orphan_report
        .blocking_items()
        .into_iter()
        .cloned()
        .collect();

    Ok(Blockers {
        open_runs,
        active_stashes,
        orphans,
    })
}

fn format_blockers(blockers: &Blockers) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "op abandon refused: pruned range is required by active repository state"
    );
    for run_id in &blockers.open_runs {
        let short = hex_prefix(run_id, 12);
        let _ = writeln!(
            out,
            "  - [open agent run] run {short}: still open in the pruned range (close with 'ord agent close {short}')"
        );
    }
    for stash_op in &blockers.active_stashes {
        let short = hex_prefix(stash_op.digest(), 12);
        let _ = writeln!(
            out,
            "  - [active stash] stash op {short}: pushed in the pruned range (pop or drop with 'ord stash pop' / 'ord stash drop')"
        );
    }
    for item in &blockers.orphans {
        let _ = writeln!(
            out,
            "  - [{}] {}: {}",
            item.class.label(),
            item.id,
            item.summary
        );
        let _ = writeln!(out, "    next: {}", item.recovery.next_line());
    }
    let _ = write!(
        out,
        "next: resolve the item(s) above, or re-run 'ord op abandon --force' outside an agent run"
    );
    out
}

fn build_compaction_records(
    repo: &Repo,
    idx: &OpIndex,
    prior: Option<&OpCheckpointState>,
    cutoff: usize,
    now_ms: u64,
    key_store_dir: Option<&Path>,
) -> Result<(StoredRecord, ObjectId, Vec<StoredRecord>), CliError> {
    let ops = idx.ops();
    let last_pruned = ops
        .get(cutoff.saturating_sub(1))
        .ok_or(KernelError::InvalidParams("invalid prune cutoff"))?;
    let surviving_ops = ops.get(cutoff..).unwrap_or(&[]);
    let surviving_view_id = last_pruned.output_view.clone();
    let boundary_op_id = last_pruned.op_id.clone();

    let oplog_path = repo.dir().join("oplog");
    let (raw_log, _) = OpLogFile::open(&oplog_path)?;
    let all_stored = raw_log.read_all()?;
    let surviving_stored = all_stored.get(cutoff..).unwrap_or(&[]).to_vec();

    // Compute per-signer boundary heads.
    let signer_heads = compute_signer_heads(ops, &all_stored, prior, cutoff)?;

    // Compute open agent runs at the cutoff boundary (0..cutoff).
    let open_agent_runs = compute_boundary_open_runs(ops, prior, cutoff);

    // Compute active stashes at the cutoff boundary (0..cutoff).
    let active_stashes = compute_boundary_active_stashes(ops, prior, cutoff);

    // Compute pruned ops referenced via second_input by surviving ops.
    let referenced_pruned_ops = compute_referenced_pruned_ops(ops, prior, cutoff);

    // Compute surviving Git bridge mapping seeded from the pruned prefix.
    let (git_sync_point, git_commit_records) =
        compute_checkpoint_git_state(repo, &raw_log, ops, prior, cutoff, &surviving_view_id)?;

    let pruned_count = match prior {
        Some(ckpt) => ckpt
            .pruned_count
            .saturating_add(to_u64(cutoff.saturating_sub(1))),
        None => to_u64(cutoff),
    };

    let state = OpCheckpointState {
        pruned_count,
        boundary_op_id: boundary_op_id.clone(),
        signer_heads,
        git_sync_point,
        git_commit_records,
        open_agent_runs,
        active_stashes,
        referenced_pruned_ops,
    };

    let encoded_blob = state.to_blob()?.encode()?;
    let checkpoint_blob_id =
        repo.with_store_batch(|batch| batch.put(&encoded_blob).map_err(CliError::from))?;

    let key_store = match key_store_dir {
        Some(dir) => KeyStore::file(dir.to_path_buf()),
        None => crate::keys::device_key_store()?,
    };
    let mut notice = Vec::new();
    let device = device_signer(repo, &key_store, &mut notice)?;
    if !notice.is_empty() {
        for line in String::from_utf8_lossy(&notice).lines() {
            pqvcs_cli_core::stderr::write_line(line);
        }
    }
    let key = device.key();
    ensure_signer_file(repo, key.public())?;

    let config = repo.config();
    let checkpoint_record = LocalOperationRecord {
        operation_type: op_type::CHECKPOINT,
        repository: config.repository.to_vec(),
        signer: key.key_id(),
        delegation: None,
        agent_run: None,
        previous: boundary_op_id.digest().to_vec(),
        inputs: Vec::new(),
        outputs: vec![surviving_view_id, checkpoint_blob_id],
        client_time: now_ms,
    };
    let signed = SignedRecord::sign(&checkpoint_record, key, config.profile)?;
    let checkpoint_id = op_id(&signed, config.hash);
    let checkpoint_stored = StoredRecord::from_signed(&signed);
    let _ = surviving_ops;

    Ok((checkpoint_stored, checkpoint_id, surviving_stored))
}

fn compute_signer_heads(
    ops: &[IndexedOp],
    all_stored: &[StoredRecord],
    prior: Option<&OpCheckpointState>,
    cutoff: usize,
) -> Result<Vec<(KeyId, Vec<u8>)>, CliError> {
    let mut heads: BTreeMap<[u8; KeyId::LEN], (KeyId, Vec<u8>)> = BTreeMap::new();
    if let Some(ckpt) = prior {
        for (key_id, head) in &ckpt.signer_heads {
            heads.insert(*key_id.as_bytes(), (*key_id, head.clone()));
        }
    }
    for op in ops.get(..cutoff).unwrap_or(&[]) {
        if op.position == 0 && op.op_type == op_type::CHECKPOINT {
            // If this checkpoint's signer has a surviving op chained directly
            // from the prior checkpoint's own Op_ID, preserve that link.
            let chained_from_ckpt = ops
                .get(cutoff..)
                .unwrap_or(&[])
                .iter()
                .find(|s| s.signer == op.signer)
                .and_then(|s| all_stored.get(s.position))
                .and_then(|stored| stored.to_signed::<LocalOperationRecord>().ok())
                .and_then(|signed| signed.decode_record().ok())
                .is_some_and(|rec| rec.previous.as_slice() == op.op_id.digest());
            if chained_from_ckpt {
                heads.insert(
                    *op.signer.as_bytes(),
                    (op.signer, op.op_id.digest().to_vec()),
                );
            }
            continue;
        }
        heads.insert(
            *op.signer.as_bytes(),
            (op.signer, op.op_id.digest().to_vec()),
        );
    }
    Ok(heads.into_values().collect())
}

fn compute_boundary_open_runs(
    ops: &[IndexedOp],
    prior: Option<&OpCheckpointState>,
    cutoff: usize,
) -> Vec<CheckpointAgentRun> {
    let mut runs: BTreeMap<Vec<u8>, ObjectId> = BTreeMap::new();
    if let Some(ckpt) = prior {
        for run in &ckpt.open_agent_runs {
            runs.insert(run.run_id.clone(), run.start_op_id.clone());
        }
    }
    for op in ops.get(..cutoff).unwrap_or(&[]) {
        match op.op_type {
            op_type::RUN_START => {
                if let Some(run_id) = &op.run {
                    runs.insert(run_id.clone(), op.op_id.clone());
                }
            }
            op_type::RUN_END => {
                if let Some(run_id) = &op.run {
                    runs.remove(run_id);
                }
            }
            op_type::RUN_CLOSED => {
                if let Some(target_start) = &op.second_input {
                    runs.retain(|_, start_id| start_id != target_start);
                }
            }
            _ => {}
        }
    }
    runs.into_iter()
        .map(|(run_id, start_op_id)| CheckpointAgentRun {
            run_id,
            start_op_id,
        })
        .collect()
}

fn compute_boundary_active_stashes(
    ops: &[IndexedOp],
    prior: Option<&OpCheckpointState>,
    cutoff: usize,
) -> Vec<CheckpointStash> {
    let mut stashes: Vec<CheckpointStash> = Vec::new();
    if let Some(ckpt) = prior {
        stashes.extend(ckpt.active_stashes.iter().cloned());
    }
    for op in ops.get(..cutoff).unwrap_or(&[]) {
        if op.undone {
            continue;
        }
        match op.op_type {
            op_type::STASH_PUSH => {
                if let (Some(stash_rev), Some(base_rev)) = (op.created.first(), op.created.get(1)) {
                    stashes.push(CheckpointStash {
                        push_op_id: op.op_id.clone(),
                        stash_revision: stash_rev.clone(),
                        base_revision: base_rev.clone(),
                    });
                }
            }
            op_type::STASH_POP | op_type::STASH_DROP => {
                if let Some(target_op) = &op.second_input {
                    stashes.retain(|entry| &entry.push_op_id != target_op);
                }
            }
            _ => {}
        }
    }
    stashes
}

fn compute_referenced_pruned_ops(
    ops: &[IndexedOp],
    prior: Option<&OpCheckpointState>,
    cutoff: usize,
) -> Vec<CheckpointPrunedRef> {
    let surviving_ids: HashSet<&ObjectId> = ops
        .get(cutoff..)
        .unwrap_or(&[])
        .iter()
        .map(|op| &op.op_id)
        .collect();
    let mut pruned_types: HashMap<&ObjectId, u64> = HashMap::new();
    if let Some(ckpt) = prior {
        for r in &ckpt.referenced_pruned_ops {
            pruned_types.insert(&r.op_id, r.op_type);
        }
    }
    for op in ops.get(..cutoff).unwrap_or(&[]) {
        pruned_types.insert(&op.op_id, op.op_type);
    }

    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    let mut refs = Vec::new();
    for op in ops.get(cutoff..).unwrap_or(&[]) {
        let Some(second) = op.second_input.as_ref() else {
            continue;
        };
        if surviving_ids.contains(second) {
            continue;
        }
        if let Some(&op_type_code) = pruned_types.get(second)
            && seen.insert(second.digest())
        {
            refs.push(CheckpointPrunedRef {
                op_id: second.clone(),
                op_type: op_type_code,
            });
        }
    }
    refs
}

fn invalidate_git_mapping_cache(repo: &Repo) -> Result<(), CliError> {
    let path = git_mapping::cache_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

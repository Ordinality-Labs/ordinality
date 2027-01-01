//! Run-scoped agent checkpoints persisted locally under `.ord/runs/<run_id>/checkpoints`.
//!
//! Checkpoints are local-only unsigned labels referencing standard `op_type::SNAPSHOT`
//! (or the current run operation when the working copy is clean) so M8 wire formats
//! remain byte-for-byte unchanged. Environment variables (including `ORD_AGENT_KEY`)
//! are never written here.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{self, BoundedFile};

use super::super::save::id_prefix;
use super::super::{finish_with_context, prepare_before_snapshot, RunContext};
use super::{resolve_run, run_end};
use crate::commands::undo::active_agent_run_bytes;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::Signer;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::wc::scan::{record_scan_returning_state, scan_revision_with_store_and_context};

/// Filename inside `.ord/runs/<run_id>/` holding the local checkpoint index.
pub(super) const RUN_CHECKPOINTS_FILE: &str = "checkpoints";

/// Magic header and version tag for the local run checkpoint index binary format (v1).
const CHECKPOINTS_MAGIC: &[u8] = b"ord/run-checkpoints/v1\0";

/// Maximum file size read or written for `.ord/runs/<run_id>/checkpoints` (64 KiB).
pub(super) const MAX_CHECKPOINTS_FILE_BYTES: usize = 65_536;

/// Maximum number of checkpoints allowed per agent run.
pub(super) const MAX_CHECKPOINTS_PER_RUN: usize = 256;

/// Maximum UTF-8 byte length allowed for a checkpoint name.
pub(super) const MAX_CHECKPOINT_NAME_BYTES: usize = 128;

/// Maximum UTF-8 byte length allowed for a checkpoint `--message`.
pub(super) const MAX_CHECKPOINT_MESSAGE_BYTES: usize = 4_096;

/// Maximum canonical encoded length accepted for an [`ObjectId`] field.
const MAX_OBJECT_ID_BYTES: usize = 128;

/// Subcommands of `ord agent checkpoint`.
#[derive(Debug)]
pub enum AgentCheckpointCommand {
    /// List recorded checkpoints for an agent run.
    List(AgentCheckpointListArgs),
    /// Inspect metadata and optional diff for a single checkpoint.
    Show(Box<AgentCheckpointShowArgs>),
    /// Show unified diffs or file stats between checkpoints or current run state.
    Diff(Box<AgentCheckpointDiffArgs>),
}

/// Arguments of `ord agent checkpoint list`.
#[derive(Debug)]
pub struct AgentCheckpointListArgs {
    /// The agent run to inspect (a Run_ID hex prefix; defaults to the active agent run).
    pub run: Option<String>,
}

/// Arguments of `ord agent checkpoint show`.
#[derive(Debug)]
pub struct AgentCheckpointShowArgs {
    /// Name of the checkpoint to inspect.
    pub name: String,
    /// The agent run to inspect (a Run_ID hex prefix; defaults to the active agent run).
    pub run: Option<String>,
    /// Show per-file change kinds and line counts from the previous checkpoint or run start.
    pub stat: bool,
    /// Show unified patch diffs from the previous checkpoint or run start.
    pub patch: bool,
}

/// Arguments of `ord agent checkpoint diff`.
#[derive(Debug)]
pub struct AgentCheckpointDiffArgs {
    /// Starting checkpoint name.
    pub from: String,
    /// Ending checkpoint name (defaults to live working copy for active runs or run end for finished runs).
    pub to: Option<String>,
    /// The agent run to inspect (a Run_ID hex prefix; defaults to the active agent run).
    pub run: Option<String>,
    /// Show per-file change kinds and line counts instead of unified hunks.
    pub stat: bool,
    /// Limit diff output to these file or directory paths.
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord agent checkpoint`.
#[derive(Debug)]
pub struct AgentCheckpointArgs {
    /// Optional subcommand (`list`, `show`, `diff`).
    pub subcommand: Option<AgentCheckpointCommand>,
    /// Name of the checkpoint to record for the active agent run.
    pub name: Option<String>,
    /// Optional human-readable note for this checkpoint.
    pub message: Option<String>,
}

/// One local, unsigned checkpoint entry persisted under `.ord/runs/<run_id>/checkpoints`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointEntry {
    /// Unique checkpoint label within the run.
    pub name: String,
    /// Optional human-readable note.
    pub message: Option<String>,
    /// Creation timestamp (Unix milliseconds).
    pub(super) created_at: u64,
    /// Operation ID (`SNAPSHOT`, `RUN_START`, or current run operation) captured by this checkpoint.
    pub(super) op_id: ObjectId,
    /// Output `View` object ID of `op_id`.
    pub(super) view_id: ObjectId,
}

/// Path to `.ord/runs/<run_id>/checkpoints`.
pub(super) fn checkpoints_path(repo: &Repo, run: &[u8; 16]) -> PathBuf {
    repo.dir()
        .join("runs")
        .join(hex::encode(run))
        .join(RUN_CHECKPOINTS_FILE)
}

/// Safely loads `.ord/runs/<run_id>/checkpoints` with a bounded read.
///
/// Missing, unreadable, oversized, or malformed checkpoint files return an
/// empty vector so historical runs and damaged local checkpoint files never
/// break `ord agent list`, `ord agent show`, `ord agent checkpoint list`, or
/// `ord verify`.
pub fn read_run_checkpoints(repo: &Repo, run: &[u8]) -> Vec<CheckpointEntry> {
    let Ok(run16) = <[u8; 16]>::try_from(run) else {
        return Vec::new();
    };
    let path = checkpoints_path(repo, &run16);
    let limit = u64::try_from(MAX_CHECKPOINTS_FILE_BYTES).unwrap_or(u64::MAX);
    let Ok(BoundedFile::Bytes(bytes)) = regular_file::read_bounded_following_symlinks(&path, limit)
    else {
        return Vec::new();
    };
    decode_checkpoints(&bytes).unwrap_or_default()
}

/// Persists `entries` atomically to `.ord/runs/<run_id>/checkpoints` via a
/// sibling temporary file, `sync_all`, `rename_with_retry`, and parent
/// directory flush.
pub(super) fn write_run_checkpoints(
    repo: &Repo,
    run: &[u8; 16],
    entries: &[CheckpointEntry],
) -> Result<(), CliError> {
    let bytes = encode_checkpoints(entries)?;
    let path = checkpoints_path(repo, run);
    let run_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let prefix = format!("{RUN_CHECKPOINTS_FILE}.tmp");

    atomic_publish_file(
        &path,
        &bytes,
        AtomicPublishOptions::default()
            .with_temp_prefix(&prefix)
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::Io {
        path: err.path,
        source: err.source,
    })?;
    flush_dir(run_dir)
}

/// Validates a user-supplied checkpoint name.
pub(super) fn validate_checkpoint_name(name: &str) -> Result<(), CliError> {
    if name.is_empty() {
        return Err(CliError::BadAgentArgs("checkpoint name cannot be empty"));
    }
    if name.len() > MAX_CHECKPOINT_NAME_BYTES {
        return Err(CliError::BadAgentArgs(
            "checkpoint name exceeds the 128-byte limit",
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\0')
    {
        return Err(CliError::BadAgentArgs(
            "checkpoint name cannot contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Validates an optional checkpoint message.
fn validate_checkpoint_message(message: Option<&str>) -> Result<(), CliError> {
    if let Some(msg) = message
        && msg.len() > MAX_CHECKPOINT_MESSAGE_BYTES
    {
        return Err(CliError::BadAgentArgs(
            "checkpoint message exceeds the 4096-byte limit",
        ));
    }
    Ok(())
}

/// Encodes `entries` into the bounded `ord/run-checkpoints/v1` binary format.
pub(super) fn encode_checkpoints(entries: &[CheckpointEntry]) -> Result<Vec<u8>, CliError> {
    if entries.len() > MAX_CHECKPOINTS_PER_RUN {
        return Err(CliError::InvalidUsage(format!(
            "cannot store more than {MAX_CHECKPOINTS_PER_RUN} checkpoints per agent run"
        )));
    }
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(CHECKPOINTS_MAGIC);
    let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());

    let mut seen = HashSet::with_capacity(entries.len());
    for entry in entries {
        validate_checkpoint_name(&entry.name)?;
        validate_checkpoint_message(entry.message.as_deref())?;
        if !seen.insert(entry.name.as_str()) {
            return Err(CliError::InvalidUsage(format!(
                "checkpoint '{}' already exists in this run",
                escape(entry.name.as_bytes())
            )));
        }

        let name_len = u32::try_from(entry.name.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(entry.name.as_bytes());

        match entry.message.as_deref() {
            Some(msg) => {
                out.push(1);
                let msg_len = u32::try_from(msg.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&msg_len.to_be_bytes());
                out.extend_from_slice(msg.as_bytes());
            }
            None => out.push(0),
        }

        out.extend_from_slice(&entry.created_at.to_be_bytes());

        let op_str = entry.op_id.render();
        let op_len = u32::try_from(op_str.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&op_len.to_be_bytes());
        out.extend_from_slice(op_str.as_bytes());

        let view_str = entry.view_id.render();
        let view_len = u32::try_from(view_str.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&view_len.to_be_bytes());
        out.extend_from_slice(view_str.as_bytes());
    }

    if out.len() > MAX_CHECKPOINTS_FILE_BYTES {
        return Err(CliError::InvalidUsage(format!(
            "checkpoint index exceeds the {MAX_CHECKPOINTS_FILE_BYTES}-byte per-run limit"
        )));
    }
    Ok(out)
}

/// Decodes bytes produced by [`encode_checkpoints`], rejecting malformed,
/// truncated, oversized, duplicate-name, or trailing-garbage input.
pub(super) fn decode_checkpoints(bytes: &[u8]) -> Option<Vec<CheckpointEntry>> {
    if bytes.len() > MAX_CHECKPOINTS_FILE_BYTES {
        return None;
    }
    let mut rest = bytes.strip_prefix(CHECKPOINTS_MAGIC)?;
    let count = usize::try_from(take_u32(&mut rest)?).ok()?;
    if count > MAX_CHECKPOINTS_PER_RUN {
        return None;
    }

    let mut entries = Vec::with_capacity(count.min(32));
    let mut seen = HashSet::with_capacity(count.min(32));
    for _ in 0..count {
        let name_len = usize::try_from(take_u32(&mut rest)?).ok()?;
        if name_len == 0 || name_len > MAX_CHECKPOINT_NAME_BYTES {
            return None;
        }
        let name_raw = take_bytes(&mut rest, name_len)?;
        let name = std::str::from_utf8(name_raw).ok()?.to_owned();
        if validate_checkpoint_name(&name).is_err() || !seen.insert(name.clone()) {
            return None;
        }

        let msg_tag = take_u8(&mut rest)?;
        let message = match msg_tag {
            0 => None,
            1 => {
                let msg_len = usize::try_from(take_u32(&mut rest)?).ok()?;
                if msg_len > MAX_CHECKPOINT_MESSAGE_BYTES {
                    return None;
                }
                let msg_raw = take_bytes(&mut rest, msg_len)?;
                Some(std::str::from_utf8(msg_raw).ok()?.to_owned())
            }
            _ => return None,
        };

        let created_at = take_u64(&mut rest)?;

        let op_len = usize::try_from(take_u32(&mut rest)?).ok()?;
        if op_len == 0 || op_len > MAX_OBJECT_ID_BYTES {
            return None;
        }
        let op_raw = take_bytes(&mut rest, op_len)?;
        let op_str = std::str::from_utf8(op_raw).ok()?;
        let op_id = ObjectId::parse(op_str).ok()?;

        let view_len = usize::try_from(take_u32(&mut rest)?).ok()?;
        if view_len == 0 || view_len > MAX_OBJECT_ID_BYTES {
            return None;
        }
        let view_raw = take_bytes(&mut rest, view_len)?;
        let view_str = std::str::from_utf8(view_raw).ok()?;
        let view_id = ObjectId::parse(view_str).ok()?;

        entries.push(CheckpointEntry {
            name,
            message,
            created_at,
            op_id,
            view_id,
        });
    }

    if !rest.is_empty() {
        return None;
    }
    Some(entries)
}

fn take_u8(rest: &mut &[u8]) -> Option<u8> {
    let (&first, tail) = rest.split_first()?;
    *rest = tail;
    Some(first)
}

fn take_u32(rest: &mut &[u8]) -> Option<u32> {
    let raw = take_bytes(rest, 4)?;
    let arr: [u8; 4] = raw.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn take_u64(rest: &mut &[u8]) -> Option<u64> {
    let raw = take_bytes(rest, 8)?;
    let arr: [u8; 8] = raw.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

fn take_bytes<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(len)?;
    *rest = tail;
    Some(head)
}

/// Returns `true` when `name` collides with a built-in `ord agent checkpoint` subcommand.
pub(super) fn is_reserved_checkpoint_name(name: &str) -> bool {
    matches!(name, "list" | "show" | "diff")
}

/// Validates a user-supplied checkpoint name when creating a new checkpoint.
pub(super) fn validate_new_checkpoint_name(name: &str) -> Result<(), CliError> {
    validate_checkpoint_name(name)?;
    if is_reserved_checkpoint_name(name) {
        return Err(CliError::BadAgentArgs(
            "checkpoint name cannot be a reserved subcommand ('list', 'show', or 'diff')",
        ));
    }
    Ok(())
}

/// Verified checkpoint entry and its corresponding operation inside an agent run.
pub(super) struct ResolvedCheckpoint<'a> {
    pub index: usize,
    pub entry: CheckpointEntry,
    pub op: &'a IndexedOp,
}

/// Looks up and verifies a named checkpoint inside `start..=end` of `target_run`.
///
/// Confirms that the checkpoint exists in `checkpoints`, that its `op_id`
/// resolves in `idx` within `[start.position, end.position]` for `target_run`,
/// and that `op.output_view == entry.view_id`.
pub(super) fn resolve_verified_checkpoint<'a>(
    checkpoints: &[CheckpointEntry],
    name: &str,
    idx: &'a OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    target_run: &[u8; 16],
    run_hex: &str,
) -> Result<ResolvedCheckpoint<'a>, CliError> {
    let (index, entry) = checkpoints
        .iter()
        .enumerate()
        .find(|(_, cp)| cp.name == name)
        .ok_or_else(|| {
            CliError::InvalidUsage(format!(
                "unknown checkpoint '{}' for agent run {}",
                escape(name.as_bytes()),
                run_hex.get(..8).unwrap_or(run_hex)
            ))
        })?;

    let target_op = idx
        .by_id(&entry.op_id)
        .ok_or_else(|| CliError::UnknownOperation(entry.op_id.render()))?;

    let in_run_bounds = target_op.position >= start.position
        && target_op.position <= end.position
        && target_op.run.as_deref() == Some(target_run.as_slice());
    if !in_run_bounds {
        return Err(CliError::AgentRunBoundary(format!(
            "checkpoint '{}' references operation {} outside agent run {}",
            escape(name.as_bytes()),
            id_prefix(&entry.op_id),
            run_hex.get(..8).unwrap_or(run_hex)
        )));
    }
    if target_op.output_view != entry.view_id {
        return Err(CliError::InvalidUsage(format!(
            "checkpoint '{}' view does not match recorded operation {}",
            escape(name.as_bytes()),
            id_prefix(&entry.op_id)
        )));
    }

    Ok(ResolvedCheckpoint {
        index,
        entry: entry.clone(),
        op: target_op,
    })
}

/// Dispatches `ord agent checkpoint <name>`, `list`, `show`, and `diff`.
pub(super) fn agent_checkpoint(
    args: &AgentCheckpointArgs,
    ctx: &RunContext,
) -> Result<(), CliError> {
    match &args.subcommand {
        Some(AgentCheckpointCommand::List(list_args)) => {
            return agent_checkpoint_list(list_args, ctx)
        }
        Some(AgentCheckpointCommand::Show(show_args)) => {
            return inspect::agent_checkpoint_show(show_args, ctx);
        }
        Some(AgentCheckpointCommand::Diff(diff_args)) => {
            return inspect::agent_checkpoint_diff(diff_args, ctx);
        }
        None => {}
    }
    let name = args
        .name
        .as_deref()
        .ok_or(CliError::BadAgentArgs("checkpoint name is required"))?;
    create_checkpoint(name, args.message.as_deref(), ctx)
}

/// Creates a named checkpoint inside the active agent run.
fn create_checkpoint(name: &str, message: Option<&str>, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    validate_new_checkpoint_name(name)?;
    validate_checkpoint_message(message)?;

    if !ctx.in_agent_run() {
        return Err(CliError::BadAgentArgs(
            "ord agent checkpoint must be run inside an active agent run",
        ));
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let now = SystemClock.now();
    let signer = ctx.lazy_signer(&repo, &key_store, now)?;
    let run = match signer.resolve()? {
        Signer::Agent { run, .. } => *run,
        Signer::Device(_) => {
            return Err(CliError::BadAgentArgs(
                "ord agent checkpoint must be run inside an active agent run",
            ));
        }
    };

    let start = idx.run_start_op(&run).cloned().ok_or_else(|| {
        CliError::AgentRunBoundary(
            "cannot create checkpoint: active run has no run start operation".to_owned(),
        )
    })?;
    if !idx.run_is_open(&start.op_id) {
        return Err(CliError::BadAgentArgs(
            "cannot create checkpoint: agent run is already closed",
        ));
    }

    let mut existing = read_run_checkpoints(&repo, &run);
    if existing.iter().any(|cp| cp.name == name) {
        return Err(CliError::InvalidUsage(format!(
            "checkpoint '{}' already exists in this run",
            escape(name.as_bytes())
        )));
    }
    if existing.len() >= MAX_CHECKPOINTS_PER_RUN {
        return Err(CliError::InvalidUsage(format!(
            "cannot store more than {MAX_CHECKPOINTS_PER_RUN} checkpoints per agent run"
        )));
    }

    let mut bridge = prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?;
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_context(&repo, &idx, &[], &batch, Some(&mut bridge))?;
    for warning in &scan.report.warnings {
        ctx.write_warning(&warning.to_string());
    }

    let (op_id, view_id, snapshot_recorded) = if scan.changed.is_some() {
        batch.finish()?;
        let (report, state) = record_scan_returning_state(&repo, &mut idx, &signer, scan)?;
        bridge.set_wc_state(state);
        let op_id = report.op.ok_or_else(|| {
            CliError::InvalidUsage("snapshot scan reported changes without recording an op".into())
        })?;
        let view_id = idx
            .by_id(&op_id)
            .map(|op| op.output_view.clone())
            .ok_or_else(|| CliError::UnknownOperation(op_id.render()))?;
        (op_id, view_id, true)
    } else {
        drop(batch);
        bridge.set_wc_state(scan.state);
        let current_run_op = latest_op_for_run(&idx, &start);
        (
            current_run_op.op_id.clone(),
            current_run_op.output_view.clone(),
            false,
        )
    };

    let created_at = SystemClock.now();
    let entry = CheckpointEntry {
        name: name.to_owned(),
        message: message.map(str::to_owned),
        created_at,
        op_id: op_id.clone(),
        view_id: view_id.clone(),
    };
    existing.push(entry.clone());
    write_run_checkpoints(&repo, &run, &existing)?;
    finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;

    let run_hex = hex::encode(run);
    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent checkpoint", |w| {
            w.object(|obj| {
                obj.field_str("run_id", &run_hex);
                write_checkpoint_json_fields(obj, &entry);
                obj.field_bool("snapshot_recorded", snapshot_recorded);
            });
        });
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} {}",
        style.ok("checkpoint"),
        style.branch_badge(&escape(entry.name.as_bytes())),
        style.revision_id_unique(&id_prefix(&entry.op_id)),
    );
    ctx.print_human(&out)
}

/// Lists recorded checkpoints for a target agent run.
fn agent_checkpoint_list(args: &AgentCheckpointListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let start = resolve_target_run(&idx, args.run.as_deref(), ctx)?;
    let run = start
        .run
        .as_deref()
        .and_then(|r| <[u8; 16]>::try_from(r).ok())
        .ok_or_else(|| CliError::UnknownRun(args.run.clone().unwrap_or_default()))?;
    let run_hex = hex::encode(run);
    let checkpoints = read_run_checkpoints(&repo, &run);

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent checkpoint list", |w| {
            w.object(|obj| {
                obj.field_str("run_id", &run_hex);
                obj.field_array("checkpoints", |arr| {
                    for cp in &checkpoints {
                        arr.object(|item| write_checkpoint_json_fields(item, cp));
                    }
                });
            });
        });
    }

    if checkpoints.is_empty() {
        return super::super::log::print_paged("", ctx);
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let mut out = String::new();
    for cp in &checkpoints {
        let time = style.timestamp(&crate::term::format_timestamp(
            cp.created_at,
            presentation.time,
            now_ms,
        ));
        let op_prefix = style.revision_id_unique(&id_prefix(&cp.op_id));
        let name = style.branch_badge(&escape(cp.name.as_bytes()));
        match cp.message.as_deref() {
            Some(msg) => {
                let _ = writeln!(
                    out,
                    "{name}  {op_prefix}  {time}  {}",
                    escape(msg.as_bytes())
                );
            }
            None => {
                let _ = writeln!(out, "{name}  {op_prefix}  {time}");
            }
        }
    }
    super::super::log::print_paged(&out, ctx)
}

/// Resolves the target run from `--run <prefix>` or the active agent run context.
pub(super) fn resolve_target_run<'a>(
    idx: &'a OpIndex,
    run_prefix: Option<&str>,
    ctx: &RunContext,
) -> Result<&'a IndexedOp, CliError> {
    if let Some(prefix) = run_prefix {
        return resolve_run(idx, prefix);
    }
    if let Some(active_run) = active_agent_run_bytes(ctx)? {
        return idx
            .run_start_op(&active_run)
            .ok_or_else(|| CliError::UnknownRun(hex::encode(active_run)));
    }
    Err(CliError::BadAgentArgs(
        "specify --run <prefix> when running outside an active agent run",
    ))
}

/// Returns the latest operation belonging to `start`'s run at or after `start.position`.
fn latest_op_for_run<'a>(idx: &'a OpIndex, start: &'a IndexedOp) -> &'a IndexedOp {
    let end = run_end(idx, start);
    idx.ops()
        .iter()
        .rev()
        .find(|op| {
            op.position >= start.position && op.position <= end.position && op.run == start.run
        })
        .unwrap_or(start)
}

/// Streams checkpoint fields into a JSON object (`agent checkpoint`, `agent checkpoint list`, `agent show`).
pub(super) fn write_checkpoint_json_fields<S: json::JsonSink>(
    obj: &mut json::JsonObject<'_, S>,
    cp: &CheckpointEntry,
) {
    let name = crate::display::escape_cow(cp.name.as_bytes());
    let message = cp
        .message
        .as_deref()
        .map(|m| crate::display::escape_cow(m.as_bytes()));
    let created_at = super::super::log::format_time(cp.created_at);
    obj.field_str("name", &name);
    obj.field_opt_str("message", message.as_deref());
    obj.field_str("created_at", &created_at);
    obj.field_str("op_id", &cp.op_id.render());
    obj.field_str("view_id", &cp.view_id.render());
}

/// Streams `"checkpoints"` JSON array into `ord agent show --json`.
pub(super) fn write_checkpoints_json<S: json::JsonSink>(
    obj: &mut json::JsonObject<'_, S>,
    checkpoints: &[CheckpointEntry],
) {
    obj.field_array("checkpoints", |arr| {
        for cp in checkpoints {
            arr.object(|item| write_checkpoint_json_fields(item, cp));
        }
    });
}

/// Writes the `checkpoints (<n>):` section for `ord agent show` when non-empty.
pub(super) fn write_checkpoints_section(
    out: &mut String,
    checkpoints: &[CheckpointEntry],
    presentation: crate::term::Presentation,
    now_ms: u64,
) {
    if checkpoints.is_empty() {
        return;
    }
    let style = presentation.style();
    let _ = writeln!(
        out,
        "{}",
        style.header(&format!("checkpoints ({}):", checkpoints.len()))
    );
    for cp in checkpoints {
        let time = style.timestamp(&crate::term::format_timestamp(
            cp.created_at,
            presentation.time,
            now_ms,
        ));
        let op_prefix = style.revision_id_unique(&id_prefix(&cp.op_id));
        let name = style.branch_badge(&escape(cp.name.as_bytes()));
        match cp.message.as_deref() {
            Some(msg) => {
                let _ = writeln!(
                    out,
                    "  {name}  {op_prefix}  {time}  {}",
                    escape(msg.as_bytes())
                );
            }
            None => {
                let _ = writeln!(out, "  {name}  {op_prefix}  {time}");
            }
        }
    }
}

/// Formats inline `[checkpoint: ...]` annotation for a timeline entry in `ord agent show`.
pub(super) fn format_timeline_checkpoint_suffix(
    checkpoints: &[CheckpointEntry],
    op_id: &ObjectId,
    style: crate::term::Style,
) -> String {
    let labels: Vec<String> = checkpoints
        .iter()
        .filter(|cp| &cp.op_id == op_id)
        .map(|cp| escape(cp.name.as_bytes()))
        .collect();
    if labels.is_empty() {
        String::new()
    } else {
        format!(
            "  {}",
            style.branch_badge(&format!("[checkpoint: {}]", labels.join(", ")))
        )
    }
}

#[cfg(test)]
mod tests;

mod cli_args;
mod inspect;

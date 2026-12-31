//! Local per-run metadata (`ord/run-meta/v1..v7`) and read-only active-lock
//! probing under `.ord/runs/<run_id>/`.
//!
//! Stores the optional human-readable task label (`-m` / `--message`), the
//! invoked command arguments, child process exit/timeout status, and the
//! originating workspace name without modifying signed
//! [`pqvcs_kernel::record::LocalOperationRecord`] payloads. Environment
//! variables (including `ORD_AGENT_KEY`) are never written here.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::regular_file::{self, BoundedFile};

use crate::error::CliError;
use crate::repo::{flush_dir, Repo};

/// Filename inside `.ord/runs/<run_id>/` holding local run metadata.
pub const RUN_METADATA_FILE: &str = "metadata";

/// Magic header and version tag for the local run metadata binary format (v1).
const METADATA_MAGIC_V1: &[u8] = b"ord/run-meta/v1\0";

/// Magic header and version tag for v2 local run metadata (includes timeout status).
const METADATA_MAGIC_V2: &[u8] = b"ord/run-meta/v2\0";

/// Magic header and version tag for v3 local run metadata (includes originating workspace name).
const METADATA_MAGIC_V3: &[u8] = b"ord/run-meta/v3\0";

/// Magic header and version tag for v4 local run metadata (includes local discarded marker).
const METADATA_MAGIC_V4: &[u8] = b"ord/run-meta/v4\0";

/// Magic header and version tag for v5 local run metadata (includes ephemeral isolated workspace ownership flag).
const METADATA_MAGIC_V5: &[u8] = b"ord/run-meta/v5\0";

/// Magic header and version tag for v6 local run metadata (includes optional blast-radius budget caps).
const METADATA_MAGIC_V6: &[u8] = b"ord/run-meta/v6\0";

/// Magic header and version tag for v7 local run metadata (includes OS sandbox mode, backend, and network policy).
const METADATA_MAGIC_V7: &[u8] = b"ord/run-meta/v7\0";

/// Maximum UTF-8 byte length allowed for a sandbox metadata token stored in local run metadata.
const MAX_SANDBOX_TOKEN_BYTES: usize = 64;
/// Maximum UTF-8 byte length allowed for `ord agent -m / --message`.
pub const MAX_RUN_MESSAGE_BYTES: usize = 4_096;

/// Maximum UTF-8 byte length allowed for a workspace name stored in local run metadata.
const MAX_WORKSPACE_NAME_BYTES: usize = 256;

/// Maximum number of command arguments stored in local run metadata.
const MAX_COMMAND_ARGS: usize = 1_024;

/// Maximum file size read from `.ord/runs/<run_id>/metadata` (64 KiB).
const MAX_METADATA_FILE_BYTES: usize = 65_536;

/// Local, unsigned metadata for one agent run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RunMetadata {
    /// Optional task label supplied via `-m` / `--message`.
    pub description: Option<String>,
    /// Invoked command arguments passed after `--`.
    pub command: Option<Vec<String>>,
    /// Child process exit status (`128 + signal` on Unix signal termination).
    pub exit_code: Option<i32>,
    /// Whether the child was terminated due to a wall-clock timeout or delegation deadline.
    pub timed_out: bool,
    /// Effective deadline duration in milliseconds when the run timed out.
    pub timeout_ms: Option<u64>,
    /// Originating workspace name where `ord agent` started (recorded in v3).
    pub workspace_name: Option<String>,
    /// Local-only marker set by `ord agent promote --discard <run>` without altering signed history (recorded in v4).
    pub discarded: bool,
    /// Whether the workspace named in `workspace_name` was provisioned as an ephemeral isolated workspace by `ord agent --isolated` (recorded in v5).
    pub ephemeral_workspace: bool,
    /// Configured maximum changed files budget for this run (recorded in v6).
    pub max_files: Option<u64>,
    /// Configured maximum line-churn budget for this run (recorded in v6).
    pub max_lines: Option<u64>,
    /// Configured maximum diff byte-size budget for this run (recorded in v6).
    pub max_bytes: Option<u64>,
    /// Effective OS sandbox mode (`strict`, `workspace`, or `off`; recorded in v7).
    pub sandbox_mode: Option<String>,
    /// Active OS sandbox backend name (e.g. `linux-landlock-userns`, `macos-seatbelt`, `windows-appcontainer`, `none`; recorded in v7).
    pub sandbox_backend: Option<String>,
    /// Effective outbound network policy (`off`, `allowlist`, or `host`; recorded in v7).
    pub network_policy: Option<String>,
}

/// Path to `.ord/runs/<run_id>/metadata`.
pub fn metadata_path(repo: &Repo, run: &[u8; 16]) -> PathBuf {
    repo.dir()
        .join("runs")
        .join(hex::encode(run))
        .join(RUN_METADATA_FILE)
}

/// Non-mutating shared lock probe on `.ord/runs/<run_id>/active`.
///
/// Returns `Ok(true)` if the run's active lock is currently held by a live
/// wrapper process, and `Ok(false)` if the lock file is missing or unlocked.
pub fn probe_active_run_lock(repo: &Repo, run: &[u8; 16]) -> Result<bool, CliError> {
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("active");
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(source) => return Err(CliError::io(path.as_path(), source)),
    };
    match file.try_lock_shared() {
        Ok(()) => {
            drop(file);
            Ok(false)
        }
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(source)) => Err(CliError::io(path.as_path(), source)),
    }
}

/// Persists `meta` atomically to `.ord/runs/<run_id>/metadata` via a sibling
/// temporary file, `sync_all`, `rename_with_retry`, and parent directory flush.
pub fn write_run_metadata(repo: &Repo, run: &[u8; 16], meta: &RunMetadata) -> Result<(), CliError> {
    let path = metadata_path(repo, run);
    let run_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let bytes = encode_run_metadata(meta);
    let prefix = format!("{RUN_METADATA_FILE}.tmp");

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

/// Safely loads `.ord/runs/<run_id>/metadata` with a bounded read.
///
/// Missing, unreadable, oversized, or malformed metadata files return
/// [`RunMetadata::default`] so historical runs and damaged local metadata
/// never break `ord agent list`, `ord agent show`, `ord agent watch`, or
/// `ord workspace list --status`.
pub fn read_run_metadata(repo: &Repo, run: &[u8]) -> RunMetadata {
    let Ok(run16) = <[u8; 16]>::try_from(run) else {
        return RunMetadata::default();
    };
    let path = metadata_path(repo, &run16);
    let limit = u64::try_from(MAX_METADATA_FILE_BYTES).unwrap_or(u64::MAX);
    let Ok(BoundedFile::Bytes(bytes)) = regular_file::read_bounded_following_symlinks(&path, limit)
    else {
        return RunMetadata::default();
    };
    decode_run_metadata(&bytes).unwrap_or_default()
}

/// Encodes [`RunMetadata`] into the bounded `ord/run-meta/v1..v7` binary format.
///
/// If a command invocation has very large arguments that would exceed
/// [`MAX_METADATA_FILE_BYTES`], trailing arguments are truncated cleanly so
/// launching a valid command never fails due to metadata size limits.
pub fn encode_run_metadata(meta: &RunMetadata) -> Vec<u8> {
    let ws_slice = meta
        .workspace_name
        .as_deref()
        .map(|ws| truncate_utf8_bytes(ws, MAX_WORKSPACE_NAME_BYTES));
    let sb_mode = meta
        .sandbox_mode
        .as_deref()
        .map(|s| truncate_utf8_bytes(s, MAX_SANDBOX_TOKEN_BYTES));
    let sb_backend = meta
        .sandbox_backend
        .as_deref()
        .map(|s| truncate_utf8_bytes(s, MAX_SANDBOX_TOKEN_BYTES));
    let net_policy = meta
        .network_policy
        .as_deref()
        .map(|s| truncate_utf8_bytes(s, MAX_SANDBOX_TOKEN_BYTES));
    let has_v7 = sb_mode.is_some() || sb_backend.is_some() || net_policy.is_some();
    let has_budget =
        meta.max_files.is_some() || meta.max_lines.is_some() || meta.max_bytes.is_some();
    let version: u8 = if has_v7 {
        7
    } else if has_budget {
        6
    } else if meta.ephemeral_workspace {
        5
    } else if meta.discarded {
        4
    } else if ws_slice.is_some() {
        3
    } else if meta.timed_out || meta.timeout_ms.is_some() {
        2
    } else {
        1
    };

    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(match version {
        7 => METADATA_MAGIC_V7,
        6 => METADATA_MAGIC_V6,
        5 => METADATA_MAGIC_V5,
        4 => METADATA_MAGIC_V4,
        3 => METADATA_MAGIC_V3,
        2 => METADATA_MAGIC_V2,
        _ => METADATA_MAGIC_V1,
    });

    // Reserve space for trailing exit_code (5 bytes), optional v2 timeout fields
    // (1 + 1 + 8 = 10 bytes), optional v3 workspace_name (1 byte tag + optional 4 + len bytes),
    // optional v4 discarded marker (1 byte), optional v5 ephemeral_workspace flag (1 byte),
    // optional v6 blast-radius budget caps (3 * (1 + 8) = 27 bytes max),
    // and optional v7 sandbox fields.
    let ws_reserve = match ws_slice {
        Some(ws) => 1usize.saturating_add(4).saturating_add(ws.len()),
        None => 1,
    };
    let opt_str_reserve = |s: Option<&str>| match s {
        Some(v) => 1usize.saturating_add(4).saturating_add(v.len()),
        None => 1,
    };
    let v7_reserve = opt_str_reserve(sb_mode)
        .saturating_add(opt_str_reserve(sb_backend))
        .saturating_add(opt_str_reserve(net_policy));
    let trailing_reserve: usize = match version {
        7 => 15usize
            .saturating_add(ws_reserve)
            .saturating_add(2)
            .saturating_add(27)
            .saturating_add(v7_reserve),
        6 => 15usize
            .saturating_add(ws_reserve)
            .saturating_add(2)
            .saturating_add(27),
        5 => 15usize.saturating_add(ws_reserve).saturating_add(2),
        4 => 15usize.saturating_add(ws_reserve).saturating_add(1),
        3 => 15usize.saturating_add(ws_reserve),
        2 => 15,
        _ => 5,
    };

    match meta.description.as_deref() {
        Some(desc) => {
            let truncated = truncate_utf8_bytes(desc, MAX_RUN_MESSAGE_BYTES);
            out.push(1);
            let len = u32::try_from(truncated.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(truncated.as_bytes());
        }
        None => out.push(0),
    }

    match meta.command.as_deref() {
        Some(args) => {
            out.push(1);
            let count_pos = out.len();
            out.extend_from_slice(&0u32.to_be_bytes());
            let mut written_count: u32 = 0;
            for arg in args.iter().take(MAX_COMMAND_ARGS) {
                let remaining = MAX_METADATA_FILE_BYTES
                    .saturating_sub(out.len())
                    .saturating_sub(trailing_reserve);
                if remaining < 4 {
                    break;
                }
                let budget = remaining.saturating_sub(4);
                let slice = if arg.len() <= budget {
                    arg.as_str()
                } else {
                    truncate_utf8_bytes(arg, budget)
                };
                let len = u32::try_from(slice.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(slice.as_bytes());
                written_count = written_count.saturating_add(1);
                if slice.len() < arg.len() {
                    break;
                }
            }
            if let Some(slot) = out.get_mut(count_pos..count_pos.saturating_add(4)) {
                slot.copy_from_slice(&written_count.to_be_bytes());
            }
        }
        None => out.push(0),
    }

    match meta.exit_code {
        Some(code) => {
            out.push(1);
            out.extend_from_slice(&code.to_be_bytes());
        }
        None => out.push(0),
    }

    if version >= 2 {
        out.push(u8::from(meta.timed_out));
        match meta.timeout_ms {
            Some(ms) => {
                out.push(1);
                out.extend_from_slice(&ms.to_be_bytes());
            }
            None => out.push(0),
        }
    }

    if version >= 3 {
        match ws_slice {
            Some(ws) => {
                out.push(1);
                let len = u32::try_from(ws.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(ws.as_bytes());
            }
            None => out.push(0),
        }
    }

    if version >= 4 {
        out.push(u8::from(meta.discarded));
    }

    if version >= 5 {
        out.push(u8::from(meta.ephemeral_workspace));
    }

    if version >= 6 {
        for opt in [meta.max_files, meta.max_lines, meta.max_bytes] {
            match opt {
                Some(val) => {
                    out.push(1);
                    out.extend_from_slice(&val.to_be_bytes());
                }
                None => out.push(0),
            }
        }
    }

    if version >= 7 {
        for field in [sb_mode, sb_backend, net_policy] {
            match field {
                Some(val) => {
                    out.push(1);
                    let len = u32::try_from(val.len()).unwrap_or(u32::MAX);
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(val.as_bytes());
                }
                None => out.push(0),
            }
        }
    }

    out
}

/// Decodes bytes produced by [`encode_run_metadata`] (v1..v7),
/// rejecting any malformed, truncated, oversized, or trailing-garbage input.
pub fn decode_run_metadata(bytes: &[u8]) -> Option<RunMetadata> {
    if bytes.len() > MAX_METADATA_FILE_BYTES {
        return None;
    }
    let (mut rest, version) = if let Some(tail) = bytes.strip_prefix(METADATA_MAGIC_V7) {
        (tail, 7u8)
    } else if let Some(tail) = bytes.strip_prefix(METADATA_MAGIC_V6) {
        (tail, 6u8)
    } else if let Some(tail) = bytes.strip_prefix(METADATA_MAGIC_V5) {
        (tail, 5u8)
    } else if let Some(tail) = bytes.strip_prefix(METADATA_MAGIC_V4) {
        (tail, 4u8)
    } else if let Some(tail) = bytes.strip_prefix(METADATA_MAGIC_V3) {
        (tail, 3u8)
    } else if let Some(tail) = bytes.strip_prefix(METADATA_MAGIC_V2) {
        (tail, 2u8)
    } else {
        let tail = bytes.strip_prefix(METADATA_MAGIC_V1)?;
        (tail, 1u8)
    };

    let desc_tag = take_u8(&mut rest)?;
    let description = match desc_tag {
        0 => None,
        1 => {
            let len = usize::try_from(take_u32(&mut rest)?).ok()?;
            if len > MAX_RUN_MESSAGE_BYTES {
                return None;
            }
            let raw = take_bytes(&mut rest, len)?;
            Some(std::str::from_utf8(raw).ok()?.to_owned())
        }
        _ => return None,
    };

    let cmd_tag = take_u8(&mut rest)?;
    let command = match cmd_tag {
        0 => None,
        1 => {
            let count = usize::try_from(take_u32(&mut rest)?).ok()?;
            if count > MAX_COMMAND_ARGS {
                return None;
            }
            let mut args = Vec::with_capacity(count.min(32));
            for _ in 0..count {
                let len = usize::try_from(take_u32(&mut rest)?).ok()?;
                let raw = take_bytes(&mut rest, len)?;
                args.push(std::str::from_utf8(raw).ok()?.to_owned());
            }
            Some(args)
        }
        _ => return None,
    };

    let exit_tag = take_u8(&mut rest)?;
    let exit_code = match exit_tag {
        0 => None,
        1 => Some(take_i32(&mut rest)?),
        _ => return None,
    };

    let (timed_out, timeout_ms) = if version >= 2 {
        let timed_out = match take_u8(&mut rest)? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let timeout_ms = match take_u8(&mut rest)? {
            0 => None,
            1 => Some(take_u64(&mut rest)?),
            _ => return None,
        };
        (timed_out, timeout_ms)
    } else {
        (false, None)
    };

    let workspace_name = if version >= 3 {
        match take_u8(&mut rest)? {
            0 => None,
            1 => {
                let len = usize::try_from(take_u32(&mut rest)?).ok()?;
                if len > MAX_WORKSPACE_NAME_BYTES {
                    return None;
                }
                let raw = take_bytes(&mut rest, len)?;
                Some(std::str::from_utf8(raw).ok()?.to_owned())
            }
            _ => return None,
        }
    } else {
        None
    };

    let discarded = if version >= 4 {
        match take_u8(&mut rest)? {
            0 => false,
            1 => true,
            _ => return None,
        }
    } else {
        false
    };

    let ephemeral_workspace = if version >= 5 {
        match take_u8(&mut rest)? {
            0 => false,
            1 => true,
            _ => return None,
        }
    } else {
        false
    };

    let (max_files, max_lines, max_bytes) = if version >= 6 {
        let mut vals = [None; 3];
        for slot in &mut vals {
            *slot = match take_u8(&mut rest)? {
                0 => None,
                1 => Some(take_u64(&mut rest)?),
                _ => return None,
            };
        }
        (vals[0], vals[1], vals[2])
    } else {
        (None, None, None)
    };

    let (sandbox_mode, sandbox_backend, network_policy) = if version >= 7 {
        let mode = take_opt_token(&mut rest)?;
        let backend = take_opt_token(&mut rest)?;
        let network = take_opt_token(&mut rest)?;
        (mode, backend, network)
    } else {
        (None, None, None)
    };

    if !rest.is_empty() {
        return None;
    }

    Some(RunMetadata {
        description,
        command,
        exit_code,
        timed_out,
        timeout_ms,
        workspace_name,
        discarded,
        ephemeral_workspace,
        max_files,
        max_lines,
        max_bytes,
        sandbox_mode,
        sandbox_backend,
        network_policy,
    })
}

fn take_opt_token(rest: &mut &[u8]) -> Option<Option<String>> {
    match take_u8(rest)? {
        0 => Some(None),
        1 => {
            let len = usize::try_from(take_u32(rest)?).ok()?;
            if len > MAX_SANDBOX_TOKEN_BYTES {
                return None;
            }
            let raw = take_bytes(rest, len)?;
            Some(Some(std::str::from_utf8(raw).ok()?.to_owned()))
        }
        _ => None,
    }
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

fn take_i32(rest: &mut &[u8]) -> Option<i32> {
    let raw = take_bytes(rest, 4)?;
    let arr: [u8; 4] = raw.try_into().ok()?;
    Some(i32::from_be_bytes(arr))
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

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or("")
}

#[cfg(test)]
mod tests;

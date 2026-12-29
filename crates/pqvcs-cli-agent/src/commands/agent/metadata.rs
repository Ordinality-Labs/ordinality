//! Local per-run metadata persisted under `.ord/runs/<run_id>/metadata`.
//!
//! Stores the optional human-readable task label (`-m` / `--message`), the
//! invoked command arguments, and the child process exit status without
//! modifying signed [`pqvcs_kernel::record::LocalOperationRecord`] payloads.
//! Environment variables (including `ORD_AGENT_KEY`) are never written here.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::regular_file::{self, BoundedFile};

use crate::display::escape;
use crate::error::CliError;
use crate::repo::{flush_dir, Repo};

use super::RunStatus;

/// Filename inside `.ord/runs/<run_id>/` holding local run metadata.
pub(super) const RUN_METADATA_FILE: &str = "metadata";

/// Magic header and version tag for the local run metadata binary format (v1).
const METADATA_MAGIC: &[u8] = b"ord/run-meta/v1\0";

/// Magic header and version tag for v2 local run metadata (includes timeout status).
const METADATA_MAGIC_V2: &[u8] = b"ord/run-meta/v2\0";

/// Magic header and version tag for v3 local run metadata (includes discarded marker and workspace name).
const METADATA_MAGIC_V3: &[u8] = b"ord/run-meta/v3\0";

/// Maximum UTF-8 byte length allowed for a recorded workspace name in local metadata.
const MAX_WORKSPACE_NAME_BYTES: usize = 256;

/// Maximum UTF-8 byte length allowed for `ord agent -m / --message`.
pub(super) const MAX_RUN_MESSAGE_BYTES: usize = 4_096;

/// Maximum number of command arguments stored in local run metadata.
const MAX_COMMAND_ARGS: usize = 1_024;

/// Maximum file size read from `.ord/runs/<run_id>/metadata` (64 KiB).
const MAX_METADATA_FILE_BYTES: usize = 65_536;

/// Maximum visible characters shown in the trailing summary column of `ord agent list`.
const LIST_SUMMARY_MAX_CHARS: usize = 72;

/// Local, unsigned metadata for one agent run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct RunMetadata {
    /// Optional task label supplied via `-m` / `--message`.
    pub(super) description: Option<String>,
    /// Invoked command arguments passed after `--`.
    pub(super) command: Option<Vec<String>>,
    /// Child process exit status (`128 + signal` on Unix signal termination).
    pub(super) exit_code: Option<i32>,
    /// Whether the child was terminated due to a wall-clock timeout or delegation deadline.
    pub(super) timed_out: bool,
    /// Effective deadline duration in milliseconds when the run timed out.
    pub(super) timeout_ms: Option<u64>,
    /// Local-only marker set by `ord agent promote --discard <run>` without altering signed history.
    pub(super) discarded: bool,
    /// Workspace name in which the run executed (recorded when non-default).
    pub(super) workspace: Option<String>,
}

/// Path to `.ord/runs/<run_id>/metadata`.
pub(super) fn metadata_path(repo: &Repo, run: &[u8; 16]) -> PathBuf {
    repo.dir()
        .join("runs")
        .join(hex::encode(run))
        .join(RUN_METADATA_FILE)
}

/// Persists `meta` atomically to `.ord/runs/<run_id>/metadata` via a sibling
/// temporary file, `sync_all`, `rename_with_retry`, and parent directory flush.
pub(super) fn write_run_metadata(
    repo: &Repo,
    run: &[u8; 16],
    meta: &RunMetadata,
) -> Result<(), CliError> {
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
/// never break `ord agent list` or `ord agent show`.
pub(super) fn read_run_metadata(repo: &Repo, run: &[u8]) -> RunMetadata {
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

/// Computes the exit status recorded in local run metadata from a child's
/// [`ExitStatus`].
///
/// Preserves the exact integer exit code (including negative platform exit
/// codes) when available; on Unix signal termination, records `128 + signal`
/// following POSIX shell conventions.
pub(super) fn exit_code_for_metadata(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(signal) = status.signal() {
            return 128i32.saturating_add(signal);
        }
    }
    1
}

/// Encodes [`RunMetadata`] into the bounded `ord/run-meta/v1` binary format.
///
/// If a command invocation has very large arguments that would exceed
/// [`MAX_METADATA_FILE_BYTES`], trailing arguments are truncated cleanly so
/// launching a valid command never fails due to metadata size limits.
pub(super) fn encode_run_metadata(meta: &RunMetadata) -> Vec<u8> {
    let is_v3 = meta.discarded || meta.workspace.is_some();
    let is_v2 = is_v3 || meta.timed_out || meta.timeout_ms.is_some();
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(if is_v3 {
        METADATA_MAGIC_V3
    } else if is_v2 {
        METADATA_MAGIC_V2
    } else {
        METADATA_MAGIC
    });

    // Reserve space for trailing exit_code (5 bytes), optional v2 timeout fields (10 bytes),
    // and optional v3 discarded (1 byte) + workspace (1 + 4 + len bytes).
    let workspace_truncated = meta
        .workspace
        .as_deref()
        .map(|ws| truncate_utf8_bytes(ws, MAX_WORKSPACE_NAME_BYTES));
    let v3_reserve = if is_v3 {
        let ws_len = workspace_truncated.map_or(0, |ws| 4usize.saturating_add(ws.len()));
        2usize.saturating_add(ws_len)
    } else {
        0
    };
    let trailing_reserve: usize = if is_v2 {
        15usize.saturating_add(v3_reserve)
    } else {
        5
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

    if is_v2 {
        out.push(u8::from(meta.timed_out));
        match meta.timeout_ms {
            Some(ms) => {
                out.push(1);
                out.extend_from_slice(&ms.to_be_bytes());
            }
            None => out.push(0),
        }
    }

    if is_v3 {
        out.push(u8::from(meta.discarded));
        match workspace_truncated {
            Some(ws) => {
                out.push(1);
                let len = u32::try_from(ws.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(ws.as_bytes());
            }
            None => out.push(0),
        }
    }

    out
}

/// Decodes bytes produced by [`encode_run_metadata`], rejecting any malformed,
/// truncated, oversized, or trailing-garbage input.
pub(super) fn decode_run_metadata(bytes: &[u8]) -> Option<RunMetadata> {
    if bytes.len() > MAX_METADATA_FILE_BYTES {
        return None;
    }
    let (mut rest, version) = if let Some(tail) = bytes.strip_prefix(METADATA_MAGIC_V3) {
        (tail, 3u8)
    } else if let Some(tail) = bytes.strip_prefix(METADATA_MAGIC_V2) {
        (tail, 2u8)
    } else {
        let tail = bytes.strip_prefix(METADATA_MAGIC)?;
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

    let (discarded, workspace) = if version >= 3 {
        let discarded = match take_u8(&mut rest)? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let workspace = match take_u8(&mut rest)? {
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
        };
        (discarded, workspace)
    } else {
        (false, None)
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
        discarded,
        workspace,
    })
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

/// Formats the status badge text for `ord agent list` and `ord agent show`.
///
/// Ended runs with a non-zero exit code render as `failed(<code>)` so failed
/// runs stand out immediately from successful `ended` runs.
pub(super) fn format_run_status_label(status: RunStatus, exit_code: Option<i32>) -> String {
    match (status, exit_code) {
        (RunStatus::Ended, Some(code)) if code != 0 => format!("failed({code})"),
        (RunStatus::Closed | RunStatus::Dead, Some(code)) if code != 0 => {
            format!("{}({code})", status.as_str())
        }
        _ => status.as_str().to_owned(),
    }
}

/// Formats an invoked command vector for human-readable display, escaping all
/// control characters via [`crate::display::escape`].
pub(super) fn format_command_display(args: &[String]) -> String {
    let mut out = String::new();
    for (idx, arg) in args.iter().enumerate() {
        if idx != 0 {
            out.push(' ');
        }
        let escaped = escape(arg.as_bytes());
        if escaped.is_empty() || escaped.chars().any(char::is_whitespace) {
            out.push('\'');
            out.push_str(&escaped.replace('\'', "'\"'\"'"));
            out.push('\'');
        } else {
            out.push_str(&escaped);
        }
    }
    out
}

/// Formats the trailing summary column for one row of `ord agent list`.
///
/// Prefers the explicit `-m` / `--message` description when present, falling
/// back to the formatted command summary. Returns `(text, is_fallback)` so
/// callers can style fallback commands distinctly from explicit labels.
pub(super) fn format_list_summary(
    description: Option<&str>,
    command: Option<&[String]>,
) -> Option<(String, bool)> {
    if let Some(desc) = description {
        let escaped = escape(desc.as_bytes());
        return Some((truncate_chars(&escaped, LIST_SUMMARY_MAX_CHARS), false));
    }
    let cmd = command.filter(|args| !args.is_empty())?;
    let formatted = format_command_display(cmd);
    Some((truncate_chars(&formatted, LIST_SUMMARY_MAX_CHARS), true))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let keep = max_chars.saturating_sub(3);
        let mut short: String = prefix.chars().take(keep).collect();
        short.push_str("...");
        short
    } else {
        prefix
    }
}

/// Writes formatted `message:`, `command:`, and `exit_code:` lines for
/// `ord agent show`, omitting absent fields.
pub(super) fn write_metadata_lines(
    out: &mut String,
    description: Option<&str>,
    command: Option<&[String]>,
    exit_code: Option<i32>,
    style: crate::term::Style,
) {
    if let Some(description) = description {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("message:"),
            escape(description.as_bytes()),
        );
    }
    if let Some(command) = command.filter(|c| !c.is_empty()) {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("command:"),
            format_command_display(command),
        );
    }
    if let Some(code) = exit_code {
        let code_text = code.to_string();
        let code_styled = if code == 0 {
            style.ok(&code_text)
        } else {
            style.conflict(&code_text)
        };
        let _ = writeln!(out, "{}  {code_styled}", style.header("exit_code:"));
    }
}

/// Streams `"description"`, `"command"`, and `"exit_code"` JSON fields to a
/// serialized [`super::RunSummary`] object.
pub(super) fn write_metadata_json<S: crate::json::JsonSink>(
    obj: &mut crate::json::JsonObject<'_, S>,
    description: Option<&str>,
    command: Option<&[String]>,
    exit_code: Option<i32>,
) {
    let desc = description.map(|d| crate::display::escape_cow(d.as_bytes()));
    obj.field_opt_str("description", desc.as_deref());
    match command {
        Some(cmd) => obj.field_array("command", |arr| {
            for arg in cmd {
                let arg_esc = crate::display::escape_cow(arg.as_bytes());
                arr.str(&arg_esc);
            }
        }),
        None => obj.field_null("command"),
    }
    obj.field_opt_i64("exit_code", exit_code.map(i64::from));
}

/// Helper to construct an [`io::Error`] error path for tests if needed.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_fields_and_negative_exit_code() {
        let meta = RunMetadata {
            description: Some("Refactor parser — handle UTF-8".to_owned()),
            command: Some(vec![
                "cargo".to_owned(),
                "test".to_owned(),
                "--".to_owned(),
                "hello world".to_owned(),
            ]),
            exit_code: Some(-1_073_741_819),
            ..RunMetadata::default()
        };
        let encoded = encode_run_metadata(&meta);
        assert_eq!(decode_run_metadata(&encoded), Some(meta));
    }

    #[test]
    fn round_trip_timeout_v2_metadata() {
        let meta = RunMetadata {
            description: Some("hung run".to_owned()),
            command: Some(vec!["sleep".to_owned(), "30".to_owned()]),
            exit_code: Some(143),
            timed_out: true,
            timeout_ms: Some(2_000),
            ..RunMetadata::default()
        };
        let encoded = encode_run_metadata(&meta);
        assert!(encoded.starts_with(METADATA_MAGIC_V2));
        assert_eq!(decode_run_metadata(&encoded), Some(meta));
    }

    #[test]
    fn round_trip_minimal_and_zero_exit() {
        let meta = RunMetadata {
            description: None,
            command: Some(vec!["true".to_owned()]),
            exit_code: Some(0),
            ..RunMetadata::default()
        };
        let encoded = encode_run_metadata(&meta);
        assert_eq!(decode_run_metadata(&encoded), Some(meta));
    }

    #[test]
    fn decode_rejects_malformed_truncated_oversized_and_trailing_bytes() {
        assert_eq!(decode_run_metadata(b""), None);
        assert_eq!(decode_run_metadata(b"wrong-magic"), None);

        let valid = encode_run_metadata(&RunMetadata {
            description: Some("ok".to_owned()),
            command: Some(vec!["echo".to_owned(), "hi".to_owned()]),
            exit_code: Some(1),
            ..RunMetadata::default()
        });
        // Every strict prefix must fail decoding.
        for len in 0..valid.len() {
            assert_eq!(
                decode_run_metadata(&valid[..len]),
                None,
                "prefix of length {len} unexpectedly decoded"
            );
        }
        // Trailing garbage must fail decoding.
        let mut with_trailing = valid.clone();
        with_trailing.push(0);
        assert_eq!(decode_run_metadata(&with_trailing), None);

        // Oversized buffer must fail decoding.
        let oversized = vec![0u8; MAX_METADATA_FILE_BYTES + 1];
        assert_eq!(decode_run_metadata(&oversized), None);
    }

    #[test]
    fn encode_bounds_oversized_command_arguments() {
        let huge = "a".repeat(MAX_METADATA_FILE_BYTES * 2);
        let meta = RunMetadata {
            description: Some("big cmd".to_owned()),
            command: Some(vec!["sh".to_owned(), "-c".to_owned(), huge]),
            exit_code: Some(2),
            ..RunMetadata::default()
        };
        let encoded = encode_run_metadata(&meta);
        assert!(encoded.len() <= MAX_METADATA_FILE_BYTES);
        let decoded = decode_run_metadata(&encoded).expect("bounded metadata must decode");
        assert_eq!(decoded.description.as_deref(), Some("big cmd"));
        assert_eq!(decoded.exit_code, Some(2));
        assert!(decoded.command.as_ref().is_some_and(|c| c.len() == 3));
    }

    #[test]
    fn status_labels_distinguish_failed_runs() {
        assert_eq!(format_run_status_label(RunStatus::Ended, None), "ended");
        assert_eq!(format_run_status_label(RunStatus::Ended, Some(0)), "ended");
        assert_eq!(
            format_run_status_label(RunStatus::Ended, Some(1)),
            "failed(1)"
        );
        assert_eq!(
            format_run_status_label(RunStatus::Ended, Some(-1)),
            "failed(-1)"
        );
        assert_eq!(
            format_run_status_label(RunStatus::Dead, Some(137)),
            "dead(137)"
        );
        assert_eq!(format_run_status_label(RunStatus::Dead, None), "dead");
        assert_eq!(format_run_status_label(RunStatus::Active, None), "active");
    }

    #[test]
    fn list_summary_escapes_control_chars_and_falls_back_to_command() {
        let (desc, is_fallback) =
            format_list_summary(Some("fix\x1b[31m\nbug"), Some(&["cargo".to_owned()])).unwrap();
        assert!(!is_fallback);
        assert!(!desc.contains('\x1b'));
        assert!(desc.contains(r"fix\x1b[31m\x0abug"));

        let (cmd, is_fallback) = format_list_summary(
            None,
            Some(&["sh".to_owned(), "-c".to_owned(), "exit 1".to_owned()]),
        )
        .unwrap();
        assert!(is_fallback);
        assert_eq!(cmd, "sh -c 'exit 1'");

        assert_eq!(format_list_summary(None, None), None);
    }
}

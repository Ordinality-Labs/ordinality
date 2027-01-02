//! Bounded `--json` and raw-byte streaming implementation for `ord file show`.

use std::io::{self, Write};
use std::path::PathBuf;

use super::super::integrate::load_change;
use super::super::promisor_hydrate::open_show_file;
use super::super::wc_overlay::resolve_read_only_revision;
use super::super::RunContext;
use super::{bytes_to_json_str, join_names, FileShowArgs};
use crate::error::CliError;
use crate::json;
use crate::repo::LockMode;
use pqvcs_cli_core::tree_path;

/// Default maximum file bytes captured in `ord file show --json` output (256 KiB).
pub(crate) const DEFAULT_SHOW_JSON_MAX_BYTES: usize = 256 * 1024;

/// Hard upper ceiling on captured file bytes in `ord file show --json` output (4 MiB),
/// keeping JSON/base64 envelopes well below MCP sidecar stdout pipe budgets.
pub(crate) const HARD_SHOW_JSON_MAX_BYTES: usize = 4 * 1024 * 1024;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Prints the verified bytes of a file at a revision, either as raw bytes to
/// stdout or as a bounded `ordinality.cli.v1` JSON envelope when `--json` is set.
pub(super) fn run(args: &FileShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        &args.path,
        repo.config().name_folding(),
    )?;
    let idx = super::super::open_index_read_only(&repo)?;
    let bridge = super::super::warn_if_git_stale(ctx, &repo, &idx);
    let joined_path = join_names(&names);
    let path_scope = [joined_path.clone()];
    let resolved = resolve_read_only_revision(
        &repo,
        &idx,
        ctx,
        args.revision.as_deref(),
        &path_scope,
        bridge,
    )?;
    let change = load_change(&resolved.overlay, &resolved.rev_id)?;

    let Some((kind, target_id)) = tree_path::lookup_in_store(
        &resolved.overlay,
        &change.tree,
        &names,
        repo.config().name_folding(),
    )?
    else {
        return Err(CliError::PathNotFound(joined_path));
    };
    let mut reader = open_show_file(
        &repo,
        &resolved.overlay,
        &change.tree,
        &names,
        kind,
        &target_id,
    )?;

    if ctx.is_json() {
        let limit = args
            .max_bytes
            .unwrap_or(DEFAULT_SHOW_JSON_MAX_BYTES)
            .min(HARD_SHOW_JSON_MAX_BYTES);
        let mut captured = Vec::new();
        let mut total_size: u64 = 0;

        while let Some(chunk) = reader.next_chunk()? {
            total_size = total_size.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            let remaining = limit.saturating_sub(captured.len());
            if remaining > 0 {
                let take = chunk.len().min(remaining);
                if let Some(slice) = chunk.get(..take) {
                    captured.extend_from_slice(slice);
                }
            }
        }

        let truncated = total_size > u64::try_from(captured.len()).unwrap_or(u64::MAX);
        let rev_hex = hex::encode(resolved.rev_id.digest());
        let path_str = bytes_to_json_str(&joined_path);
        return json::print_success_stream(ctx, "file show", |w| {
            write_show_json(w, &rev_hex, &path_str, total_size, &captured, truncated);
        });
    }

    let mut out = ctx.stdout_writer();
    let mut remaining = args.max_bytes;
    while let Some(chunk) = reader.next_chunk()? {
        let to_write = match remaining {
            Some(0) => break,
            Some(limit) => {
                let take = chunk.len().min(limit);
                remaining = Some(limit.saturating_sub(take));
                chunk.get(..take).unwrap_or(&[])
            }
            None => chunk,
        };
        match out.write_all(to_write) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(CliError::io(PathBuf::from("stdout"), e)),
        }
    }
    let _ = out.flush();
    Ok(())
}

/// Writes a bounded `file show` JSON data object directly into `w` without
/// materializing intermediate content or envelope `String` copies.
pub(super) fn write_show_json<S: json::JsonSink>(
    w: &mut json::JsonWriter<S>,
    rev_hex: &str,
    path_str: &str,
    total_size: u64,
    captured: &[u8],
    truncated: bool,
) {
    let (content, returned_bytes, is_truncated) = select_show_content(captured, truncated);
    w.object(|data| {
        data.field_str("revision", rev_hex);
        data.field_str("path", path_str);
        data.field_u64("size", total_size);
        data.field_u64("returned_bytes", returned_bytes);
        data.field_bool("truncated", is_truncated);
        match content {
            ShowContent::Utf8(text) => {
                data.field_str("encoding", "utf8");
                data.field_str("content", text);
            }
            ShowContent::Base64(bytes) => {
                data.field_str("encoding", "base64");
                data.field_str_with("content", |s| write_base64_chunks(bytes, s));
            }
        }
    });
}

enum ShowContent<'a> {
    Utf8(&'a str),
    Base64(&'a [u8]),
}

fn select_show_content(captured: &[u8], truncated: bool) -> (ShowContent<'_>, u64, bool) {
    let has_nul = captured.contains(&0);
    if !has_nul {
        match std::str::from_utf8(captured) {
            Ok(text) => {
                let len = u64::try_from(captured.len()).unwrap_or(u64::MAX);
                return (ShowContent::Utf8(text), len, truncated);
            }
            Err(err) if truncated && err.error_len().is_none() => {
                let valid_len = err.valid_up_to();
                if let Some(valid_bytes) = captured.get(..valid_len)
                    && let Ok(text) = std::str::from_utf8(valid_bytes)
                {
                    let len = u64::try_from(valid_len).unwrap_or(u64::MAX);
                    return (ShowContent::Utf8(text), len, true);
                }
            }
            Err(_) => {}
        }
    }

    let len = u64::try_from(captured.len()).unwrap_or(u64::MAX);
    (ShowContent::Base64(captured), len, truncated)
}

fn write_base64_chunks<S: json::JsonSink>(
    input: &[u8],
    out: &mut pqvcs_kernel::json::JsonString<'_, S>,
) {
    // 3072 input bytes (1024 triples) encode to 4096 base64 ASCII bytes.
    let mut buf = [0u8; 4096];
    for block in input.chunks(3072) {
        let written = encode_base64_into(block, &mut buf);
        if let Some(slice) = buf.get(..written)
            && let Ok(text) = std::str::from_utf8(slice)
        {
            out.push_str(text);
        }
    }
}

fn encode_base64_into(input: &[u8], dst: &mut [u8]) -> usize {
    let mut pos = 0usize;
    for chunk in input.chunks(3) {
        let b0 = u32::from(*chunk.first().unwrap_or(&0));
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        let i0 = ((triple >> 18) & 0x3f) as usize;
        let i1 = ((triple >> 12) & 0x3f) as usize;
        let i2 = ((triple >> 6) & 0x3f) as usize;
        let i3 = (triple & 0x3f) as usize;

        let c0 = *BASE64_ALPHABET.get(i0).unwrap_or(&b'A');
        let c1 = *BASE64_ALPHABET.get(i1).unwrap_or(&b'A');
        let c2 = if chunk.len() > 1 {
            *BASE64_ALPHABET.get(i2).unwrap_or(&b'A')
        } else {
            b'='
        };
        let c3 = if chunk.len() > 2 {
            *BASE64_ALPHABET.get(i3).unwrap_or(&b'A')
        } else {
            b'='
        };

        for ch in [c0, c1, c2, c3] {
            if let Some(slot) = dst.get_mut(pos) {
                *slot = ch;
                pos = pos.saturating_add(1);
            }
        }
    }
    pos
}

/// Encodes raw bytes as standard RFC 4648 base64 with `=` padding.
#[cfg(test)]
pub(super) fn encode_base64(input: &[u8]) -> String {
    let out_len = input.len().div_ceil(3).saturating_mul(4);
    let mut buf = vec![0u8; out_len];
    let written = encode_base64_into(input, &mut buf);
    buf.truncate(written);
    String::from_utf8(buf).unwrap_or_default()
}

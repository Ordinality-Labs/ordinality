//! Zero-dependency pure-Rust unified diff and Git patch parser for `ord apply`.
//!
//! Supports standard unified diffs (`---`/`+++`, `@@ -a,b +c,d @@`,
//! `/dev/null` creation/deletion, `\ No newline at end of file`), Git metadata
//! headers (`rename from`/`rename to`, `copy from`/`copy to`, file modes),
//! `GIT binary patch` (`literal` and `delta` blocks), and `--reverse`
//! inversion. Rejects `Binary files ... differ` summary lines lacking a payload
//! with an actionable diagnostic.

use pqvcs_kernel::history::check_entry_name;

use super::binary::{decode_git_binary_block, BinaryBlock, BinaryBlockKind, BinaryPatch};
use crate::display::escape;
use crate::error::CliError;
use crate::wc::portable::{is_hfs_repository_alias, windows_name_problem};

/// One line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HunkLineKind {
    /// Context line (`' '`).
    Context,
    /// Removed line (`'-'`).
    Delete,
    /// Added line (`'+'`).
    Add,
}

/// One parsed hunk line with its raw bytes (excluding the diff prefix and
/// trailing `\n`) and whether it ended with a newline (`\n`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HunkLine {
    /// Line operation kind.
    pub(crate) kind: HunkLineKind,
    /// Line payload bytes without trailing `\n`.
    pub(crate) content: Vec<u8>,
    /// Whether this line was terminated by `\n` (false when followed by
    /// `\ No newline at end of file`).
    pub(crate) has_newline: bool,
}

impl HunkLine {
    /// Materializes this line's exact bytes (with trailing `\n` when
    /// `has_newline` is true).
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.content
                .len()
                .saturating_add(usize::from(self.has_newline)),
        );
        out.extend_from_slice(&self.content);
        if self.has_newline {
            out.push(b'\n');
        }
        out
    }
}

/// One parsed unified diff hunk (`@@ -old_start,old_count +new_start,new_count @@`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hunk {
    /// Raw `@@ ... @@` header line for diagnostics.
    pub(crate) header: String,
    /// 1-based start line in the old file (`0` when `old_count == 0`).
    pub(crate) old_start: usize,
    /// Number of old-file lines covered by this hunk.
    pub(crate) old_count: usize,
    /// 1-based start line in the new file (`0` when `new_count == 0`).
    pub(crate) new_start: usize,
    /// Number of new-file lines covered by this hunk.
    pub(crate) new_count: usize,
    /// Ordered hunk body lines.
    pub(crate) lines: Vec<HunkLine>,
}

impl Hunk {
    /// Returns the reversed hunk (swapping old/new ranges and `Delete`/`Add`).
    pub(crate) fn reversed(&self) -> Self {
        let lines = self
            .lines
            .iter()
            .map(|line| {
                let kind = match line.kind {
                    HunkLineKind::Context => HunkLineKind::Context,
                    HunkLineKind::Delete => HunkLineKind::Add,
                    HunkLineKind::Add => HunkLineKind::Delete,
                };
                HunkLine {
                    kind,
                    content: line.content.clone(),
                    has_newline: line.has_newline,
                }
            })
            .collect();
        Self {
            header: format!(
                "@@ -{},{} +{},{} @@",
                self.new_start, self.new_count, self.old_start, self.old_count
            ),
            old_start: self.new_start,
            old_count: self.new_count,
            new_start: self.old_start,
            new_count: self.old_count,
            lines,
        }
    }
}

/// Operation represented by a [`FilePatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatchOp {
    /// Create a new file (`/dev/null` -> path).
    Create,
    /// Delete an existing file (path -> `/dev/null`).
    Delete,
    /// Modify an existing file in place (path -> path).
    Modify,
    /// Rename an existing file (`old_path` -> `path`), optionally with hunks or binary delta.
    Rename,
    /// Copy an existing file (`old_path` -> `path`), optionally with hunks or binary delta.
    Copy,
}

/// One parsed single-file patch with validated repository-relative path(s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilePatch {
    /// Validated repository-relative target path (`/`-separated).
    pub(crate) path: Vec<u8>,
    /// Validated source path for [`PatchOp::Rename`], [`PatchOp::Copy`], or
    /// reversed-copy [`PatchOp::Delete`].
    pub(crate) old_path: Option<Vec<u8>>,
    /// File-level operation kind.
    pub(crate) op: PatchOp,
    /// Whether the patch creates an executable file (`new file mode 100755`).
    pub(crate) executable: bool,
    /// Explicit mode change (`old mode`/`new mode`), if present.
    pub(crate) mode_executable: Option<bool>,
    /// Ordered unified diff hunks (empty for pure renames/copies or binary patches).
    pub(crate) hunks: Vec<Hunk>,
    /// Decoded `GIT binary patch` payload, already oriented for forward or reverse application.
    pub(crate) binary: Option<BinaryPatch>,
}

#[derive(Debug, Default)]
struct PendingGitMeta {
    active: bool,
    executable: bool,
    old_mode_executable: Option<bool>,
    new_mode_executable: Option<bool>,
    new_file: bool,
    deleted_file: bool,
    rename_from: Option<Vec<u8>>,
    rename_to: Option<Vec<u8>>,
    copy_from: Option<Vec<u8>>,
    copy_to: Option<Vec<u8>>,
    git_paths: Option<(Vec<u8>, Vec<u8>)>,
}

impl PendingGitMeta {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn is_rename(&self) -> bool {
        self.rename_from.is_some() || self.rename_to.is_some()
    }

    fn is_copy(&self) -> bool {
        self.copy_from.is_some() || self.copy_to.is_some()
    }

    fn effective_mode_change(&self, reverse: bool) -> Option<bool> {
        if reverse {
            self.old_mode_executable
        } else {
            self.new_mode_executable
        }
    }
}

/// Parses one unified diff or Git patch byte buffer into validated [`FilePatch`] entries.
pub(crate) fn parse_patch(
    input: &[u8],
    strip: usize,
    reverse: bool,
) -> Result<Vec<FilePatch>, CliError> {
    if input.contains(&0) {
        return Err(CliError::Apply(
            "binary patch input (NUL byte detected) is not supported".to_owned(),
        ));
    }
    let lines = split_raw_lines(input);
    let mut patches: Vec<FilePatch> = Vec::new();
    let mut idx = 0usize;
    let mut pending = PendingGitMeta::default();

    while let Some(&raw_line) = lines.get(idx) {
        let line = strip_cr_lf(raw_line);

        if line.starts_with(b"Binary files ") && line.ends_with(b" differ") {
            return Err(CliError::Apply(
                "binary diff summary ('Binary files ... differ') has no patch payload; re-generate the patch with --binary".to_owned(),
            ));
        }

        if line == b"GIT binary patch" {
            let (binary_patch, next_idx) = parse_git_binary_patch(&lines, idx)?;
            let file_patch = build_binary_file_patch(&pending, binary_patch, strip, reverse)?;
            patches.push(file_patch);
            pending.reset();
            idx = next_idx;
            continue;
        }

        if line.starts_with(b"diff --git ") {
            flush_pending_git_patch(&mut pending, &mut patches, strip, reverse)?;
            pending.reset();
            pending.active = true;
            pending.git_paths = parse_diff_git_paths(line);
            idx = idx.saturating_add(1);
            continue;
        }

        if pending.active {
            if let Some(rest) = line.strip_prefix(b"rename from ") {
                pending.rename_from = Some(parse_header_path(rest)?);
                idx = idx.saturating_add(1);
                continue;
            }
            if let Some(rest) = line.strip_prefix(b"rename to ") {
                pending.rename_to = Some(parse_header_path(rest)?);
                idx = idx.saturating_add(1);
                continue;
            }
            if let Some(rest) = line.strip_prefix(b"copy from ") {
                pending.copy_from = Some(parse_header_path(rest)?);
                idx = idx.saturating_add(1);
                continue;
            }
            if let Some(rest) = line.strip_prefix(b"copy to ") {
                pending.copy_to = Some(parse_header_path(rest)?);
                idx = idx.saturating_add(1);
                continue;
            }
            if line.starts_with(b"new file mode ") {
                pending.new_file = true;
                if line.ends_with(b"755") {
                    pending.executable = true;
                }
                idx = idx.saturating_add(1);
                continue;
            }
            if line.starts_with(b"deleted file mode ") {
                pending.deleted_file = true;
                if line.ends_with(b"755") {
                    pending.executable = true;
                }
                idx = idx.saturating_add(1);
                continue;
            }
            if line.starts_with(b"old mode ") {
                pending.old_mode_executable = Some(line.ends_with(b"755"));
                idx = idx.saturating_add(1);
                continue;
            }
            if line.starts_with(b"new mode ") {
                pending.new_mode_executable = Some(line.ends_with(b"755"));
                idx = idx.saturating_add(1);
                continue;
            }
            if line.starts_with(b"index ")
                || line.starts_with(b"similarity index ")
                || line.starts_with(b"dissimilarity index ")
            {
                idx = idx.saturating_add(1);
                continue;
            }
        }

        if let Some(old_spec) = line.strip_prefix(b"--- ") {
            let next_raw = lines.get(idx.saturating_add(1)).ok_or_else(|| {
                CliError::Apply("unexpected end of patch after '---' header".to_owned())
            })?;
            let next_line = strip_cr_lf(next_raw);
            let Some(new_spec) = next_line.strip_prefix(b"+++ ") else {
                return Err(CliError::Apply(format!(
                    "expected '+++' header after '--- {}'",
                    escape(old_spec)
                )));
            };

            let old_raw = parse_header_path(old_spec)?;
            let new_raw = parse_header_path(new_spec)?;
            idx = idx.saturating_add(2);

            let mut hunks = Vec::new();
            while let Some(&hunk_raw) = lines.get(idx) {
                let hunk_line = strip_cr_lf(hunk_raw);
                if hunk_line.starts_with(b"@@ ") {
                    let (hunk, next_idx) = parse_hunk(&lines, idx)?;
                    hunks.push(hunk);
                    idx = next_idx;
                } else {
                    break;
                }
            }

            let file_patch =
                build_text_file_patch(&pending, &old_raw, &new_raw, hunks, strip, reverse)?;
            patches.push(file_patch);
            pending.reset();
            continue;
        }

        // Handle Git metadata-only entries (empty file create/delete or pure rename/copy)
        // when followed by non-header text.
        if pending.active
            && (pending.new_file
                || pending.deleted_file
                || pending.is_rename()
                || pending.is_copy())
        {
            flush_pending_git_patch(&mut pending, &mut patches, strip, reverse)?;
            pending.reset();
            continue;
        }

        idx = idx.saturating_add(1);
    }

    flush_pending_git_patch(&mut pending, &mut patches, strip, reverse)?;

    if patches.is_empty() {
        return Err(CliError::Apply(
            "no valid unified diff hunks found in patch input".to_owned(),
        ));
    }

    if reverse {
        patches.reverse();
    }

    Ok(patches)
}

fn flush_pending_git_patch(
    pending: &mut PendingGitMeta,
    patches: &mut Vec<FilePatch>,
    strip: usize,
    reverse: bool,
) -> Result<(), CliError> {
    if !pending.active {
        return Ok(());
    }
    if pending.is_rename() {
        let fp = build_rename_or_copy_patch(pending, true, Vec::new(), None, strip, reverse)?;
        patches.push(fp);
        return Ok(());
    }
    if pending.is_copy() {
        let fp = build_rename_or_copy_patch(pending, false, Vec::new(), None, strip, reverse)?;
        patches.push(fp);
        return Ok(());
    }
    if pending.new_file || pending.deleted_file {
        if let Some((ref old_git, ref new_git)) = pending.git_paths {
            let old_raw = if pending.new_file {
                b"/dev/null".to_vec()
            } else {
                old_git.clone()
            };
            let new_raw = if pending.deleted_file {
                b"/dev/null".to_vec()
            } else {
                new_git.clone()
            };
            let fp = build_file_patch(
                &old_raw,
                &new_raw,
                Vec::new(),
                pending.executable,
                pending.effective_mode_change(reverse),
                strip,
                reverse,
            )?;
            patches.push(fp);
        }
    }
    Ok(())
}

fn build_text_file_patch(
    pending: &PendingGitMeta,
    old_raw: &[u8],
    new_raw: &[u8],
    hunks: Vec<Hunk>,
    strip: usize,
    reverse: bool,
) -> Result<FilePatch, CliError> {
    if pending.active && pending.is_rename() {
        return build_rename_or_copy_patch(pending, true, hunks, None, strip, reverse);
    }
    if pending.active && pending.is_copy() {
        return build_rename_or_copy_patch(pending, false, hunks, None, strip, reverse);
    }
    build_file_patch(
        old_raw,
        new_raw,
        hunks,
        pending.executable,
        pending.effective_mode_change(reverse),
        strip,
        reverse,
    )
}

fn build_rename_or_copy_patch(
    pending: &PendingGitMeta,
    is_rename: bool,
    hunks: Vec<Hunk>,
    binary: Option<BinaryPatch>,
    strip: usize,
    reverse: bool,
) -> Result<FilePatch, CliError> {
    let (from_raw, to_raw) = if is_rename {
        let from = pending.rename_from.as_deref().ok_or_else(|| {
            CliError::Apply("incomplete rename header: missing 'rename from'".to_owned())
        })?;
        let to = pending.rename_to.as_deref().ok_or_else(|| {
            CliError::Apply("incomplete rename header: missing 'rename to'".to_owned())
        })?;
        (from, to)
    } else {
        let from = pending.copy_from.as_deref().ok_or_else(|| {
            CliError::Apply("incomplete copy header: missing 'copy from'".to_owned())
        })?;
        let to = pending.copy_to.as_deref().ok_or_else(|| {
            CliError::Apply("incomplete copy header: missing 'copy to'".to_owned())
        })?;
        (from, to)
    };

    // Git's `rename from`/`rename to`/`copy from`/`copy to` paths do not carry
    // the synthetic `a/`/`b/` prefix, so `-p 1` strips 0 components and `-p N`
    // strips `N - 1` components.
    let meta_strip = strip.saturating_sub(1);
    let src_path = strip_and_validate_path(from_raw, meta_strip)?;
    let dst_path = strip_and_validate_path(to_raw, meta_strip)?;

    let mode_executable = pending.effective_mode_change(reverse);

    if is_rename {
        if reverse {
            let rev_hunks = hunks.iter().map(Hunk::reversed).collect();
            let rev_binary = orient_binary_patch(binary, true)?;
            Ok(FilePatch {
                path: src_path,
                old_path: Some(dst_path),
                op: PatchOp::Rename,
                executable: pending.executable,
                mode_executable,
                hunks: rev_hunks,
                binary: rev_binary,
            })
        } else {
            Ok(FilePatch {
                path: dst_path,
                old_path: Some(src_path),
                op: PatchOp::Rename,
                executable: pending.executable,
                mode_executable,
                hunks,
                binary,
            })
        }
    } else if reverse {
        // Reversing a copy removes the copied destination file. Keep `old_path`
        // and the forward hunks/binary so `plan_apply` can verify the copied
        // file before deleting it when the source is present.
        Ok(FilePatch {
            path: dst_path,
            old_path: Some(src_path),
            op: PatchOp::Delete,
            executable: pending.executable,
            mode_executable,
            hunks,
            binary,
        })
    } else {
        Ok(FilePatch {
            path: dst_path,
            old_path: Some(src_path),
            op: PatchOp::Copy,
            executable: pending.executable,
            mode_executable,
            hunks,
            binary,
        })
    }
}

fn build_binary_file_patch(
    pending: &PendingGitMeta,
    binary: BinaryPatch,
    strip: usize,
    reverse: bool,
) -> Result<FilePatch, CliError> {
    if !pending.active {
        return Err(CliError::Apply(
            "GIT binary patch without preceding 'diff --git' header".to_owned(),
        ));
    }
    if pending.is_rename() {
        return build_rename_or_copy_patch(pending, true, Vec::new(), Some(binary), strip, reverse);
    }
    if pending.is_copy() {
        return build_rename_or_copy_patch(
            pending,
            false,
            Vec::new(),
            Some(binary),
            strip,
            reverse,
        );
    }
    let (old_git, new_git) = pending.git_paths.as_ref().ok_or_else(|| {
        CliError::Apply("GIT binary patch missing file paths in 'diff --git' header".to_owned())
    })?;
    let old_raw = if pending.new_file {
        b"/dev/null".as_slice()
    } else {
        old_git.as_slice()
    };
    let new_raw = if pending.deleted_file {
        b"/dev/null".as_slice()
    } else {
        new_git.as_slice()
    };

    let (eff_old, eff_new) = if reverse {
        (new_raw, old_raw)
    } else {
        (old_raw, new_raw)
    };
    let old_is_null = is_dev_null(eff_old);
    let new_is_null = is_dev_null(eff_new);
    if old_is_null && new_is_null {
        return Err(CliError::Apply(
            "binary patch has /dev/null for both old and new paths".to_owned(),
        ));
    }

    let (op, path, old_path) = if old_is_null {
        (
            PatchOp::Create,
            strip_and_validate_path(eff_new, strip)?,
            None,
        )
    } else if new_is_null {
        (
            PatchOp::Delete,
            strip_and_validate_path(eff_old, strip)?,
            None,
        )
    } else {
        let old_p = strip_and_validate_path(eff_old, strip)?;
        let new_p = strip_and_validate_path(eff_new, strip)?;
        if old_p != new_p {
            (PatchOp::Rename, new_p, Some(old_p))
        } else {
            (PatchOp::Modify, new_p, None)
        }
    };

    let oriented = orient_binary_patch(Some(binary), reverse)?;
    Ok(FilePatch {
        path,
        old_path,
        op,
        executable: pending.executable,
        mode_executable: pending.effective_mode_change(reverse),
        hunks: Vec::new(),
        binary: oriented,
    })
}

fn orient_binary_patch(
    binary: Option<BinaryPatch>,
    reverse: bool,
) -> Result<Option<BinaryPatch>, CliError> {
    let Some(bp) = binary else {
        return Ok(None);
    };
    if !reverse {
        return Ok(Some(bp));
    }
    let rev = bp.active_block(true)?.clone();
    Ok(Some(BinaryPatch {
        forward: rev,
        reverse: Some(bp.forward),
    }))
}

fn parse_git_binary_patch(
    lines: &[&[u8]],
    start_idx: usize,
) -> Result<(BinaryPatch, usize), CliError> {
    let mut idx = start_idx.saturating_add(1);
    let (forward, next_idx) = parse_one_binary_block(lines, idx)?;
    idx = next_idx;

    // Optional second (reverse) block immediately following the blank separator line.
    let reverse = if let Some(&raw) = lines.get(idx) {
        let line = strip_cr_lf(raw);
        if line.starts_with(b"literal ") || line.starts_with(b"delta ") {
            let (rev_block, after_rev) = parse_one_binary_block(lines, idx)?;
            idx = after_rev;
            Some(rev_block)
        } else {
            None
        }
    } else {
        None
    };

    Ok((BinaryPatch { forward, reverse }, idx))
}

fn parse_one_binary_block(
    lines: &[&[u8]],
    start_idx: usize,
) -> Result<(BinaryBlock, usize), CliError> {
    let header_raw = lines
        .get(start_idx)
        .copied()
        .ok_or_else(|| CliError::Apply("unexpected EOF in GIT binary patch block".to_owned()))?;
    let header = strip_cr_lf(header_raw);
    let (kind, size_bytes) = if let Some(rest) = header.strip_prefix(b"literal ") {
        (BinaryBlockKind::Literal, rest)
    } else if let Some(rest) = header.strip_prefix(b"delta ") {
        (BinaryBlockKind::Delta, rest)
    } else {
        return Err(CliError::Apply(format!(
            "expected 'literal <size>' or 'delta <size>' in GIT binary patch, got '{}'",
            escape(header)
        )));
    };
    let size_str = std::str::from_utf8(size_bytes)
        .map_err(|_| CliError::Apply("non-UTF-8 size in GIT binary patch header".to_owned()))?;
    let expected_len = size_str.trim().parse::<usize>().map_err(|_| {
        CliError::Apply(format!(
            "invalid size in GIT binary patch header: '{size_str}'"
        ))
    })?;

    let mut idx = start_idx.saturating_add(1);
    let mut encoded: Vec<&[u8]> = Vec::new();
    while let Some(&raw) = lines.get(idx) {
        let line = strip_cr_lf(raw);
        if line.is_empty() {
            idx = idx.saturating_add(1);
            break;
        }
        encoded.push(line);
        idx = idx.saturating_add(1);
    }

    let block = decode_git_binary_block(kind, expected_len, &encoded)?;
    Ok((block, idx))
}

fn build_file_patch(
    old_raw: &[u8],
    new_raw: &[u8],
    hunks: Vec<Hunk>,
    executable: bool,
    mode_executable: Option<bool>,
    strip: usize,
    reverse: bool,
) -> Result<FilePatch, CliError> {
    let (eff_old, eff_new, eff_hunks) = if reverse {
        (
            new_raw,
            old_raw,
            hunks.iter().map(Hunk::reversed).collect::<Vec<_>>(),
        )
    } else {
        (old_raw, new_raw, hunks)
    };

    let old_is_null = is_dev_null(eff_old);
    let new_is_null = is_dev_null(eff_new);
    if old_is_null && new_is_null {
        return Err(CliError::Apply(
            "patch has /dev/null for both old and new paths".to_owned(),
        ));
    }

    let (op, path, old_path) = if old_is_null {
        let stripped = strip_and_validate_path(eff_new, strip)?;
        (PatchOp::Create, stripped, None)
    } else if new_is_null {
        let stripped = strip_and_validate_path(eff_old, strip)?;
        (PatchOp::Delete, stripped, None)
    } else {
        let old_path = strip_and_validate_path(eff_old, strip)?;
        let new_path = strip_and_validate_path(eff_new, strip)?;
        if old_path != new_path {
            (PatchOp::Rename, new_path, Some(old_path))
        } else {
            (PatchOp::Modify, new_path, None)
        }
    };

    Ok(FilePatch {
        path,
        old_path,
        op,
        executable,
        mode_executable,
        hunks: eff_hunks,
        binary: None,
    })
}

fn is_dev_null(path: &[u8]) -> bool {
    path == b"/dev/null"
}

/// Strips `strip` leading `/` components from `raw` and validates every
/// remaining path component against traversal, absolute paths, NUL bytes,
/// `.ord`/`.git` HFS aliases, and Windows portability rules.
pub(crate) fn strip_and_validate_path(raw: &[u8], strip: usize) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::Apply("patch contains an empty path".to_owned()));
    }
    if raw.contains(&0) {
        return Err(CliError::Apply(format!(
            "patch path contains NUL byte: {}",
            escape(raw)
        )));
    }
    if raw.contains(&b'\\') {
        return Err(CliError::Apply(format!(
            "patch path contains unsupported backslash: {}",
            escape(raw)
        )));
    }
    // Reject absolute paths when `-p 0` is used (or when stripping does not
    // remove a leading slash, e.g. `//etc/passwd`).
    if strip == 0 && raw.starts_with(b"/") {
        return Err(CliError::Apply(format!(
            "patch path must be relative, not absolute: {}",
            escape(raw)
        )));
    }

    // Reject Windows drive-letter prefixes such as `C:/foo` before stripping.
    if raw.len() >= 2
        && raw.first().is_some_and(u8::is_ascii_alphabetic)
        && raw.get(1) == Some(&b':')
    {
        return Err(CliError::Apply(format!(
            "patch path must be relative, not drive-qualified: {}",
            escape(raw)
        )));
    }

    let stripped = strip_prefix_components(raw, strip)?;
    if stripped.is_empty() || stripped.starts_with(b"/") || stripped.ends_with(b"/") {
        return Err(CliError::Apply(format!(
            "invalid patch path after -p {strip}: {}",
            escape(raw)
        )));
    }

    // Reject drive prefix even after stripping (e.g. `a/C:/foo` with `-p 1`).
    if stripped.len() >= 2
        && stripped.first().is_some_and(u8::is_ascii_alphabetic)
        && stripped.get(1) == Some(&b':')
    {
        return Err(CliError::Apply(format!(
            "patch path must be relative, not drive-qualified: {}",
            escape(stripped)
        )));
    }

    let mut validated = Vec::with_capacity(stripped.len());
    for (idx, comp) in stripped.split(|&b| b == b'/').enumerate() {
        if comp.is_empty() || comp == b"." || comp == b".." {
            return Err(CliError::Apply(format!(
                "invalid path component in patch path: {}",
                escape(stripped)
            )));
        }
        check_entry_name(comp).map_err(|_| {
            CliError::Apply(format!("rejected unsafe patch path: {}", escape(stripped)))
        })?;
        if is_hfs_repository_alias(comp) {
            return Err(CliError::Apply(format!(
                "refusing patch path targeting repository metadata alias: {}",
                escape(stripped)
            )));
        }
        if let Some(problem) = windows_name_problem(comp) {
            return Err(CliError::Apply(format!(
                "rejected unportable patch path ({}): {}",
                problem.reason(),
                escape(stripped)
            )));
        }
        if idx > 0 {
            validated.push(b'/');
        }
        validated.extend_from_slice(comp);
    }

    if validated.is_empty() {
        return Err(CliError::Apply(format!(
            "patch path is empty after -p {strip}: {}",
            escape(raw)
        )));
    }
    Ok(validated)
}

fn strip_prefix_components(raw: &[u8], strip: usize) -> Result<&[u8], CliError> {
    if strip == 0 {
        return Ok(raw);
    }
    // Reject absolute paths before stripping (e.g. `/etc/passwd` with `-p 1`
    // must still be rejected as absolute, not silently turned into `etc/passwd`).
    if raw.starts_with(b"/") {
        return Err(CliError::Apply(format!(
            "patch path must be relative, not absolute: {}",
            escape(raw)
        )));
    }
    let mut rest = raw;
    for _ in 0..strip {
        let Some(slash) = rest.iter().position(|&b| b == b'/') else {
            return Err(CliError::Apply(format!(
                "cannot strip {strip} path component(s) from '{}'",
                escape(raw)
            )));
        };
        let next_start = slash.saturating_add(1);
        rest = rest.get(next_start..).unwrap_or_default();
    }
    if rest.is_empty() {
        return Err(CliError::Apply(format!(
            "stripping {strip} path component(s) from '{}' left an empty path",
            escape(raw)
        )));
    }
    Ok(rest)
}

fn parse_header_path(spec: &[u8]) -> Result<Vec<u8>, CliError> {
    // Strip optional tab-delimited timestamp (e.g. `a/foo.txt\t2026-01-01 ...`).
    let path_part = match spec.iter().position(|&b| b == b'\t') {
        Some(tab) => spec.get(..tab).unwrap_or(spec),
        None => spec,
    };
    if path_part.starts_with(b"\"") {
        return unquote_c_path(path_part);
    }
    Ok(path_part.to_vec())
}

fn unquote_c_path(quoted: &[u8]) -> Result<Vec<u8>, CliError> {
    let Some(inner) = quoted
        .strip_prefix(b"\"")
        .and_then(|s| s.strip_suffix(b"\""))
    else {
        return Err(CliError::Apply(format!(
            "unterminated quoted path in patch header: {}",
            escape(quoted)
        )));
    };
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while let Some(&b) = inner.get(i) {
        if b != b'\\' {
            out.push(b);
            i = i.saturating_add(1);
            continue;
        }
        let next = inner.get(i.saturating_add(1)).copied().ok_or_else(|| {
            CliError::Apply(format!(
                "trailing backslash in quoted patch path: {}",
                escape(quoted)
            ))
        })?;
        match next {
            b'\\' => {
                out.push(b'\\');
                i = i.saturating_add(2);
            }
            b'"' => {
                out.push(b'"');
                i = i.saturating_add(2);
            }
            b'n' => {
                out.push(b'\n');
                i = i.saturating_add(2);
            }
            b'r' => {
                out.push(b'\r');
                i = i.saturating_add(2);
            }
            b't' => {
                out.push(b'\t');
                i = i.saturating_add(2);
            }
            b'0'..=b'3' => {
                let d1 = inner.get(i.saturating_add(2)).copied();
                let d2 = inner.get(i.saturating_add(3)).copied();
                match (d1, d2) {
                    (Some(b1 @ b'0'..=b'7'), Some(b2 @ b'0'..=b'7')) => {
                        let val = next
                            .saturating_sub(b'0')
                            .saturating_mul(64)
                            .saturating_add(b1.saturating_sub(b'0').saturating_mul(8))
                            .saturating_add(b2.saturating_sub(b'0'));
                        out.push(val);
                        i = i.saturating_add(4);
                    }
                    _ => {
                        return Err(CliError::Apply(format!(
                            "invalid octal escape in quoted patch path: {}",
                            escape(quoted)
                        )));
                    }
                }
            }
            _ => {
                return Err(CliError::Apply(format!(
                    "unsupported escape in quoted patch path: {}",
                    escape(quoted)
                )));
            }
        }
    }
    Ok(out)
}

fn parse_diff_git_paths(line: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let rest = line.strip_prefix(b"diff --git ")?;
    let sep = rest.iter().position(|&b| b == b' ')?;
    let left = rest.get(..sep)?;
    let right = rest.get(sep.saturating_add(1)..)?;
    if left.is_empty() || right.is_empty() {
        return None;
    }
    Some((left.to_vec(), right.to_vec()))
}

fn parse_hunk(lines: &[&[u8]], start_idx: usize) -> Result<(Hunk, usize), CliError> {
    let header_bytes = strip_cr_lf(
        lines
            .get(start_idx)
            .copied()
            .ok_or_else(|| CliError::Apply("missing hunk header".to_owned()))?,
    );
    let header_str = String::from_utf8_lossy(header_bytes).into_owned();
    let (old_start, old_count, new_start, new_count) = parse_hunk_header(header_bytes)?;

    let mut body: Vec<HunkLine> = Vec::new();
    let mut old_seen = 0usize;
    let mut new_seen = 0usize;
    let mut idx = start_idx.saturating_add(1);

    while old_seen < old_count || new_seen < new_count {
        let raw = lines.get(idx).copied().ok_or_else(|| {
            CliError::Apply(format!("truncated hunk {header_str}: unexpected EOF"))
        })?;
        let line = strip_lf(raw);

        if line.starts_with(b"\\ ") {
            let last = body.last_mut().ok_or_else(|| {
                CliError::Apply(format!(
                    "unexpected no-newline marker at start of hunk {header_str}"
                ))
            })?;
            last.has_newline = false;
            idx = idx.saturating_add(1);
            continue;
        }

        match line.first().copied() {
            Some(b' ') => {
                let content = line.get(1..).unwrap_or_default().to_vec();
                body.push(HunkLine {
                    kind: HunkLineKind::Context,
                    content,
                    has_newline: true,
                });
                old_seen = old_seen.saturating_add(1);
                new_seen = new_seen.saturating_add(1);
                idx = idx.saturating_add(1);
            }
            Some(b'-') => {
                let content = line.get(1..).unwrap_or_default().to_vec();
                body.push(HunkLine {
                    kind: HunkLineKind::Delete,
                    content,
                    has_newline: true,
                });
                old_seen = old_seen.saturating_add(1);
                idx = idx.saturating_add(1);
            }
            Some(b'+') => {
                let content = line.get(1..).unwrap_or_default().to_vec();
                body.push(HunkLine {
                    kind: HunkLineKind::Add,
                    content,
                    has_newline: true,
                });
                new_seen = new_seen.saturating_add(1);
                idx = idx.saturating_add(1);
            }
            None => {
                // Tolerate empty context line whose leading space was stripped.
                body.push(HunkLine {
                    kind: HunkLineKind::Context,
                    content: Vec::new(),
                    has_newline: true,
                });
                old_seen = old_seen.saturating_add(1);
                new_seen = new_seen.saturating_add(1);
                idx = idx.saturating_add(1);
            }
            Some(_) => {
                return Err(CliError::Apply(format!(
                    "malformed hunk line in {header_str}: {}",
                    escape(line)
                )));
            }
        }
    }

    // Consume trailing `\ No newline at end of file` marker immediately after
    // the last line of the hunk.
    if let Some(&after_raw) = lines.get(idx) {
        let after = strip_lf(after_raw);
        if after.starts_with(b"\\ ") {
            if let Some(last) = body.last_mut() {
                last.has_newline = false;
            }
            idx = idx.saturating_add(1);
        }
    }

    if old_seen != old_count || new_seen != new_count {
        return Err(CliError::Apply(format!(
            "hunk line count mismatch in {header_str}: expected -{old_count} +{new_count}, got -{old_seen} +{new_seen}"
        )));
    }

    Ok((
        Hunk {
            header: header_str,
            old_start,
            old_count,
            new_start,
            new_count,
            lines: body,
        },
        idx,
    ))
}

fn parse_hunk_header(line: &[u8]) -> Result<(usize, usize, usize, usize), CliError> {
    let text = std::str::from_utf8(line)
        .map_err(|_| CliError::Apply("non-UTF-8 hunk header".to_owned()))?;
    let rest = text
        .strip_prefix("@@ ")
        .ok_or_else(|| CliError::Apply(format!("invalid hunk header: {text}")))?;
    let end = rest
        .find(" @@")
        .ok_or_else(|| CliError::Apply(format!("invalid hunk header: {text}")))?;
    let range_spec = rest.get(..end).unwrap_or_default();
    let mut parts = range_spec.split_whitespace();
    let old_part = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| CliError::Apply(format!("invalid old range in hunk header: {text}")))?;
    let new_part = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .ok_or_else(|| CliError::Apply(format!("invalid new range in hunk header: {text}")))?;
    if parts.next().is_some() {
        return Err(CliError::Apply(format!(
            "unexpected tokens in hunk header: {text}"
        )));
    }
    let (old_start, old_count) = parse_range(old_part, text)?;
    let (new_start, new_count) = parse_range(new_part, text)?;
    Ok((old_start, old_count, new_start, new_count))
}

fn parse_range(spec: &str, header: &str) -> Result<(usize, usize), CliError> {
    match spec.split_once(',') {
        Some((start_s, count_s)) => {
            let start = start_s.parse::<usize>().map_err(|_| {
                CliError::Apply(format!("invalid range start in hunk header: {header}"))
            })?;
            let count = count_s.parse::<usize>().map_err(|_| {
                CliError::Apply(format!("invalid range count in hunk header: {header}"))
            })?;
            Ok((start, count))
        }
        None => {
            let start = spec.parse::<usize>().map_err(|_| {
                CliError::Apply(format!("invalid range start in hunk header: {header}"))
            })?;
            Ok((start, 1))
        }
    }
}

fn split_raw_lines(input: &[u8]) -> Vec<&[u8]> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, &b) in input.iter().enumerate() {
        if b == b'\n' {
            let end = i.saturating_add(1);
            if let Some(slice) = input.get(start..end) {
                out.push(slice);
            }
            start = end;
        }
    }
    if start < input.len() {
        if let Some(slice) = input.get(start..) {
            out.push(slice);
        }
    }
    out
}

fn strip_lf(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

fn strip_cr_lf(line: &[u8]) -> &[u8] {
    let line = strip_lf(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

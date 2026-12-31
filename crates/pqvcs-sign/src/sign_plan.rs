//! Output planning, claim construction, partial-batch reporting, and shell
//! quoting helpers for `sign`.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::{Claims, VerifyOptions};
use pqvcs_kernel::clock::{Clock, SystemClock};

use crate::error::ToolError;
use crate::output::OutputMode;
use crate::regular_file::open_regular_file_with_symlink_flag;
use crate::sign::{BatchPlan, Plan, SignArgs, SIGNATURE_SUFFIX};

/// Pre-plan input inspection results: per-file sizes, symlink flags, and (for
/// single-file signing) an already-opened descriptor so the input is opened
/// and stat'd only once.
pub(crate) struct InspectedInputs {
    pub(crate) sizes: Vec<u64>,
    pub(crate) is_symlink: Vec<bool>,
    pub(crate) single_file: Option<File>,
}

/// Validates that every input is a regular file (following symlinks) and
/// collects sizes and symlink flags before planning. For a single input, opens
/// the file non-blockingly once and reuses its handle during signing.
pub(crate) fn inspect_sign_inputs(files: &[PathBuf]) -> Result<InspectedInputs, ToolError> {
    let mut sizes: Vec<u64> = Vec::with_capacity(files.len());
    let mut is_symlink: Vec<bool> = Vec::with_capacity(files.len());
    let mut single_file: Option<File> = None;

    if let [input] = files {
        match open_regular_file_with_symlink_flag(input) {
            Ok((file, meta, sym)) => {
                sizes.push(meta.len());
                is_symlink.push(sym);
                single_file = Some(file);
            }
            Err(ToolError::Io { source, .. })
                if source.kind() == io::ErrorKind::PermissionDenied =>
            {
                let (len, sym) = stat_regular_input(input)?;
                sizes.push(len);
                is_symlink.push(sym);
            }
            Err(err) => return Err(err),
        }
    } else {
        for input in files {
            let (len, sym) = stat_regular_input(input)?;
            sizes.push(len);
            is_symlink.push(sym);
        }
    }

    Ok(InspectedInputs {
        sizes,
        is_symlink,
        single_file,
    })
}

fn stat_regular_input(input: &Path) -> Result<(u64, bool), ToolError> {
    let symlink_meta = fs::symlink_metadata(input).map_err(|source| io_error(input, source))?;
    let sym = symlink_meta.file_type().is_symlink();
    let meta = if sym {
        fs::metadata(input).map_err(|source| io_error(input, source))?
    } else {
        symlink_meta
    };
    if !meta.is_file() {
        return Err(ToolError::NotRegularFile(input.to_path_buf()));
    }
    Ok((meta.len(), sym))
}

/// Reports a failed batch sign operation as either a structured JSON error or
/// a human-readable stderr summary listing signed, uncertain, and unsigned files.
pub(crate) fn report_batch_failure(
    mode: OutputMode,
    failed: &Path,
    err: ToolError,
    signed: &[&Path],
    uncertain: &[&Path],
    not_signed: &[&Path],
) -> ToolError {
    if mode.is_json() {
        return ToolError::BatchSign {
            failed: failed.to_path_buf(),
            source: Box::new(err),
            signed: signed.iter().map(|p| p.to_path_buf()).collect(),
            uncertain: uncertain.iter().map(|p| p.to_path_buf()).collect(),
            not_signed: not_signed.iter().map(|p| p.to_path_buf()).collect(),
        };
    }
    errln!(
        "{} could not sign {}",
        mode.stderr_style().err("pqvcs-sign:"),
        failed.display()
    );
    report_partial(signed, uncertain, not_signed);
    err
}

/// Lists the signed, uncertain and unsigned inputs on standard error
/// (Requirement 8.8). An uncertain input's signature file exists but cannot
/// be reported as either durably signed or safely unpublished.
pub(crate) fn report_partial(signed: &[&Path], uncertain: &[&Path], not_signed: &[&Path]) {
    let mut text = String::from("signed:");
    if signed.is_empty() {
        text.push_str(" none");
    }
    for p in signed {
        text.push_str(&format!("\n  {}", p.display()));
    }
    if !uncertain.is_empty() {
        text.push_str("\npublished but durability uncertain:");
        for p in uncertain {
            text.push_str(&format!("\n  {}", p.display()));
        }
    }
    text.push_str("\nnot signed:");
    for p in not_signed {
        text.push_str(&format!("\n  {}", p.display()));
    }
    errln!("{text}");
}

/// Computes every output path and checks them before anything is written
/// (Requirement 8.4).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn plan<'a>(
    args: &'a SignArgs,
    input_sizes: &[u64],
) -> Result<Vec<BatchPlan<'a>>, ToolError> {
    plan_with_symlinks(args, input_sizes, &[])
}

/// Computes every output path and checks them before anything is written
/// (Requirement 8.4), reusing caller-supplied `input_is_symlink` flags when
/// present to avoid redundant `symlink_metadata` / `readlink` syscalls.
pub(crate) fn plan_with_symlinks<'a>(
    args: &'a SignArgs,
    input_sizes: &[u64],
    input_is_symlink: &[bool],
) -> Result<Vec<BatchPlan<'a>>, ToolError> {
    let suffix = if args.bundle {
        crate::bundle::BUNDLE_SUFFIX
    } else {
        SIGNATURE_SUFFIX
    };

    // Fast path: single non-symlink input without `--out-dir`.
    // Because `input` is not a symlink and `out` is in the same parent
    // directory with a strictly longer name (`<file_name><suffix>`), `out`
    // cannot collide with `input`, and there are no other outputs to collide
    // with or directories to deduplicate.
    if args.out_dir.is_none()
        && let [input] = args.files.as_slice()
    {
        let is_symlink = input_is_symlink.first().copied().unwrap_or_else(|| {
            fs::symlink_metadata(input)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
        });
        if !is_symlink {
            let file_name = input
                .file_name()
                .ok_or_else(|| ToolError::NotRegularFile(input.clone()))?;
            let mut out_name = OsString::from(file_name);
            out_name.push(suffix);
            let (dir, out) = match input.parent() {
                Some(p) if !p.as_os_str().is_empty() => (p.to_path_buf(), p.join(&out_name)),
                _ => (PathBuf::from("."), PathBuf::from(&out_name)),
            };
            if !args.force && fs::symlink_metadata(&out).is_ok() {
                return Err(ToolError::OutputExists(out));
            }
            let name = match &args.name {
                Some(n) => n.as_bytes().to_vec(),
                None => name_bytes(file_name),
            };
            let canonical_dir = dir.clone();
            return Ok(vec![BatchPlan {
                plan: Plan {
                    input,
                    name,
                    dir,
                    out,
                },
                canonical_dir,
                size: input_sizes.first().copied().unwrap_or(0),
            }]);
        }
    }

    let mut plans = Vec::with_capacity(args.files.len());
    // Canonical forms, so `a` and `./a` are seen as one path.
    let mut seen_outputs: HashSet<PathBuf> = HashSet::with_capacity(args.files.len());
    let mut inputs: HashSet<PathBuf> = HashSet::with_capacity(args.files.len());
    let mut canonical_dirs: HashMap<PathBuf, PathBuf> = HashMap::new();
    for (idx, input) in args.files.iter().enumerate() {
        let is_symlink = input_is_symlink.get(idx).copied().unwrap_or_else(|| {
            fs::symlink_metadata(input)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
        });
        let canonical_input = if is_symlink {
            fs::canonicalize(input).map_err(|source| io_error(input, source))?
        } else {
            let file_name = input
                .file_name()
                .ok_or_else(|| ToolError::NotRegularFile(input.clone()))?;
            let parent = match input.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let canonical_parent = if let Some(cached) = canonical_dirs.get(parent) {
                cached.clone()
            } else {
                let canonical =
                    fs::canonicalize(parent).map_err(|source| io_error(input, source))?;
                canonical_dirs.insert(parent.to_path_buf(), canonical.clone());
                canonical
            };
            canonical_parent.join(file_name)
        };
        inputs.insert(canonical_input);
    }
    let canonical_out_dir = match &args.out_dir {
        Some(d) if !args.files.is_empty() => {
            Some(fs::canonicalize(d).map_err(|source| io_error(d, source))?)
        }
        _ => None,
    };
    for (idx, input) in args.files.iter().enumerate() {
        let file_name = input
            .file_name()
            .ok_or_else(|| ToolError::NotRegularFile(input.clone()))?;
        let mut out_name = OsString::from(file_name);
        out_name.push(suffix);
        let (dir, out) = match (&args.out_dir, input.parent()) {
            (Some(d), _) => (d.clone(), d.join(&out_name)),
            (None, Some(p)) if !p.as_os_str().is_empty() => (p.to_path_buf(), p.join(&out_name)),
            (None, _) => (PathBuf::from("."), PathBuf::from(&out_name)),
        };
        // shortcut: on case-insensitive filesystems `A` and `a` aren't seen
        // as colliding here; the no-replace move still refuses the second.
        let canonical_dir = if let Some(out_dir) = &canonical_out_dir {
            out_dir.clone()
        } else if let Some(cached) = canonical_dirs.get(&dir) {
            cached.clone()
        } else {
            let canonical = fs::canonicalize(&dir).map_err(|source| io_error(&dir, source))?;
            canonical_dirs.insert(dir.clone(), canonical.clone());
            canonical
        };
        let canonical_out = canonical_dir.join(&out_name);
        if inputs.contains(&canonical_out) || !seen_outputs.insert(canonical_out) {
            return Err(ToolError::OutputCollision(out));
        }
        let name = match &args.name {
            Some(n) => n.as_bytes().to_vec(),
            None => name_bytes(file_name),
        };
        plans.push(BatchPlan {
            plan: Plan {
                input,
                name,
                dir,
                out,
            },
            canonical_dir,
            size: input_sizes.get(idx).copied().unwrap_or(0),
        });
    }
    if !args.force
        && let Some(bp) = plans
            .iter()
            .find(|bp| fs::symlink_metadata(&bp.plan.out).is_ok())
    {
        return Err(ToolError::OutputExists(bp.plan.out.clone()));
    }
    Ok(plans)
}

/// A file name's bytes, as the artifact name claim and as `verify` expects it.
pub(crate) fn name_bytes(file_name: &OsStr) -> Vec<u8> {
    file_name.as_encoded_bytes().to_vec()
}

pub(crate) fn build_claims(p: &Plan<'_>, args: &SignArgs) -> Claims {
    let mut claims = Claims::new(SystemClock.now()).with_name(p.name.clone());
    if let Some(v) = &args.repo {
        claims = claims.with_source_repository(v.as_bytes());
    }
    if let Some(v) = &args.revision {
        claims = claims.with_source_revision(v.as_bytes());
    }
    if let Some(v) = &args.tag {
        claims = claims.with_release_tag(v.as_bytes());
    }
    if let Some(v) = &args.run {
        claims = claims.with_ci_run(v.as_bytes());
    }
    claims
}

pub(crate) fn verify_options<'a>(
    p: &'a Plan<'a>,
    args: &'a SignArgs,
    pins: &'a [pqvcs_kernel::crypto::KeyId],
) -> VerifyOptions<'a> {
    fn non_empty(v: &Option<String>) -> Option<&[u8]> {
        v.as_deref().map(str::as_bytes).filter(|b| !b.is_empty())
    }
    VerifyOptions {
        pins,
        profile: None,
        digest_pin: None,
        expected_name: &p.name,
        expected_repo: non_empty(&args.repo),
        expected_revision: non_empty(&args.revision),
        expected_tag: non_empty(&args.tag),
        expected_run: non_empty(&args.run),
    }
}

pub(crate) fn io_error(path: &Path, source: io::Error) -> ToolError {
    ToolError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Quotes `s` for a POSIX shell: unchanged if it has only safe characters,
/// otherwise in single quotes with each `'` written as `'\''`.
pub(crate) fn shell_quote(s: &str) -> String {
    let safe = !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
                )
        });
    if safe {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::shell_quote;

    #[test]
    fn shell_quoting() {
        assert_eq!(shell_quote("v1.0"), "v1.0");
        assert_eq!(
            shell_quote("dist/app-1.0.tar.gz.pqsig"),
            "dist/app-1.0.tar.gz.pqsig"
        );
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("$(rm -rf /)"), "'$(rm -rf /)'");
    }
}

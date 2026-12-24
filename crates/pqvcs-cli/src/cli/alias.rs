//! Leading global-flag scanning and CLI command alias expansion.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::commands::RunContext;
use crate::prefs::{self, LayeredPreferences};
use crate::repo::Repo;
use crate::CliError;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct AliasScan {
    pub(super) candidate_idx: usize,
    pub(super) change_dir: Vec<PathBuf>,
    pub(super) repository: Option<PathBuf>,
}

pub(super) fn scan_leading_for_alias(raw_args: &[OsString]) -> Option<AliasScan> {
    let mut change_dir: Vec<PathBuf> = Vec::new();
    let mut repository: Option<PathBuf> = None;
    let mut idx: usize = 1;

    while let Some(arg) = raw_args.get(idx) {
        let text = arg.to_str()?;
        if text == "--" || text == "-h" || text == "--help" || text == "-V" || text == "--version" {
            return None;
        }
        if text == "-C" {
            if let Some(dir) = raw_args.get(idx.saturating_add(1)) {
                change_dir.push(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return None;
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if !rest.is_empty() {
                change_dir.push(PathBuf::from(rest));
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text == "-R" || text == "--repository" {
            if let Some(dir) = raw_args.get(idx.saturating_add(1)) {
                repository = Some(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return None;
        }
        if let Some(rest) = text.strip_prefix("--repository=") {
            repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-R") {
            if !rest.is_empty() {
                repository = Some(PathBuf::from(rest));
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text == "--no-pager"
            || text == "-q"
            || text == "--quiet"
            || text == "-v"
            || text == "--verbose"
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" || text == "--time" || text == "--lock-timeout" {
            if let Some(next) = raw_args.get(idx.saturating_add(1)) {
                if !next.as_encoded_bytes().starts_with(b"-") {
                    idx = idx.saturating_add(2);
                    continue;
                }
            }
            return None;
        }
        if text.starts_with("--color=")
            || text.starts_with("--time=")
            || text.starts_with("--lock-timeout=")
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        return Some(AliasScan {
            candidate_idx: idx,
            change_dir,
            repository,
        });
    }

    None
}

pub(super) fn expand_cli_aliases_from(
    caller_cwd: Option<&Path>,
    raw_args: Vec<OsString>,
) -> Result<Vec<OsString>, CliError> {
    let Some(scan) = scan_leading_for_alias(&raw_args) else {
        return Ok(raw_args);
    };
    let idx = scan.candidate_idx;
    let Some(text) = raw_args.get(idx).and_then(|arg| arg.to_str()) else {
        return Ok(raw_args);
    };
    // Found candidate subcommand token at `idx`.
    if prefs::is_builtin_command(text) {
        return Ok(raw_args);
    }
    let repo_dir = if !scan.change_dir.is_empty() && scan.repository.is_some() {
        // Let clap report the conflict between -C and -R.
        return Ok(raw_args);
    } else {
        let resolved = match caller_cwd {
            Some(cwd) => {
                RunContext::resolve_from(cwd, &scan.change_dir, scan.repository.as_deref())
            }
            None => RunContext::resolve(&scan.change_dir, scan.repository.as_deref()),
        };
        match resolved {
            Ok(ctx) => Repo::discover_dir(ctx.repo_dir()).ok().flatten(),
            Err(_) => None,
        }
    };
    let layered = LayeredPreferences::load(repo_dir.as_deref())?;
    let aliases = layered.command_aliases();
    let Some(expanded) = prefs::expand_command_alias(text, &aliases)? else {
        return Ok(raw_args);
    };

    let mut out = Vec::with_capacity(
        raw_args
            .len()
            .saturating_sub(1)
            .saturating_add(expanded.len()),
    );
    if let Some(head) = raw_args.get(..idx) {
        out.extend_from_slice(head);
    }
    out.extend(expanded.into_iter().map(OsString::from));
    if let Some(tail) = raw_args.get(idx.saturating_add(1)..) {
        out.extend_from_slice(tail);
    }
    Ok(out)
}

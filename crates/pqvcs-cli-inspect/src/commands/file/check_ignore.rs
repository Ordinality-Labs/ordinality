//! `ord file check-ignore <PATH>... [--verbose] [--json]`: strictly read-only
//! ignore-rule provenance inspection under `LockMode::Read`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::repo::LockMode;
use pqvcs_cli_core::tree_path;
use pqvcs_cli_core::wc::ignore::IgnoreRuleMatch;
use pqvcs_cli_core::wc::tree::TreeCache;
use pqvcs_kernel::KernelError;

use super::super::integrate::load_change;
use super::super::RunContext;
use super::ignore_load::load_ignore_tracer_for_paths;
use super::{bytes_to_json_str, join_names};
use crate::json;

/// Arguments of `ord file check-ignore`.
///
/// Uses global `-v` / `--verbose` for rule provenance details and global
/// `--json` for structured output.
#[derive(Debug)]
pub struct FileCheckIgnoreArgs {
    /// Repository paths to check against active ignore rules.
    pub paths: Vec<PathBuf>,
}

struct CheckIgnoreEntry {
    path: Vec<u8>,
    tracked: bool,
    ignored: bool,
    rule: Option<IgnoreRuleMatch>,
}

/// Checks ignore rules and tracking status for each path strictly read-only.
pub fn check_ignore(args: &FileCheckIgnoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let folding = repo.config().name_folding();

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "file check-ignore needs the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let wc = repo.workspace_working_copy(&view)?;
    let current = load_change(repo.store(), wc)?;
    let mut tree_cache = TreeCache::new(repo.store());

    let mut normalized: Vec<(Vec<Vec<u8>>, Vec<u8>, bool)> = Vec::with_capacity(args.paths.len());
    for raw in &args.paths {
        let trailing_slash = has_trailing_slash(raw);
        let names = tree_path::repo_names(repo.root(), ctx.work_dir(), raw, folding)?;
        let rel = join_names(&names);
        let is_dir = trailing_slash || is_dir_on_disk(repo.root(), &rel);
        normalized.push((names, rel, is_dir));
    }

    let rel_paths: Vec<Vec<u8>> = normalized.iter().map(|(_, rel, _)| rel.clone()).collect();
    let tracer = load_ignore_tracer_for_paths(&repo, &rel_paths)?;

    let mut results = Vec::with_capacity(normalized.len());
    for (names, rel, is_dir) in normalized {
        let tracked = if names.is_empty() {
            false
        } else {
            tree_path::lookup_cached(&mut tree_cache, &current.tree, &names, folding)?.is_some()
        };
        let rule = tracer.check_path(&rel, is_dir);
        let ignored = rule.as_ref().is_some_and(|m| m.ignored);
        results.push(CheckIgnoreEntry {
            path: rel,
            tracked,
            ignored,
            rule,
        });
    }

    if ctx.is_json() {
        return json::print_success_stream(ctx, "file check-ignore", |w| {
            w.object(|data| {
                data.field_array("paths", |arr| {
                    for item in &results {
                        arr.object(|entry| {
                            entry.field_str("path", &bytes_to_json_str(&item.path));
                            entry.field_bool("ignored", item.ignored);
                            entry.field_bool("tracked", item.tracked);
                            if let Some(rule) = &item.rule {
                                entry.field_object("rule", |r| {
                                    r.field_str("source", &rule.source.display_path());
                                    r.field_u64("line", u64::try_from(rule.line).unwrap_or(0));
                                    r.field_str("pattern", &rule.pattern);
                                    r.field_bool("negated", rule.negated);
                                    r.field_str(
                                        "matched_path",
                                        &bytes_to_json_str(&rule.matched_path),
                                    );
                                });
                            } else {
                                entry.field_null("rule");
                            }
                        });
                    }
                });
            });
        });
    }

    let verbose = ctx.presentation().is_verbose();
    let mut out = String::new();
    for item in &results {
        let path_disp = escape(&item.path);
        let status_tag = if item.tracked { "tracked" } else { "untracked" };
        if verbose {
            match &item.rule {
                Some(rule) => {
                    let _ = writeln!(
                        out,
                        "{}:{}:{}\t{} [{}]",
                        rule.source.display_path(),
                        rule.line,
                        rule.pattern,
                        path_disp,
                        status_tag,
                    );
                }
                None => {
                    let _ = writeln!(out, "::\t{} [{}]", path_disp, status_tag);
                }
            }
        } else if item.ignored {
            if item.tracked {
                let _ = writeln!(out, "{} [tracked]", path_disp);
            } else {
                let _ = writeln!(out, "{}", path_disp);
            }
        }
    }
    ctx.print_human(&out)
}

fn has_trailing_slash(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.ends_with(b"/") || (cfg!(windows) && bytes.ends_with(b"\\"))
}

fn is_dir_on_disk(root: &Path, rel: &[u8]) -> bool {
    let Ok(rel_str) = std::str::from_utf8(rel) else {
        return false;
    };
    fs::symlink_metadata(root.join(rel_str)).is_ok_and(|m| m.is_dir())
}

impl clap::Args for FileCheckIgnoreArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .required(true)
                .num_args(1..)
                .value_name("PATH")
                .help("Repository paths to check against active ignore rules"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FileCheckIgnoreArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

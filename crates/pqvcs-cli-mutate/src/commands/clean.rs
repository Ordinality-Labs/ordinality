//! `ord clean [--dry-run] [--force] [--ignored] [--too-large] [PATH...]`:
//! preview and safely remove ignored and/or oversized untracked artifacts
//! without ever deleting tracked files, `.ord/`, `.git/`, or `WcState`
//! unmaterialized/pending paths.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::{
    classify_metadata, classify_metadata_at, load_view, remove_dir_tree_no_follow,
    remove_non_dir_no_follow, FsEntryKind,
};
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::tree_path;
use pqvcs_cli_core::wc::ignore::{git_excludes, ExcludeSource, IgnoreRules};
use pqvcs_cli_core::wc::portable::{is_any_repository_alias, NameFolding};
use pqvcs_cli_core::wc::state::{FlatEntries, WcState};
use pqvcs_cli_core::wc::tree::{EmptyDirs, TreeCache};
use pqvcs_cli_core::wc::MAX_EXCLUDE_FILE_BYTES;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::KernelError;

use super::integrate::load_change;
use super::RunContext;
use crate::display::escape;
use crate::json;
use crate::term::{format_bytes, Style};

/// Arguments of `ord clean`.
#[derive(Debug)]
pub struct CleanArgs {
    /// Preview candidate paths without deleting anything (default when `--force` is omitted).
    pub dry_run: bool,
    /// Actually delete matching untracked files and directories from disk.
    pub force: bool,
    /// Clean ignored untracked files and directories.
    pub ignored: bool,
    /// Clean untracked files larger than `max_new_file_size`.
    pub too_large: bool,
    /// Optional path prefixes to restrict cleaning.
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanReason {
    Ignored,
    TooLarge,
}

impl CleanReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ignored => "ignored",
            Self::TooLarge => "too_large",
        }
    }
}

#[derive(Debug, Clone)]
struct CleanCandidate {
    rel_path: Vec<u8>,
    disk_path: PathBuf,
    is_dir: bool,
    reason: CleanReason,
    bytes: u64,
}

struct ProtectedPaths {
    exact: BTreeSet<Vec<u8>>,
    folded: BTreeSet<Vec<u8>>,
    folding: NameFolding,
}

impl ProtectedPaths {
    fn new(folding: NameFolding) -> Self {
        Self {
            exact: BTreeSet::new(),
            folded: BTreeSet::new(),
            folding,
        }
    }

    fn insert(&mut self, path: Vec<u8>) {
        if self.folding.any() {
            self.folded.insert(self.folding.path_key(&path));
        }
        self.exact.insert(path);
    }

    fn contains(&self, path: &[u8]) -> bool {
        if self.exact.contains(path) {
            return true;
        }
        self.folding.any() && self.folded.contains(&self.folding.path_key(path))
    }

    fn any_under(&self, dir: &[u8]) -> bool {
        if any_prefix_in_set(&self.exact, dir) {
            return true;
        }
        if self.folding.any() {
            let key = self.folding.path_key(dir);
            return any_prefix_in_set(&self.folded, &key);
        }
        false
    }
}

/// Previews or deletes ignored and oversized untracked artifacts in the working copy.
pub fn clean(args: &CleanArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let dry_run = args.dry_run || !args.force;
    if !dry_run && ctx.in_agent_run() {
        return Err(CliError::AgentCleanForce);
    }
    let (include_ignored, include_too_large) = if !args.ignored && !args.too_large {
        (true, true)
    } else {
        (args.ignored, args.too_large)
    };

    let lock = if dry_run {
        LockMode::Read
    } else {
        LockMode::Write
    };
    let repo = ctx.open_repo(lock)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    super::undo::refuse_git_in_progress(&repo, false)?;
    let idx = if dry_run {
        let idx = super::open_index_read_only(&repo)?;
        if !ctx.is_json() {
            super::undo::warn_dry_run_preflight(&repo, &idx, "clean", ctx)?;
        }
        idx
    } else {
        let mut idx = super::open_index_write(&repo)?;
        let key_store = ctx.key_store()?;
        let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
        let _bridge = super::prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?;
        idx
    };
    let folding = repo.config().name_folding();

    let filters: Vec<Vec<u8>> = args
        .paths
        .iter()
        .map(|p| {
            Ok(join_names(&tree_path::repo_names(
                repo.root(),
                ctx.work_dir(),
                p,
                folding,
            )?))
        })
        .collect::<Result<_, CliError>>()?;

    let git_rules = pqvcs_cli_git::git_wc_rules_read_only(&repo)?;
    let protected =
        load_protected_paths(&repo, &idx, &filters, folding, git_rules.sparse.is_empty())?;
    let ignore_case = git_rules.ignore_case || repo.config().case_insensitive;
    let mut rules = IgnoreRules::with_ignore_case(ignore_case);
    let excludes = git_rules
        .excludes
        .or_else(|| git_excludes(repo.root(), repo.dir()))
        .unwrap_or_default();
    for (source, path) in excludes {
        let read = match source {
            ExcludeSource::ExcludesFile => {
                read_bounded_following_symlinks(&path, MAX_EXCLUDE_FILE_BYTES)
            }
            ExcludeSource::InfoExclude => read_bounded(&path, MAX_EXCLUDE_FILE_BYTES),
        };
        if let Ok(BoundedFile::Bytes(bytes)) = read {
            rules.add_exclude_file(source, &bytes);
        }
    }

    let mut walker = CleanWalker {
        rules,
        protected,
        filters,
        folding,
        max_new: repo.config().max_new_file_size,
        dry_run,
        include_ignored,
        include_too_large,
        candidates: Vec::new(),
        ignored_dir_cache: HashMap::new(),
        #[cfg(test)]
        ignored_dir_read_counts: HashMap::new(),
        #[cfg(test)]
        symlink_metadata_paths: Vec::new(),
        #[cfg(test)]
        inspect_file_metadata_calls: 0,
        #[cfg(test)]
        force_file_type_error: false,
    };
    walker.walk_dir(repo.root(), b"", false)?;
    walker
        .candidates
        .sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    if !dry_run {
        for cand in &mut walker.candidates {
            if cand.is_dir {
                cand.bytes = remove_dir_tree_no_follow(&cand.disk_path)?;
            } else {
                remove_non_dir_no_follow(&cand.disk_path)?;
            }
        }
    }

    emit_clean_output(ctx, dry_run, &walker.candidates)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IgnoredDirInspection {
    /// No nested repository markers or unreadable directories were found.
    /// `bytes` is the summed regular-file size in dry-run mode, or `0` in `--force` mode.
    Clean { bytes: u64 },
    /// A nested repository marker or unreadable directory was encountered; fail closed.
    Blocked,
}

struct WalkEntry {
    name: Vec<u8>,
    path: PathBuf,
    file_type: Option<fs::FileType>,
}

struct CleanWalker {
    rules: IgnoreRules,
    protected: ProtectedPaths,
    filters: Vec<Vec<u8>>,
    folding: NameFolding,
    max_new: u64,
    dry_run: bool,
    include_ignored: bool,
    include_too_large: bool,
    candidates: Vec<CleanCandidate>,
    ignored_dir_cache: HashMap<PathBuf, IgnoredDirInspection>,
    #[cfg(test)]
    ignored_dir_read_counts: HashMap<PathBuf, usize>,
    #[cfg(test)]
    symlink_metadata_paths: Vec<PathBuf>,
    #[cfg(test)]
    inspect_file_metadata_calls: usize,
    #[cfg(test)]
    force_file_type_error: bool,
}

impl CleanWalker {
    fn walk_dir(&mut self, abs: &Path, rel: &[u8], ignored: bool) -> Result<(), CliError> {
        let entries = match fs::read_dir(abs) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(CliError::io(abs, e)),
        };

        let mut dir_entries: Vec<WalkEntry> = Vec::new();
        let mut has_gitignore = false;
        let mut is_nested_repo = false;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| CliError::io(abs, e))?;
            let name_os = entry.file_name();
            if !rel.is_empty() && is_any_repository_alias(name_os.as_encoded_bytes()) {
                is_nested_repo = true;
            }
            let Some(name_str) = name_os.to_str() else {
                continue;
            };
            let name = name_str.as_bytes();
            if name.eq_ignore_ascii_case(b".gitignore") {
                has_gitignore = true;
            }
            #[cfg(test)]
            let file_type = if self.force_file_type_error {
                None
            } else {
                entry.file_type().ok()
            };
            #[cfg(not(test))]
            let file_type = entry.file_type().ok();
            dir_entries.push(WalkEntry {
                name: name.to_vec(),
                path: entry.path(),
                file_type,
            });
        }
        if is_nested_repo {
            return Ok(());
        }

        let mut pushed_scope = false;
        if !ignored && has_gitignore {
            let gi_path = abs.join(".gitignore");
            match read_bounded(&gi_path, MAX_EXCLUDE_FILE_BYTES) {
                Ok(BoundedFile::Bytes(contents)) => {
                    if rel.is_empty() {
                        self.rules.add_file(b"", &contents);
                    } else {
                        pushed_scope = self.rules.push_scope(rel, &contents);
                    }
                }
                Ok(BoundedFile::NotFound | BoundedFile::NotRegular) => {}
                Ok(BoundedFile::TooLarge) | Err(_) => {
                    // Fail closed: skip this directory to avoid memory
                    // exhaustion or silently dropping negation rules.
                    return Ok(());
                }
            }
        }

        dir_entries.sort_by(|a, b| a.name.cmp(&b.name));

        let mut result = Ok(());
        for entry in dir_entries {
            let WalkEntry {
                name,
                path: child_abs,
                file_type,
            } = entry;
            if is_any_repository_alias(&name) || (rel.is_empty() && name.starts_with(b".ord-init-"))
            {
                continue;
            }
            let child_rel = join_rel(rel, &name);
            let filter_state = self.filter_state(&child_rel);
            if filter_state == FilterState::Outside {
                continue;
            }

            let is_known_non_dir = file_type.is_some_and(|ft| ft.is_symlink() || !ft.is_dir());
            if is_known_non_dir
                && (filter_state != FilterState::InScope || self.protected.contains(&child_rel))
            {
                continue;
            }

            #[cfg(test)]
            self.symlink_metadata_paths.push(child_abs.clone());
            let meta = match fs::symlink_metadata(&child_abs) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    result = Err(CliError::io(&child_abs, e));
                    break;
                }
            };
            let kind = classify_metadata_at(&child_abs, &meta);
            match kind {
                FsEntryKind::RealDir => {
                    let is_ignored_dir = ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(&child_rel, &name, true);
                    if is_ignored_dir
                        && self.include_ignored
                        && filter_state == FilterState::InScope
                        && !self.protected.any_under(&child_rel)
                        && let IgnoredDirInspection::Clean { bytes } =
                            self.inspect_ignored_dir(&child_abs)
                    {
                        self.candidates.push(CleanCandidate {
                            rel_path: child_rel,
                            disk_path: child_abs,
                            is_dir: true,
                            reason: CleanReason::Ignored,
                            bytes,
                        });
                        continue;
                    }
                    if let Err(e) = self.walk_dir(&child_abs, &child_rel, is_ignored_dir) {
                        result = Err(e);
                        break;
                    }
                }
                FsEntryKind::RealFile | FsEntryKind::Symlink => {
                    if filter_state != FilterState::InScope || self.protected.contains(&child_rel) {
                        continue;
                    }
                    let is_ignored_file = ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(&child_rel, &name, false);
                    if is_ignored_file {
                        if self.include_ignored {
                            self.candidates.push(CleanCandidate {
                                rel_path: child_rel,
                                disk_path: child_abs,
                                is_dir: false,
                                reason: CleanReason::Ignored,
                                bytes: meta.len(),
                            });
                        }
                    } else if kind == FsEntryKind::RealFile
                        && self.include_too_large
                        && self.max_new != 0
                        && meta.len() > self.max_new
                    {
                        self.candidates.push(CleanCandidate {
                            rel_path: child_rel,
                            disk_path: child_abs,
                            is_dir: false,
                            reason: CleanReason::TooLarge,
                            bytes: meta.len(),
                        });
                    }
                }
                FsEntryKind::ReparsePoint | FsEntryKind::Other => {}
            }
        }

        if pushed_scope {
            self.rules.pop_scope();
        }
        result
    }

    fn filter_state(&self, path: &[u8]) -> FilterState {
        if self.filters.is_empty() || self.filters.iter().any(|f| f.is_empty()) {
            return FilterState::InScope;
        }
        let mut ancestor = false;
        for filter in &self.filters {
            if tree_path::path_matches_prefix(path, filter, self.folding) {
                return FilterState::InScope;
            }
            if tree_path::path_matches_prefix(filter, path, self.folding) {
                ancestor = true;
            }
        }
        if ancestor {
            FilterState::AncestorOnly
        } else {
            FilterState::Outside
        }
    }

    fn inspect_ignored_dir(&mut self, dir: &Path) -> IgnoredDirInspection {
        if let Some(&cached) = self.ignored_dir_cache.get(dir) {
            return cached;
        }
        #[cfg(test)]
        {
            *self
                .ignored_dir_read_counts
                .entry(dir.to_path_buf())
                .or_insert(0) += 1;
        }
        let result = self.scan_ignored_dir(dir);
        self.ignored_dir_cache.insert(dir.to_path_buf(), result);
        result
    }

    fn scan_ignored_dir(&mut self, dir: &Path) -> IgnoredDirInspection {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return IgnoredDirInspection::Clean { bytes: 0 };
            }
            Err(_) => return IgnoredDirInspection::Blocked,
        };
        let mut total_bytes: u64 = 0;
        for entry_res in rd {
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return IgnoredDirInspection::Blocked,
            };
            if is_any_repository_alias(entry.file_name().as_encoded_bytes()) {
                return IgnoredDirInspection::Blocked;
            }
            let (kind, len) = match self.inspect_entry_kind_and_size(&entry) {
                Ok(Some(v)) => v,
                Ok(None) => continue,
                Err(()) => return IgnoredDirInspection::Blocked,
            };
            match kind {
                FsEntryKind::RealDir => match self.inspect_ignored_dir(&entry.path()) {
                    IgnoredDirInspection::Clean { bytes } if self.dry_run => {
                        total_bytes = total_bytes.saturating_add(bytes);
                    }
                    IgnoredDirInspection::Clean { .. } => {}
                    IgnoredDirInspection::Blocked => return IgnoredDirInspection::Blocked,
                },
                FsEntryKind::RealFile if self.dry_run => {
                    total_bytes = total_bytes.saturating_add(len);
                }
                _ => {}
            }
        }
        IgnoredDirInspection::Clean { bytes: total_bytes }
    }

    fn inspect_entry_kind_and_size(
        &mut self,
        entry: &fs::DirEntry,
    ) -> Result<Option<(FsEntryKind, u64)>, ()> {
        match entry.file_type() {
            Ok(ft) if ft.is_symlink() => return Ok(Some((FsEntryKind::Symlink, 0))),
            Ok(ft) if ft.is_dir() => {
                #[cfg(not(windows))]
                return Ok(Some((FsEntryKind::RealDir, 0)));
            }
            Ok(ft) if ft.is_file() => {
                if !self.dry_run {
                    return Ok(Some((FsEntryKind::RealFile, 0)));
                }
                #[cfg(test)]
                {
                    self.inspect_file_metadata_calls += 1;
                }
            }
            Ok(_) => return Ok(Some((FsEntryKind::Other, 0))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => {}
        }
        match entry.metadata() {
            Ok(meta) => {
                let kind = classify_metadata(&meta);
                let len = if self.dry_run && kind == FsEntryKind::RealFile {
                    meta.len()
                } else {
                    0
                };
                Ok(Some((kind, len)))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterState {
    Outside,
    AncestorOnly,
    InScope,
}

fn load_protected_paths(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    filters: &[Vec<u8>],
    folding: NameFolding,
    sparse_empty: bool,
) -> Result<ProtectedPaths, CliError> {
    let mut protected = ProtectedPaths::new(folding);
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "clean needs the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let wc = repo.workspace_working_copy(&view)?;
    let change = load_change(repo.store(), wc)?;

    let wc_state = WcState::load_scoped_optional(repo, filters, folding)?;
    if sparse_empty
        && let Some(ref state) = wc_state
        && state.can_derive_flat_entries(&change.tree)
    {
        for (path, _) in state.records.iter() {
            protected.insert(path.to_vec());
        }
    } else {
        let mut tree_cache = TreeCache::new(repo.store());
        let mut entries = FlatEntries::new();
        tree_cache.flatten_entries_scoped(
            &change.tree,
            filters,
            folding,
            &mut entries,
            None,
            EmptyDirs::Omit,
        )?;
        for path in entries.keys() {
            protected.insert(path.to_vec());
        }

        if let Some(wc_state) = wc_state {
            for (path, _) in wc_state.records.iter() {
                protected.insert(path.to_vec());
            }
        }
    }

    for path in pqvcs_cli_engine::commands::colocated_tracked_paths_read_only(repo)? {
        protected.insert(path);
    }
    Ok(protected)
}

fn any_prefix_in_set(set: &BTreeSet<Vec<u8>>, dir: &[u8]) -> bool {
    if set.contains(dir) {
        return true;
    }
    let mut prefix = Vec::with_capacity(dir.len().saturating_add(1));
    prefix.extend_from_slice(dir);
    prefix.push(b'/');
    set.range(prefix.clone()..)
        .next()
        .is_some_and(|first| first.starts_with(&prefix))
}

fn join_rel(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() {
        return name.to_vec();
    }
    let mut out = Vec::with_capacity(dir.len().saturating_add(1).saturating_add(name.len()));
    out.extend_from_slice(dir);
    out.push(b'/');
    out.extend_from_slice(name);
    out
}

fn join_names(names: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(name);
    }
    out
}

fn total_candidate_bytes(candidates: &[CleanCandidate]) -> u64 {
    candidates
        .iter()
        .fold(0u64, |acc, cand| acc.saturating_add(cand.bytes))
}

fn render_clean_human(dry_run: bool, candidates: &[CleanCandidate], style: Style) -> String {
    let mut out = String::new();
    if candidates.is_empty() {
        let _ = writeln!(out, "{}", style.dim("nothing to clean"));
        return out;
    }
    let verb = if dry_run {
        style.warning("would remove")
    } else {
        style.deleted("removed")
    };
    for cand in candidates {
        let escaped_path = escape(&cand.rel_path);
        let display_path = if cand.is_dir {
            format!("{escaped_path}/")
        } else {
            escaped_path
        };
        let meta = format!("({}) {}", cand.reason.as_str(), format_bytes(cand.bytes));
        let _ = writeln!(
            out,
            "{verb} {} {}",
            style.path(&display_path),
            style.dim(&meta),
        );
    }
    let total_bytes = total_candidate_bytes(candidates);
    let count = candidates.len();
    let noun = if count == 1 { "path" } else { "paths" };
    let summary_label = if dry_run {
        style.header("reclaimable:")
    } else {
        style.ok("reclaimed:")
    };
    let _ = writeln!(
        out,
        "{summary_label} {} ({count} {noun})",
        format_bytes(total_bytes),
    );
    if dry_run {
        let _ = writeln!(
            out,
            "{} re-run with --force to delete these paths",
            style.hint("hint:"),
        );
    }
    out
}

fn emit_clean_output(
    ctx: &RunContext,
    dry_run: bool,
    candidates: &[CleanCandidate],
) -> Result<(), CliError> {
    if ctx.is_json() {
        let total_bytes = total_candidate_bytes(candidates);
        return json::print_success_stream(ctx, "clean", |w| {
            w.object(|data| {
                data.field_bool("dry_run", dry_run);
                data.field_u64(
                    "removed",
                    if dry_run {
                        0
                    } else {
                        u64::try_from(candidates.len()).unwrap_or(0)
                    },
                );
                data.field_u64("total_bytes", total_bytes);
                data.field_array("paths", |arr| {
                    for cand in candidates {
                        arr.object(|item| {
                            let path_str = match std::str::from_utf8(&cand.rel_path) {
                                Ok(s) => s.to_owned(),
                                Err(_) => escape(&cand.rel_path),
                            };
                            item.field_str("path", &path_str);
                            item.field_str("kind", if cand.is_dir { "directory" } else { "file" });
                            item.field_str("reason", cand.reason.as_str());
                            item.field_u64("bytes", cand.bytes);
                        });
                    }
                });
            });
        });
    }

    let out = render_clean_human(dry_run, candidates, ctx.presentation().style());
    ctx.print_human(&out)
}

#[cfg(test)]
mod tests;

impl clap::Args for CleanArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview candidate paths without deleting anything (default when `--force` is omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help("Actually delete matching untracked files and directories from disk"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("ignored")
                .long("ignored")
                .help("Clean ignored untracked files and directories"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("too_large")
                .long("too-large")
                .help("Clean untracked files larger than `max_new_file_size`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Optional path prefixes to restrict cleaning"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for CleanArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            ignored: pqvcs_cli_runtime::cli_args::take_flag(matches, "ignored"),
            too_large: pqvcs_cli_runtime::cli_args::take_flag(matches, "too_large"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

//! `ord resolve [--list | --ours | --theirs | --base | --tool <command>] [--force] [P...]`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::Args;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Conflict, ConflictSide, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::conflict::{self, ConflictKind, Side};
use crate::wc::portable::fold_key;
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, EmptyDirs};

use super::save::{paths_for_repo, print_snapshot_warnings, write_stdout};

/// Environment variable naming the default external 3-way merge tool.
pub const MERGE_TOOL_ENV: &str = "ORD_MERGE_TOOL";

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Arguments of `ord resolve`.
#[derive(Debug, Args)]
pub struct ResolveArgs {
    /// List conflicted paths, their conflict kind, and the state of each side.
    #[arg(long, conflicts_with_all = ["ours", "theirs", "base", "tool"])]
    pub list: bool,
    /// Resolve conflicts by keeping the `current` side.
    #[arg(long, conflicts_with_all = ["theirs", "base", "tool"])]
    pub ours: bool,
    /// Resolve conflicts by taking the `other` side.
    #[arg(long, conflicts_with_all = ["ours", "base", "tool"])]
    pub theirs: bool,
    /// Resolve conflicts by taking the `base` side.
    #[arg(long, conflicts_with_all = ["ours", "theirs", "tool"])]
    pub base: bool,
    /// External 3-way merge tool command to run on text conflicts.
    #[arg(long, value_name = "COMMAND", conflicts_with_all = ["ours", "theirs", "base"])]
    pub tool: Option<String>,
    /// Allow resolve during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
    /// Paths to resolve or list (default: all conflicted paths).
    pub paths: Vec<PathBuf>,
}

/// Which built-in side selector the user chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SideSelector {
    Ours,
    Theirs,
    Base,
}

impl SideSelector {
    fn pick(self, conflict: &Conflict) -> &ConflictSide {
        match self {
            Self::Ours => &conflict.current,
            Self::Theirs => &conflict.other,
            Self::Base => &conflict.base,
        }
    }
}

/// How conflicts will be resolved in this invocation.
enum ResolveMode {
    Side(SideSelector),
    Tool(String),
}

/// A loaded conflict entry ready for listing or resolution.
struct LoadedConflict {
    path: Vec<u8>,
    conflict: Conflict,
    current: Side,
    base: Side,
    other: Side,
    kind: ConflictKind,
}

/// The current working-copy state loaded from the repository.
struct WorkingCopy {
    view: View,
    change: Change,
    flat: BTreeMap<Vec<u8>, Entry>,
}

/// The target tree and view prepared before recording the resolve operation.
struct PreparedResolve {
    from_tree: ObjectId,
    to_tree: ObjectId,
    resolved_rev: ObjectId,
    next_view: View,
    resolved_paths: Vec<Vec<u8>>,
}

/// Lists or resolves conflicts in the working copy.
pub fn resolve(args: &ResolveArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    if !args.list {
        super::undo::refuse_git_in_progress(&repo, args.force)?;
    }
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let requested_paths = paths_for_repo(&repo, &cwd, &args.paths)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    if args.list {
        let result = (|| -> Result<(), CliError> {
            let wc = load_working_copy(&repo, &idx)?;
            let conflicts = collect_conflicts(&repo, &wc.flat)?;
            let selected = select_list_conflicts(
                &conflicts,
                &requested_paths,
                repo.config().case_insensitive,
            )?;
            let text = render_list(&selected);
            write_stdout(&text)?;
            super::finish(&repo, &mut idx, &signer)
        })();
        return result.map_err(|err| after_snapshot(report.op.as_ref(), err));
    }

    let prepared = (|| -> Result<Option<PreparedResolve>, CliError> {
        let wc = load_working_copy(&repo, &idx)?;
        let conflicts = collect_conflicts(&repo, &wc.flat)?;
        let targets =
            select_target_conflicts(&conflicts, &requested_paths, repo.config().case_insensitive)?;
        if targets.is_empty() {
            return Ok(None);
        }

        let mode = choose_mode(args)?;
        if matches!(mode, ResolveMode::Tool(_)) {
            for item in &targets {
                if item.kind != ConflictKind::Text {
                    return Err(CliError::MergeToolUnsupportedKind {
                        path: escape(&item.path),
                        kind: item.kind.name(),
                    });
                }
            }
        }

        let mut target_flat = wc.flat;
        let mut resolved_paths = Vec::with_capacity(targets.len());
        match &mode {
            ResolveMode::Side(selector) => {
                for item in &targets {
                    apply_conflict_side(
                        &mut target_flat,
                        &item.path,
                        selector.pick(&item.conflict),
                    );
                    resolved_paths.push(item.path.clone());
                }
            }
            ResolveMode::Tool(command) => {
                for item in &targets {
                    let entry = run_merge_tool(&repo, command, item)?;
                    target_flat.insert(item.path.clone(), entry);
                    resolved_paths.push(item.path.clone());
                }
            }
        }

        let target_tree = build_tree(repo.store(), &target_flat)?;
        let resolved_change = Change {
            id: wc.change.id,
            parents: wc.change.parents.clone(),
            predecessors: vec![wc.view.working_copy.clone()],
            tree: target_tree.clone(),
            description: wc.change.description.clone(),
            time: SystemClock.now(),
        };
        let resolved_rev = repo.store().put(&resolved_change.encode()?)?;
        let next_view = View::new(resolved_rev.clone(), wc.view.branches().to_vec())?;
        checkout::begin(&repo, &wc.change.tree, &target_tree)?;
        Ok(Some(PreparedResolve {
            from_tree: wc.change.tree,
            to_tree: target_tree,
            resolved_rev,
            next_view,
            resolved_paths,
        }))
    })()
    .map_err(|err| after_snapshot(report.op.as_ref(), err))?;

    let Some(PreparedResolve {
        from_tree,
        to_tree,
        resolved_rev,
        next_view,
        resolved_paths,
    }) = prepared
    else {
        return write_stdout("no conflicts\n")
            .and_then(|()| super::finish(&repo, &mut idx, &signer))
            .map_err(|err| after_snapshot(report.op.as_ref(), err));
    };

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&resolved_rev),
        None,
    )?;
    let checkout_report = match checkout::checkout(&repo, &mut idx, &signer, &from_tree, &to_tree) {
        Ok(report) => report,
        Err(source) => {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
        }
    };
    let text = render_resolved(&resolved_paths, &checkout_report);
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn choose_mode(args: &ResolveArgs) -> Result<ResolveMode, CliError> {
    if args.ours {
        return Ok(ResolveMode::Side(SideSelector::Ours));
    }
    if args.theirs {
        return Ok(ResolveMode::Side(SideSelector::Theirs));
    }
    if args.base {
        return Ok(ResolveMode::Side(SideSelector::Base));
    }
    if let Some(tool) = &args.tool {
        if tool.trim().is_empty() {
            return Err(CliError::MergeTool {
                message: "merge tool command must not be empty".to_owned(),
            });
        }
        return Ok(ResolveMode::Tool(tool.clone()));
    }
    if let Ok(tool) = env::var(MERGE_TOOL_ENV) {
        if !tool.trim().is_empty() {
            return Ok(ResolveMode::Tool(tool));
        }
    }
    Err(CliError::NoMergeTool)
}

fn load_working_copy(repo: &Repo, idx: &OpIndex) -> Result<WorkingCopy, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "resolve needs the init operation first",
    ))?;
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let change =
        Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let root = Tree::decode(&repo.store().get(&change.tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(repo.store(), &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(WorkingCopy { view, change, flat })
}

fn collect_conflicts(
    repo: &Repo,
    flat: &BTreeMap<Vec<u8>, Entry>,
) -> Result<BTreeMap<Vec<u8>, LoadedConflict>, CliError> {
    let mut out = BTreeMap::new();
    for (path, entry) in flat {
        if entry.kind != EntryKind::Conflict {
            continue;
        }
        let conflict =
            Conflict::decode(&repo.store().get(&entry.target)?).map_err(KernelError::from)?;
        let current = Side::load(repo.store(), &conflict.current)?;
        let base = Side::load(repo.store(), &conflict.base)?;
        let other = Side::load(repo.store(), &conflict.other)?;
        let kind = conflict::classify_sides(&conflict, &current, &base, &other);
        out.insert(
            path.clone(),
            LoadedConflict {
                path: path.clone(),
                conflict,
                current,
                base,
                other,
                kind,
            },
        );
    }
    Ok(out)
}

fn select_list_conflicts<'a>(
    conflicts: &'a BTreeMap<Vec<u8>, LoadedConflict>,
    requested: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<Vec<&'a LoadedConflict>, CliError> {
    if requested.is_empty() {
        return Ok(conflicts.values().collect());
    }
    select_target_conflicts(conflicts, requested, case_insensitive)
}

fn select_target_conflicts<'a>(
    conflicts: &'a BTreeMap<Vec<u8>, LoadedConflict>,
    requested: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<Vec<&'a LoadedConflict>, CliError> {
    if requested.is_empty() {
        return Ok(conflicts.values().collect());
    }
    let mut seen = BTreeSet::new();
    let mut selected = Vec::with_capacity(requested.len());
    for path in requested {
        let resolved_key = resolve_conflict_path(conflicts, path, case_insensitive)?;
        if seen.insert(resolved_key.clone()) {
            if let Some(item) = conflicts.get(&resolved_key) {
                selected.push(item);
            }
        }
    }
    Ok(selected)
}

fn resolve_conflict_path(
    conflicts: &BTreeMap<Vec<u8>, LoadedConflict>,
    path: &[u8],
    case_insensitive: bool,
) -> Result<Vec<u8>, CliError> {
    if conflicts.contains_key(path) {
        return Ok(path.to_vec());
    }
    if case_insensitive && !path.is_empty() {
        let wanted = folded_path_components(path);
        let matches: Vec<&Vec<u8>> = conflicts
            .keys()
            .filter(|candidate| folded_path_components(candidate) == wanted)
            .collect();
        match matches.as_slice() {
            [one] => return Ok((*one).clone()),
            [] => {}
            _ => {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "ambiguous path differing only in case; pass the exact spelling",
                )));
            }
        }
    }
    Err(CliError::NotConflicted { path: escape(path) })
}

fn folded_path_components(path: &[u8]) -> Vec<Vec<u8>> {
    path.split(|&b| b == b'/').map(fold_key).collect()
}

fn apply_conflict_side(
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    side: &ConflictSide,
) {
    target_flat.remove(path);
    if let (Some(kind), Some(target)) = (side.kind, &side.target) {
        target_flat.insert(
            path.to_vec(),
            Entry {
                kind,
                target: target.clone(),
            },
        );
    }
}

/// RAII temporary directory inside `.sor/tmp` that always removes itself on drop.
struct TempMergeDir {
    path: PathBuf,
}

impl TempMergeDir {
    fn create(repo: &Repo) -> Result<Self, CliError> {
        let parent = repo.dir().join("tmp");
        fs::create_dir_all(&parent).map_err(|source| CliError::Io {
            path: parent.clone(),
            source,
        })?;
        let pid = std::process::id();
        for _ in 0..1024u32 {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!("resolve-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(CliError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }
        Err(CliError::MergeTool {
            message: "could not create temporary directory for merge tool".to_owned(),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempMergeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_merge_tool(
    repo: &Repo,
    command_str: &str,
    item: &LoadedConflict,
) -> Result<Entry, CliError> {
    let temp_dir = TempMergeDir::create(repo)?;
    let base_path = temp_dir.path().join("base");
    let current_path = temp_dir.path().join("current");
    let other_path = temp_dir.path().join("other");
    let output_path = temp_dir.path().join("output");

    write_side_file(&base_path, &item.base)?;
    write_side_file(&current_path, &item.current)?;
    write_side_file(&other_path, &item.other)?;
    write_bytes(&output_path, b"")?;

    let (program, args) = build_tool_invocation(
        command_str,
        &base_path,
        &current_path,
        &other_path,
        &output_path,
    )?;

    let status = Command::new(&program)
        .args(&args)
        .env("ORD_MERGE_BASE", &base_path)
        .env("ORD_MERGE_CURRENT", &current_path)
        .env("ORD_MERGE_OTHER", &other_path)
        .env("ORD_MERGE_OUTPUT", &output_path)
        .status()
        .map_err(|source| CliError::MergeTool {
            message: format!(
                "could not launch '{}': {source}",
                escape(program.as_encoded_bytes())
            ),
        })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exited with status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::MergeTool {
            message: format!(
                "'{}' {detail} for {}; conflict left intact",
                escape(program.as_encoded_bytes()),
                escape(&item.path)
            ),
        });
    }

    let merged_bytes = fs::read(&output_path).map_err(|source| CliError::MergeTool {
        message: format!(
            "merge tool did not produce output file for {}: {source}",
            escape(&item.path)
        ),
    })?;
    let target = store_file(
        repo.store(),
        repo.config().hash,
        &merged_bytes,
        &ChunkerParams::default(),
    )?;
    let kind = merged_entry_kind(&item.conflict);
    Ok(Entry { kind, target })
}

fn merged_entry_kind(conflict: &Conflict) -> EntryKind {
    if conflict.current.kind == Some(EntryKind::Executable)
        || (conflict.current.kind.is_none() && conflict.other.kind == Some(EntryKind::Executable))
    {
        EntryKind::Executable
    } else {
        EntryKind::File
    }
}

fn write_side_file(path: &Path, side: &Side) -> Result<(), CliError> {
    let bytes = match side {
        Side::Bytes(b) => b.as_slice(),
        Side::Absent | Side::Opaque => b"",
    };
    write_bytes(path, bytes)
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    fs::write(path, bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Splits a command string into argv tokens (supporting single quotes, double
/// quotes, and backslash escapes) and substitutes `$base`, `$current`,
/// `$other`, and `$output` placeholders. If no placeholder appears, the four
/// paths are appended as positional arguments in order.
fn build_tool_invocation(
    command: &str,
    base: &Path,
    current: &Path,
    other: &Path,
    output: &Path,
) -> Result<(OsString, Vec<OsString>), CliError> {
    let tokens = split_command_words(command)?;
    let Some((first, rest)) = tokens.split_first() else {
        return Err(CliError::MergeTool {
            message: "merge tool command must not be empty".to_owned(),
        });
    };
    let program = OsString::from(first);
    let mut used_placeholder = false;
    let mut args = Vec::with_capacity(rest.len().saturating_add(4));
    for token in rest {
        let (substituted, replaced) = substitute_placeholders(token, base, current, other, output);
        if replaced {
            used_placeholder = true;
        }
        args.push(substituted);
    }
    if !used_placeholder {
        args.push(base.as_os_str().to_os_string());
        args.push(current.as_os_str().to_os_string());
        args.push(other.as_os_str().to_os_string());
        args.push(output.as_os_str().to_os_string());
    }
    Ok((program, args))
}

fn substitute_placeholders(
    token: &str,
    base: &Path,
    current: &Path,
    other: &Path,
    output: &Path,
) -> (OsString, bool) {
    let replacements: [(&str, &Path); 4] = [
        ("$base", base),
        ("$current", current),
        ("$other", other),
        ("$output", output),
    ];
    for (name, path) in replacements {
        if token == name {
            return (path.as_os_str().to_os_string(), true);
        }
    }
    let mut out = OsString::new();
    let mut rest = token;
    let mut replaced = false;
    while !rest.is_empty() {
        let mut matched = false;
        for (name, path) in replacements {
            if let Some(after) = rest.strip_prefix(name) {
                out.push(path.as_os_str());
                rest = after;
                replaced = true;
                matched = true;
                break;
            }
        }
        if !matched {
            if let Some(ch) = rest.chars().next() {
                let mut buf = [0u8; 4];
                out.push(ch.encode_utf8(&mut buf));
                rest = rest.get(ch.len_utf8()..).unwrap_or_default();
            } else {
                break;
            }
        }
    }
    (out, replaced)
}

fn split_command_words(input: &str) -> Result<Vec<String>, CliError> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => match chars.next() {
                    Some(escaped) => current.push(escaped),
                    None => {
                        return Err(CliError::MergeTool {
                            message: "unterminated escape in merge tool command".to_owned(),
                        });
                    }
                },
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_word = true;
            }
            '"' => {
                in_double = true;
                in_word = true;
            }
            '\\' => {
                in_word = true;
                match chars.next() {
                    Some(escaped) => current.push(escaped),
                    None => {
                        return Err(CliError::MergeTool {
                            message: "unterminated escape in merge tool command".to_owned(),
                        });
                    }
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            _ => {
                in_word = true;
                current.push(ch);
            }
        }
    }
    if in_single || in_double {
        return Err(CliError::MergeTool {
            message: "unclosed quote in merge tool command".to_owned(),
        });
    }
    if in_word {
        words.push(current);
    }
    Ok(words)
}

fn side_kind_name(side: &ConflictSide) -> &'static str {
    match side.kind {
        None => "absent",
        Some(EntryKind::File) => "file",
        Some(EntryKind::Executable) => "executable",
        Some(EntryKind::Symlink) => "symlink",
        Some(EntryKind::Directory) => "directory",
        Some(EntryKind::Conflict) => "conflict",
        Some(EntryKind::Submodule) => "submodule",
    }
}

fn render_list(conflicts: &[&LoadedConflict]) -> String {
    if conflicts.is_empty() {
        return "no conflicts\n".to_owned();
    }
    let mut out = String::new();
    for item in conflicts {
        out.push_str(&format!(
            "{}  {}  (current: {}, base: {}, other: {})\n",
            escape(&item.path),
            item.kind.name(),
            side_kind_name(&item.conflict.current),
            side_kind_name(&item.conflict.base),
            side_kind_name(&item.conflict.other),
        ));
    }
    out
}

fn render_resolved(paths: &[Vec<u8>], report: &CheckoutReport) -> String {
    let mut out = String::new();
    for path in paths {
        out.push_str("resolved ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "rescued {} files into {change}\n",
            rescue.paths.len()
        ));
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}

fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

fn after_snapshot(snapshot: Option<&ObjectId>, error: CliError) -> CliError {
    match snapshot {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(error),
        },
        None => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_command_words_handles_quotes_and_escapes() {
        assert_eq!(
            split_command_words("my-tool --flag 'with space' \"two\\ words\"").unwrap(),
            vec!["my-tool", "--flag", "with space", "two words"]
        );
        assert!(split_command_words("my-tool 'unclosed").is_err());
        assert!(split_command_words("my-tool \"unclosed").is_err());
        assert!(split_command_words("my-tool trailing\\").is_err());
    }

    #[test]
    fn build_tool_invocation_appends_positional_paths_by_default() {
        let (prog, args) = build_tool_invocation(
            "merge-script --quiet",
            Path::new("/tmp/base"),
            Path::new("/tmp/current"),
            Path::new("/tmp/other"),
            Path::new("/tmp/output"),
        )
        .unwrap();
        assert_eq!(prog, OsString::from("merge-script"));
        assert_eq!(
            args,
            vec![
                OsString::from("--quiet"),
                OsString::from("/tmp/base"),
                OsString::from("/tmp/current"),
                OsString::from("/tmp/other"),
                OsString::from("/tmp/output"),
            ]
        );
    }

    #[test]
    fn build_tool_invocation_substitutes_placeholders() {
        let (prog, args) = build_tool_invocation(
            "kdiff3 $base $current $other -o $output --out=$output",
            Path::new("/tmp/b"),
            Path::new("/tmp/c"),
            Path::new("/tmp/o"),
            Path::new("/tmp/out"),
        )
        .unwrap();
        assert_eq!(prog, OsString::from("kdiff3"));
        assert_eq!(
            args,
            vec![
                OsString::from("/tmp/b"),
                OsString::from("/tmp/c"),
                OsString::from("/tmp/o"),
                OsString::from("-o"),
                OsString::from("/tmp/out"),
                OsString::from("--out=/tmp/out"),
            ]
        );
    }
}

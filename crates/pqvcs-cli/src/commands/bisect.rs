//! `ord bisect run --good <REV> --bad <REV> [--json] -- <CMD...>`:
//! stateless automated bisection in an isolated temporary checkout.
//!
//! Opens the repository under [`LockMode::Read`], verifies the operation log
//! offline via [`super::verify::verify_repo`], materializes each candidate
//! revision's tree into a fresh temporary directory under [`TreeBudget`]
//! bounds, and isolates the first bad revision without mutating `.ord/oplog`,
//! `.ord/wc-state`, colocated Git state, or the live working copy.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};

use clap::{Args, Subcommand};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, EntryKind};
use pqvcs_kernel::record::LocalOperationRecord;
use pqvcs_kernel::KernelError;

use super::integrate::{load_change, load_current_view, topo_sort};
use super::log::{
    hex_prefix, prefix, print, read_workload, warn_unreadable_key, CHANGE_PREFIX, HEX_PREFIX,
    RUN_PREFIX,
};
use super::provenance::ADVISORY_NOTE;
use super::verify::{self, Summary as VerifySummary};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::executable;
use crate::json::{self, Json};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::temp_name;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::tree::{join, validate_ord_tree_budget_cached, TreeBudget, TreeCache};

/// Subcommands of `ord bisect`.
#[derive(Debug, Subcommand)]
pub enum BisectCommand {
    /// Automatically bisect revisions in an isolated temporary checkout.
    Run(BisectRunArgs),
}

/// Arguments of `ord bisect run`.
#[derive(Debug, Args)]
pub struct BisectRunArgs {
    /// Known good ancestor revision (for example `main` or `run:<prefix>:before`).
    #[arg(long, value_name = "REV")]
    pub good: String,
    /// Known bad revision (for example `@`).
    #[arg(long, value_name = "REV")]
    pub bad: String,
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
    /// Command to execute in each isolated temporary checkout, after `--`.
    #[arg(last = true, required = true, value_name = "CMD")]
    pub command: Vec<OsString>,
}

/// Outcome of running the bisection predicate command on one revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvalOutcome {
    /// Exit code `0`: revision is good.
    Good,
    /// Exit code `1..=124` or `126..=127`: revision is bad.
    Bad(i32),
    /// Exit code `125`: revision is untestable and skipped.
    Skip,
    /// Exit code `>= 128` or terminated by signal: abort the bisect run.
    Abort(Option<i32>),
}

/// Classifies a process exit code using standard bisection rules:
/// - `0` => `Good`
/// - `125` => `Skip`
/// - `1..=124` or `126..=127` => `Bad`
/// - `>= 128`, `< 0`, or `None` (signal) => `Abort`
fn classify_exit_code(code: Option<i32>) -> EvalOutcome {
    match code {
        Some(0) => EvalOutcome::Good,
        Some(125) => EvalOutcome::Skip,
        Some(c) if (1..=124).contains(&c) || c == 126 || c == 127 => EvalOutcome::Bad(c),
        other => EvalOutcome::Abort(other),
    }
}

fn classify_exit_status(status: ExitStatus) -> EvalOutcome {
    classify_exit_code(status.code())
}

fn format_abort_status(code: Option<i32>) -> String {
    match code {
        Some(c) => format!("exit status {c}"),
        None => "terminated by signal".to_owned(),
    }
}

/// RAII temporary checkout directory cleaned up automatically on drop.
#[derive(Debug)]
struct TempCheckoutDir {
    path: PathBuf,
}

impl TempCheckoutDir {
    fn create() -> Result<Self, CliError> {
        let base = std::env::temp_dir();
        let path = temp_name::create_temp_dir(&base, |suffix| format!("ord-bisect-{suffix}"))
            .map_err(|(path, source)| CliError::Io { path, source })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempCheckoutDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Result of running the DAG bisection search.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BisectResult {
    culprit: ObjectId,
    evaluations: usize,
    skipped_count: usize,
    skipped_ancestors: Vec<ObjectId>,
}

/// Verified attribution and metadata for the isolated culprit revision.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CulpritInfo {
    revision_id: String,
    revision_prefix: String,
    change_id: String,
    change_id_prefix: String,
    description: Vec<u8>,
    key_id: KeyId,
    is_local_device: bool,
    run_id: Option<Vec<u8>>,
    workload: Option<Vec<u8>>,
    suggested_recovery: Option<String>,
}

/// Complete bisection report for text and JSON rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BisectReport {
    good_expr: String,
    good_revision_id: String,
    bad_expr: String,
    bad_revision_id: String,
    candidate_count: usize,
    evaluations: usize,
    skipped_count: usize,
    skipped_ancestors: Vec<String>,
    culprit: CulpritInfo,
    verification: VerifySummary,
}

/// Dispatches an `ord bisect` subcommand.
pub fn bisect(command: &BisectCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        BisectCommand::Run(args) => bisect_run(args, ctx),
    }
}

fn bisect_run(args: &BisectRunArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (program, operands) = args
        .command
        .split_first()
        .ok_or_else(|| CliError::Bisect("bisect run requires a command after '--'".to_owned()))?;
    if program.is_empty() {
        return Err(CliError::Bisect(
            "bisect run command program must not be empty".to_owned(),
        ));
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let verification = verify::verify_repo(&repo)?;
    if let Some(warning) = verify::tail_warning(&verification.report) {
        eprintln!("ord: warning: {warning}");
    }
    let idx = super::open_index_read_only(&repo)?;
    let view = load_current_view(repo.store(), &idx)?;

    let good_id = revset::resolve_with(&repo, repo.store(), &idx, Some(&view), &args.good)?;
    let bad_id = revset::resolve_with(&repo, repo.store(), &idx, Some(&view), &args.bad)?;

    if good_id == bad_id {
        return Err(CliError::Bisect(format!(
            "good revision '{}' and bad revision '{}' resolve to the same revision ({}); nothing to bisect",
            escape(args.good.as_bytes()),
            escape(args.bad.as_bytes()),
            hex_prefix(good_id.digest(), HEX_PREFIX),
        )));
    }

    let mut change_cache: HashMap<ObjectId, Change> = HashMap::new();
    let bad_ancestors =
        revset::ancestors_of_cached(repo.store(), [bad_id.clone()], &mut change_cache)?;
    let good_reaches_bad = bad_ancestors.contains(&good_id)
        || is_predecessor_of_any(&repo, &good_id, &bad_ancestors, &mut change_cache)?;
    if !good_reaches_bad {
        return Err(CliError::Bisect(format!(
            "good revision '{}' ({}) is not an ancestor of bad revision '{}' ({})",
            escape(args.good.as_bytes()),
            hex_prefix(good_id.digest(), HEX_PREFIX),
            escape(args.bad.as_bytes()),
            hex_prefix(bad_id.digest(), HEX_PREFIX),
        )));
    }
    let good_ancestors =
        revset::ancestors_of_cached(repo.store(), [good_id.clone()], &mut change_cache)?;
    let candidate_set: HashSet<ObjectId> =
        bad_ancestors.difference(&good_ancestors).cloned().collect();
    if candidate_set.is_empty() {
        return Err(CliError::Bisect(
            "no candidate revisions between good and bad".to_owned(),
        ));
    }

    let topo_order = topo_sort(repo.store(), &candidate_set)?;
    let mut parents_map: HashMap<ObjectId, Vec<ObjectId>> =
        HashMap::with_capacity(topo_order.len());
    for rev in &topo_order {
        let change = get_or_load_change(&repo, rev, &mut change_cache)?;
        parents_map.insert(rev.clone(), change.parents.clone());
    }

    let mut tree_cache = TreeCache::new(repo.store());
    let quiet_child = args.json;
    let mut evaluate = |rev_id: &ObjectId| -> Result<EvalOutcome, CliError> {
        let change = get_or_load_change(&repo, rev_id, &mut change_cache)?;
        let temp_dir = TempCheckoutDir::create()?;
        materialize_tree(&mut tree_cache, &change.tree, temp_dir.path(), rev_id)?;
        run_test_command(program, operands, temp_dir.path(), quiet_child)
    };

    let result = bisect_dag(&good_id, &bad_id, &topo_order, &parents_map, &mut evaluate)?;

    let you = warn_unreadable_key(&repo);
    let culprit = build_culprit_info(&repo, &idx, you, &result.culprit, &mut change_cache)?;
    let skipped_ancestors = result
        .skipped_ancestors
        .iter()
        .map(ObjectId::render)
        .collect();

    let report = BisectReport {
        good_expr: args.good.clone(),
        good_revision_id: good_id.render(),
        bad_expr: args.bad.clone(),
        bad_revision_id: bad_id.render(),
        candidate_count: topo_order.len(),
        evaluations: result.evaluations,
        skipped_count: result.skipped_count,
        skipped_ancestors,
        culprit,
        verification,
    };

    let output = if args.json {
        json::success("bisect run", report_json(&report))
    } else {
        render_text(&report)
    };
    print(&output)
}

fn get_or_load_change<'a>(
    repo: &Repo,
    id: &ObjectId,
    cache: &'a mut HashMap<ObjectId, Change>,
) -> Result<&'a Change, CliError> {
    if !cache.contains_key(id) {
        let change = load_change(repo.store(), id)?;
        cache.insert(id.clone(), change);
    }
    cache
        .get(id)
        .ok_or_else(|| KernelError::NotFound(id.clone()).into())
}

/// Returns whether `target` appears in the `predecessors` chain of any revision
/// in `seeds` (for example, `run:<prefix>:before` is the pre-rewrite working-copy
/// revision whose rewritten descendant is in `ancestors(bad)`).
fn is_predecessor_of_any(
    repo: &Repo,
    target: &ObjectId,
    seeds: &HashSet<ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<bool, CliError> {
    let mut seen: HashSet<ObjectId> = HashSet::with_capacity(seeds.len());
    let mut stack: Vec<ObjectId> = seeds.iter().cloned().collect();
    while let Some(rev) = stack.pop() {
        if !seen.insert(rev.clone()) {
            continue;
        }
        let preds = get_or_load_change(repo, &rev, cache)?.predecessors.clone();
        for pred in preds {
            if pred == *target {
                return Ok(true);
            }
            if !seen.contains(&pred) {
                stack.push(pred);
            }
        }
    }
    Ok(false)
}

/// Runs the DAG bisection search over `topo_order` (parents before children).
///
/// Validates `good_id` (must be `Good`) and `bad_id` (must be `Bad`), then
/// repeatedly bisects remaining candidates by choosing the untested node `v`
/// that maximizes `min(anc_count(v), remaining.len() - anc_count(v))`, with
/// deterministic tie-breaking by `topo_order` index.
fn bisect_dag<F>(
    good_id: &ObjectId,
    bad_id: &ObjectId,
    topo_order: &[ObjectId],
    parents_map: &HashMap<ObjectId, Vec<ObjectId>>,
    evaluate: &mut F,
) -> Result<BisectResult, CliError>
where
    F: FnMut(&ObjectId) -> Result<EvalOutcome, CliError>,
{
    let mut evaluations: usize = 0;

    // 1. Validate good endpoint.
    let good_outcome = evaluate(good_id)?;
    evaluations = evaluations.saturating_add(1);
    match good_outcome {
        EvalOutcome::Good => {}
        EvalOutcome::Bad(code) => {
            return Err(CliError::Bisect(format!(
                "good revision {} failed the test command (exit status {code})",
                hex_prefix(good_id.digest(), HEX_PREFIX),
            )));
        }
        EvalOutcome::Skip => {
            return Err(CliError::Bisect(format!(
                "good revision {} was skipped (exit status 125); cannot establish a passing baseline",
                hex_prefix(good_id.digest(), HEX_PREFIX),
            )));
        }
        EvalOutcome::Abort(code) => {
            return Err(CliError::Bisect(format!(
                "bisect aborted by command on good revision {} ({})",
                hex_prefix(good_id.digest(), HEX_PREFIX),
                format_abort_status(code),
            )));
        }
    }

    // 2. Validate bad endpoint.
    let bad_outcome = evaluate(bad_id)?;
    evaluations = evaluations.saturating_add(1);
    match bad_outcome {
        EvalOutcome::Bad(_) => {}
        EvalOutcome::Good => {
            return Err(CliError::Bisect(format!(
                "bad revision {} passed the test command (exit status 0); nothing to bisect",
                hex_prefix(bad_id.digest(), HEX_PREFIX),
            )));
        }
        EvalOutcome::Skip => {
            return Err(CliError::Bisect(format!(
                "bad revision {} was skipped (exit status 125); cannot establish a failing endpoint",
                hex_prefix(bad_id.digest(), HEX_PREFIX),
            )));
        }
        EvalOutcome::Abort(code) => {
            return Err(CliError::Bisect(format!(
                "bisect aborted by command on bad revision {} ({})",
                hex_prefix(bad_id.digest(), HEX_PREFIX),
                format_abort_status(code),
            )));
        }
    }

    // 3. Map each candidate in `topo_order` to a dense index `0..n` and
    //    precompute its ancestor set within the candidate subgraph.
    let n = topo_order.len();
    let index_of: HashMap<&ObjectId, usize> = topo_order
        .iter()
        .enumerate()
        .map(|(i, id)| (id, i))
        .collect();

    let mut anc_in_s: Vec<Vec<usize>> = Vec::with_capacity(n);
    for (i, id) in topo_order.iter().enumerate() {
        let mut set: Vec<usize> = vec![i];
        if let Some(parents) = parents_map.get(id) {
            for parent in parents {
                if let Some(&p_idx) = index_of.get(parent) {
                    if let Some(p_anc) = anc_in_s.get(p_idx) {
                        set.extend_from_slice(p_anc);
                    }
                }
            }
        }
        set.sort_unstable();
        set.dedup();
        anc_in_s.push(set);
    }

    let mut current_bad = *index_of.get(bad_id).ok_or_else(|| {
        CliError::Bisect("bad revision missing from candidate subgraph".to_owned())
    })?;
    let mut in_remaining = vec![true; n];
    let mut is_skipped = vec![false; n];
    let mut remaining_count = n;
    let mut skipped_count: usize = 0;

    // 4. Iteratively bisect until no untested non-skipped candidates remain.
    loop {
        let mut best_idx: Option<usize> = None;
        let mut best_gain: usize = 0;

        for (i, &rem) in in_remaining.iter().enumerate() {
            if !rem || i == current_bad || is_skipped.get(i).copied().unwrap_or(false) {
                continue;
            }
            let anc_count = anc_in_s.get(i).map_or(0, |anc| {
                anc.iter()
                    .filter(|&&a| in_remaining.get(a).copied().unwrap_or(false))
                    .count()
            });
            let other = remaining_count.saturating_sub(anc_count);
            let gain = anc_count.min(other);
            if best_idx.is_none() || gain > best_gain {
                best_idx = Some(i);
                best_gain = gain;
            }
        }

        let Some(pick) = best_idx else {
            break;
        };
        let pick_id = topo_order
            .get(pick)
            .ok_or_else(|| CliError::Bisect("invalid candidate index".to_owned()))?;

        let outcome = evaluate(pick_id)?;
        evaluations = evaluations.saturating_add(1);

        match outcome {
            EvalOutcome::Good => {
                if let Some(anc) = anc_in_s.get(pick) {
                    for &a in anc {
                        if let Some(slot) = in_remaining.get_mut(a) {
                            if *slot {
                                *slot = false;
                                remaining_count = remaining_count.saturating_sub(1);
                            }
                        }
                    }
                }
            }
            EvalOutcome::Bad(_) => {
                current_bad = pick;
                let mut keep = vec![false; n];
                if let Some(anc) = anc_in_s.get(pick) {
                    for &a in anc {
                        if let Some(slot) = keep.get_mut(a) {
                            *slot = true;
                        }
                    }
                }
                remaining_count = 0;
                for (rem_slot, &k) in in_remaining.iter_mut().zip(&keep) {
                    *rem_slot = *rem_slot && k;
                    if *rem_slot {
                        remaining_count = remaining_count.saturating_add(1);
                    }
                }
            }
            EvalOutcome::Skip => {
                if let Some(slot) = is_skipped.get_mut(pick) {
                    if !*slot {
                        *slot = true;
                        skipped_count = skipped_count.saturating_add(1);
                    }
                }
            }
            EvalOutcome::Abort(code) => {
                return Err(CliError::Bisect(format!(
                    "bisect aborted by command on revision {} ({})",
                    hex_prefix(pick_id.digest(), HEX_PREFIX),
                    format_abort_status(code),
                )));
            }
        }
    }

    let culprit = topo_order
        .get(current_bad)
        .cloned()
        .ok_or_else(|| CliError::Bisect("culprit index out of bounds".to_owned()))?;
    let skipped_ancestors: Vec<ObjectId> = topo_order
        .iter()
        .enumerate()
        .filter(|&(i, _)| {
            i != current_bad
                && in_remaining.get(i).copied().unwrap_or(false)
                && is_skipped.get(i).copied().unwrap_or(false)
        })
        .map(|(_, id)| id.clone())
        .collect();

    Ok(BisectResult {
        culprit,
        evaluations,
        skipped_count,
        skipped_ancestors,
    })
}

/// Validates that `name` is a single safe path component that cannot escape
/// `temp_root`.
fn safe_component_path(
    temp_root: &Path,
    parent_dir: &Path,
    name: &[u8],
) -> Result<PathBuf, CliError> {
    check_entry_name(name).map_err(|_| {
        CliError::Bisect(format!(
            "refusing unsafe tree entry name '{}'",
            escape(name)
        ))
    })?;
    if is_hfs_repository_alias(name) {
        return Err(CliError::Bisect(format!(
            "refusing repository alias entry name '{}'",
            escape(name)
        )));
    }
    #[cfg(unix)]
    let os_name: &OsStr = {
        use std::os::unix::ffi::OsStrExt;
        OsStr::from_bytes(name)
    };
    #[cfg(not(unix))]
    let os_name_owned: OsString = {
        let s = std::str::from_utf8(name).map_err(|_| {
            CliError::Bisect(format!(
                "refusing non-UTF-8 tree entry name '{}'",
                escape(name)
            ))
        })?;
        if s.contains('\\') || s.contains(':') {
            return Err(CliError::Bisect(format!(
                "refusing path-traversal tree entry name '{}'",
                escape(name)
            )));
        }
        OsString::from(s)
    };
    #[cfg(not(unix))]
    let os_name: &OsStr = os_name_owned.as_os_str();

    let mut comps = Path::new(os_name).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(CliError::Bisect(format!(
            "refusing path-traversal tree entry name '{}'",
            escape(name)
        )));
    }

    let dest = parent_dir.join(os_name);
    if !dest.starts_with(temp_root) {
        return Err(CliError::Bisect(format!(
            "refusing path outside temporary checkout root: '{}'",
            escape(name)
        )));
    }
    Ok(dest)
}

/// Materializes `root_tree_id` into `temp_root`, enforcing [`TreeBudget`]
/// limits and rejecting any path traversal outside `temp_root`.
fn materialize_tree(
    cache: &mut TreeCache<'_>,
    root_tree_id: &ObjectId,
    temp_root: &Path,
    rev_id: &ObjectId,
) -> Result<(), CliError> {
    validate_ord_tree_budget_cached(cache, root_tree_id, b"")?;

    let mut budget = TreeBudget::default();
    let mut stack: Vec<(ObjectId, Vec<u8>, PathBuf)> =
        vec![(root_tree_id.clone(), Vec::new(), temp_root.to_path_buf())];

    while let Some((tree_id, prefix, dir_path)) = stack.pop() {
        let tree = cache.load(&tree_id)?;
        budget.enter(&tree, &prefix)?;

        for entry in tree.entries() {
            let dest = safe_component_path(temp_root, &dir_path, &entry.name)?;
            let rel_path = join(&prefix, &entry.name);

            match entry.kind {
                EntryKind::Directory => {
                    fs::create_dir(&dest).map_err(|source| CliError::Io {
                        path: dest.clone(),
                        source,
                    })?;
                    if let Some(_sub) = cache.try_load(&entry.target)? {
                        stack.push((entry.target.clone(), rel_path, dest));
                    }
                }
                EntryKind::File | EntryKind::Executable => {
                    let bytes = read_file(cache.store(), &entry.target)?;
                    let mut file = File::create_new(&dest).map_err(|source| CliError::Io {
                        path: dest.clone(),
                        source,
                    })?;
                    file.write_all(&bytes).map_err(|source| CliError::Io {
                        path: dest.clone(),
                        source,
                    })?;
                    if entry.kind == EntryKind::Executable {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            fs::set_permissions(&dest, fs::Permissions::from_mode(0o755)).map_err(
                                |source| CliError::Io {
                                    path: dest.clone(),
                                    source,
                                },
                            )?;
                        }
                    }
                }
                EntryKind::Symlink => {
                    let target_bytes = read_file(cache.store(), &entry.target)?;
                    materialize_symlink(&dest, &target_bytes)?;
                }
                EntryKind::Submodule => {
                    fs::create_dir(&dest).map_err(|source| CliError::Io {
                        path: dest.clone(),
                        source,
                    })?;
                }
                EntryKind::Conflict => {
                    return Err(CliError::Bisect(format!(
                        "cannot materialize unresolved conflict at '{}' in revision {}",
                        escape(&rel_path),
                        hex_prefix(rev_id.digest(), HEX_PREFIX),
                    )));
                }
            }
        }
    }

    Ok(())
}

fn materialize_symlink(dest: &Path, target_bytes: &[u8]) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let target = OsStr::from_bytes(target_bytes);
        std::os::unix::fs::symlink(target, dest).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })
    }
    #[cfg(not(unix))]
    {
        let mut file = File::create_new(dest).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        file.write_all(target_bytes).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })
    }
}

fn run_test_command(
    program: &OsStr,
    operands: &[OsString],
    cwd: &Path,
    quiet: bool,
) -> Result<EvalOutcome, CliError> {
    let mut cmd = executable::command_for(program, Some(cwd));
    cmd.args(operands);
    if quiet {
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
    }
    let status = cmd.status().map_err(|source| CliError::Io {
        path: PathBuf::from(program),
        source,
    })?;
    Ok(classify_exit_status(status))
}

fn build_culprit_info(
    repo: &Repo,
    idx: &OpIndex,
    you: Option<KeyId>,
    rev_id: &ObjectId,
    change_cache: &mut HashMap<ObjectId, Change>,
) -> Result<CulpritInfo, CliError> {
    let change = get_or_load_change(repo, rev_id, change_cache)?.clone();
    let Some(op) = idx.creator(rev_id) else {
        return Err(KernelError::Corrupt { index: 0 }.into());
    };
    let workload = match &op.run {
        Some(run_id) => lookup_workload(repo, idx, op.position, run_id)?,
        None => None,
    };
    let suggested_recovery = op
        .run
        .as_deref()
        .map(|run_id| format!("ord undo --run {}", hex_prefix(run_id, RUN_PREFIX)));

    let change_id = change.id.render();
    let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
    let is_local_device = op.run.is_none() && you.as_ref() == Some(&op.signer);

    Ok(CulpritInfo {
        revision_id: rev_id.render(),
        revision_prefix: hex_prefix(rev_id.digest(), HEX_PREFIX),
        change_id,
        change_id_prefix,
        description: change.description,
        key_id: op.signer,
        is_local_device,
        run_id: op.run.clone(),
        workload,
        suggested_recovery,
    })
}

fn lookup_workload(
    repo: &Repo,
    idx: &OpIndex,
    position: usize,
    run: &[u8],
) -> Result<Option<Vec<u8>>, CliError> {
    let corrupt = || KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    };
    let stored = idx.records().get(position).ok_or_else(corrupt)?;
    let record = stored
        .to_signed::<LocalOperationRecord>()
        .and_then(|signed| signed.decode_record())
        .map_err(|_| corrupt())?;
    Ok(record
        .delegation
        .as_deref()
        .and_then(|named| read_workload(repo, run, named)))
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn render_text(report: &BisectReport) -> String {
    let mut out = String::new();
    let culprit = &report.culprit;
    let desc = if culprit.description.is_empty() {
        "(no description)".to_owned()
    } else {
        escape(&culprit.description)
    };
    let key_hex = hex::encode(culprit.key_id.as_bytes());
    let key_prefix = hex_prefix(culprit.key_id.as_bytes(), HEX_PREFIX);

    let _ = writeln!(
        out,
        "First bad revision: {} {} ({})",
        culprit.change_id_prefix, culprit.revision_prefix, culprit.revision_id
    );
    let _ = writeln!(out, "Description: {desc}");
    if let Some(run_id) = &culprit.run_id {
        let run_hex = hex::encode(run_id);
        let workload = culprit
            .workload
            .as_deref()
            .map_or_else(|| "(workload unknown)".to_owned(), escape);
        let _ = writeln!(
            out,
            "Author: agent run {run_hex} (key {key_prefix}, workload {workload})"
        );
        let _ = writeln!(out, "Signer KeyId: {key_hex}");
        if let Some(hint) = &culprit.suggested_recovery {
            let _ = writeln!(out, "Recovery hint: {hint}");
        }
    } else {
        let role = if culprit.is_local_device {
            "you"
        } else {
            "device"
        };
        let _ = writeln!(out, "Author: {role} {key_prefix} (key {key_hex})");
    }
    let _ = writeln!(
        out,
        "Evaluations: {} ({} candidates, {} skipped)",
        report.evaluations, report.candidate_count, report.skipped_count
    );
    if !report.skipped_ancestors.is_empty() {
        let _ = writeln!(
            out,
            "Skipped ancestors remaining: {}",
            report.skipped_ancestors.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "Verification: verified offline ({} operations, {} signers, {} objects)",
        report.verification.operations,
        report.verification.signers.len(),
        report.verification.objects,
    );
    let _ = writeln!(out, "Note: {ADVISORY_NOTE}");
    out
}

fn report_json(report: &BisectReport) -> Json {
    let culprit = &report.culprit;
    let attribution = Json::Object(vec![
        (
            "kind",
            Json::text(if culprit.run_id.is_some() {
                "agent"
            } else {
                "human"
            }),
        ),
        ("key_id", Json::text(hex::encode(culprit.key_id.as_bytes()))),
        (
            "key_id_prefix",
            Json::text(hex_prefix(culprit.key_id.as_bytes(), HEX_PREFIX)),
        ),
        ("is_local_device", Json::Bool(culprit.is_local_device)),
        (
            "run_id",
            culprit
                .run_id
                .as_deref()
                .map_or(Json::Null, |r| Json::text(hex::encode(r))),
        ),
        (
            "run_id_prefix",
            culprit
                .run_id
                .as_deref()
                .map_or(Json::Null, |r| Json::text(hex_prefix(r, RUN_PREFIX))),
        ),
        (
            "workload",
            culprit
                .workload
                .as_deref()
                .map_or(Json::Null, |w| Json::text(escape(w))),
        ),
    ]);

    Json::Object(vec![
        (
            "good",
            Json::Object(vec![
                ("expr", Json::text(escape(report.good_expr.as_bytes()))),
                ("revision_id", Json::text(report.good_revision_id.clone())),
            ]),
        ),
        (
            "bad",
            Json::Object(vec![
                ("expr", Json::text(escape(report.bad_expr.as_bytes()))),
                ("revision_id", Json::text(report.bad_revision_id.clone())),
            ]),
        ),
        ("candidates", Json::Number(to_u64(report.candidate_count))),
        ("evaluations", Json::Number(to_u64(report.evaluations))),
        ("skipped_count", Json::Number(to_u64(report.skipped_count))),
        (
            "skipped_ancestors",
            Json::Array(
                report
                    .skipped_ancestors
                    .iter()
                    .cloned()
                    .map(Json::text)
                    .collect(),
            ),
        ),
        (
            "culprit",
            Json::Object(vec![
                ("revision_id", Json::text(culprit.revision_id.clone())),
                (
                    "revision_prefix",
                    Json::text(culprit.revision_prefix.clone()),
                ),
                ("change_id", Json::text(culprit.change_id.clone())),
                (
                    "change_id_prefix",
                    Json::text(culprit.change_id_prefix.clone()),
                ),
                ("description", Json::text(escape(&culprit.description))),
                ("attribution", attribution),
            ]),
        ),
        (
            "suggested_recovery",
            culprit
                .suggested_recovery
                .as_ref()
                .map_or(Json::Null, |hint| Json::text(hint.clone())),
        ),
        (
            "verification",
            Json::Object(vec![
                ("status", Json::text("verified")),
                ("operations", Json::Number(report.verification.operations)),
                (
                    "signers",
                    Json::Number(to_u64(report.verification.signers.len())),
                ),
                ("objects", Json::Number(report.verification.objects)),
                (
                    "unknown_kind_objects",
                    Json::Number(report.verification.not_decoded),
                ),
                (
                    "unrecovered_tail_bytes",
                    Json::Number(report.verification.report.unrecovered_tail_bytes),
                ),
            ]),
        ),
        ("advisory_note", Json::text(ADVISORY_NOTE)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::log::ReadReport;

    fn oid(n: u32) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, &n.to_le_bytes())
    }

    #[test]
    fn exit_code_classification_follows_standard_bisect_rules() {
        assert_eq!(classify_exit_code(Some(0)), EvalOutcome::Good);
        assert_eq!(classify_exit_code(Some(1)), EvalOutcome::Bad(1));
        assert_eq!(classify_exit_code(Some(42)), EvalOutcome::Bad(42));
        assert_eq!(classify_exit_code(Some(124)), EvalOutcome::Bad(124));
        assert_eq!(classify_exit_code(Some(125)), EvalOutcome::Skip);
        assert_eq!(classify_exit_code(Some(126)), EvalOutcome::Bad(126));
        assert_eq!(classify_exit_code(Some(127)), EvalOutcome::Bad(127));
        assert_eq!(classify_exit_code(Some(128)), EvalOutcome::Abort(Some(128)));
        assert_eq!(classify_exit_code(Some(255)), EvalOutcome::Abort(Some(255)));
        assert_eq!(classify_exit_code(Some(-1)), EvalOutcome::Abort(Some(-1)));
        assert_eq!(classify_exit_code(None), EvalOutcome::Abort(None));
    }

    #[test]
    fn bisect_dag_isolates_first_bad_in_logarithmic_evaluations_on_linear_history() {
        // 0 (good) -> 1 -> 2 -> ... -> 16 (bad), where culprit is 11.
        let ids: Vec<ObjectId> = (0..=16).map(oid).collect();
        let mut parents = HashMap::new();
        for i in 1..=16 {
            parents.insert(ids[i].clone(), vec![ids[i - 1].clone()]);
        }
        let topo = ids[1..=16].to_vec();

        let result = bisect_dag(&ids[0], &ids[16], &topo, &parents, &mut |rev| {
            let pos = ids.iter().position(|x| x == rev).unwrap();
            if pos >= 11 {
                Ok(EvalOutcome::Bad(1))
            } else {
                Ok(EvalOutcome::Good)
            }
        })
        .unwrap();

        assert_eq!(result.culprit, ids[11]);
        assert_eq!(result.skipped_count, 0);
        assert!(result.skipped_ancestors.is_empty());
        // 2 endpoint validations + ceil(log2(16)) = 2 + 4 = 6 evaluations.
        assert!(
            result.evaluations <= 6,
            "expected O(log N) evaluations (<=6), got {}",
            result.evaluations
        );
    }

    #[test]
    fn bisect_dag_handles_merge_dag_branch_and_merge_culprits() {
        // Diamond: 0 (good) -> a1(1) -> a2(2) and 0 -> b1(3) -> b2(4), then m(5) merges a2 & b2.
        let c0 = oid(0);
        let a1 = oid(1);
        let a2 = oid(2);
        let b1 = oid(3);
        let b2 = oid(4);
        let m = oid(5);
        let mut parents = HashMap::new();
        parents.insert(a1.clone(), vec![c0.clone()]);
        parents.insert(a2.clone(), vec![a1.clone()]);
        parents.insert(b1.clone(), vec![c0.clone()]);
        parents.insert(b2.clone(), vec![b1.clone()]);
        parents.insert(m.clone(), vec![a2.clone(), b2.clone()]);
        let topo = vec![a1.clone(), a2.clone(), b1.clone(), b2.clone(), m.clone()];

        // Case 1: regression introduced on branch A at a1.
        let res_branch = bisect_dag(&c0, &m, &topo, &parents, &mut |rev| {
            if rev == &a1 || rev == &a2 || rev == &m {
                Ok(EvalOutcome::Bad(1))
            } else {
                Ok(EvalOutcome::Good)
            }
        })
        .unwrap();
        assert_eq!(res_branch.culprit, a1);

        // Case 2: regression introduced only in the merge revision m itself.
        let res_merge = bisect_dag(&c0, &m, &topo, &parents, &mut |rev| {
            if rev == &m {
                Ok(EvalOutcome::Bad(1))
            } else {
                Ok(EvalOutcome::Good)
            }
        })
        .unwrap();
        assert_eq!(res_merge.culprit, m);
    }

    #[test]
    fn bisect_dag_handles_skipped_revisions() {
        // 0 (good) -> 1 (good) -> 2 (skip) -> 3 (bad) -> 4 (bad)
        let ids: Vec<ObjectId> = (0..=4).map(oid).collect();
        let mut parents = HashMap::new();
        for i in 1..=4 {
            parents.insert(ids[i].clone(), vec![ids[i - 1].clone()]);
        }
        let topo = ids[1..=4].to_vec();

        let res = bisect_dag(&ids[0], &ids[4], &topo, &parents, &mut |rev| {
            let pos = ids.iter().position(|x| x == rev).unwrap();
            match pos {
                0 | 1 => Ok(EvalOutcome::Good),
                2 => Ok(EvalOutcome::Skip),
                _ => Ok(EvalOutcome::Bad(1)),
            }
        })
        .unwrap();
        assert_eq!(res.culprit, ids[3]);
        assert_eq!(res.skipped_count, 1);
        assert_eq!(res.skipped_ancestors, vec![ids[2].clone()]);
    }

    #[test]
    fn bisect_dag_errors_on_invalid_endpoints_and_abort() {
        let c0 = oid(0);
        let c1 = oid(1);
        let c2 = oid(2);
        let mut parents = HashMap::new();
        parents.insert(c1.clone(), vec![c0.clone()]);
        parents.insert(c2.clone(), vec![c1.clone()]);
        let topo = vec![c1.clone(), c2.clone()];

        // Good fails.
        let err_good =
            bisect_dag(&c0, &c2, &topo, &parents, &mut |_| Ok(EvalOutcome::Bad(1))).unwrap_err();
        assert!(err_good.to_string().contains("failed the test command"));

        // Bad passes.
        let err_bad =
            bisect_dag(&c0, &c2, &topo, &parents, &mut |_| Ok(EvalOutcome::Good)).unwrap_err();
        assert!(err_bad.to_string().contains("passed the test command"));

        // Abort on midpoint (>= 128).
        let err_abort = bisect_dag(&c0, &c2, &topo, &parents, &mut |rev| {
            if rev == &c0 {
                Ok(EvalOutcome::Good)
            } else if rev == &c2 {
                Ok(EvalOutcome::Bad(1))
            } else {
                Ok(EvalOutcome::Abort(Some(128)))
            }
        })
        .unwrap_err();
        assert!(err_abort.to_string().contains("aborted"));
    }

    #[test]
    fn safe_component_path_rejects_traversal_and_repo_aliases() {
        let root = Path::new("/tmp/ord-bisect-test");
        assert!(safe_component_path(root, root, b"src").is_ok());
        assert!(safe_component_path(root, root, b"..").is_err());
        assert!(safe_component_path(root, root, b".").is_err());
        assert!(safe_component_path(root, root, b"a/b").is_err());
        assert!(safe_component_path(root, root, b".ord").is_err());
        assert!(safe_component_path(root, root, b".git").is_err());
        assert!(safe_component_path(root, root, b"").is_err());
    }

    #[test]
    fn temp_checkout_dir_cleans_up_on_drop() {
        let path = {
            let dir = TempCheckoutDir::create().unwrap();
            let p = dir.path().to_path_buf();
            fs::write(p.join("probe.txt"), b"ok").unwrap();
            assert!(p.exists());
            p
        };
        assert!(!path.exists(), "temp checkout dir must be removed on drop");
    }

    #[test]
    fn render_text_and_json_include_attribution_recovery_hint_and_advisory_note() {
        let key = KeyId::from_slice(&[0xab; 48]).unwrap();
        let run = vec![0xcd; 16];
        let report = BisectReport {
            good_expr: "main".to_owned(),
            good_revision_id: "sha384:000000000000".to_owned(),
            bad_expr: "@".to_owned(),
            bad_revision_id: "sha384:ffffffffffff".to_owned(),
            candidate_count: 8,
            evaluations: 5,
            skipped_count: 0,
            skipped_ancestors: Vec::new(),
            culprit: CulpritInfo {
                revision_id: "sha384:123456abcdef".to_owned(),
                revision_prefix: "123456abcdef".to_owned(),
                change_id: "kmnopqrstuvwxyzl".to_owned(),
                change_id_prefix: "kmnopqrs".to_owned(),
                description: b"agent broke tests".to_vec(),
                key_id: key,
                is_local_device: false,
                run_id: Some(run),
                workload: Some(b"local:coder".to_vec()),
                suggested_recovery: Some("ord undo --run cdcdcdcdcdcd".to_owned()),
            },
            verification: VerifySummary {
                operations: 10,
                signers: Vec::new(),
                objects: 25,
                object_counts: super::verify::ObjectKindCounts::default(),
                not_decoded: 0,
                report: ReadReport {
                    unrecovered_tail_bytes: 0,
                    unrecovered_tail_offset: 0,
                },
            },
        };

        let text = render_text(&report);
        assert!(text.contains("First bad revision: kmnopqrs 123456abcdef (sha384:123456abcdef)"));
        assert!(text.contains("agent run cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"));
        assert!(text.contains("workload local:coder"));
        assert!(text.contains("Recovery hint: ord undo --run cdcdcdcdcdcd"));
        assert!(text.contains(ADVISORY_NOTE));

        let env = json::success("bisect run", report_json(&report));
        assert!(env.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"bisect run\",\"ok\":true,\"data\":{"
        ));
        assert!(env.contains("\"revision_id\":\"sha384:123456abcdef\""));
        assert!(env.contains("\"change_id_prefix\":\"kmnopqrs\""));
        assert!(env.contains("\"suggested_recovery\":\"ord undo --run cdcdcdcdcdcd\""));
        assert!(env.contains("\"kind\":\"agent\""));
        assert!(env.contains("\"evaluations\":5"));
        assert!(env.contains(ADVISORY_NOTE));
    }
}

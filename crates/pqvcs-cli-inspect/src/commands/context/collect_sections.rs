//! Section collectors (agent, branches, log, workspaces) for `ord context`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_cli_core::head::{self, LocalHead};
use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::prefs::{
    parse_agent_hours, parse_agent_pattern_list, validate_agent_profile_name, AgentDuration,
    AgentProfileField, LayeredPreferences, PrefKey, RemoteActionsPolicy, ScopeViolationAction,
    DEFAULT_AGENT_NAME, DEFAULT_AGENT_SCOPE,
};
use pqvcs_cli_core::workspace_registry;
use pqvcs_cli_engine::commands::agent_scope::delegation_scope_patterns;
use pqvcs_cli_engine::commands::integrate::load_change;
use pqvcs_cli_engine::commands::run_meta::{probe_active_run_lock, read_run_metadata};
use pqvcs_cli_git::git::remotes::{
    has_configured_branch_upstream, observe_all_upstreams, BranchUpstream,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::{op_type, DelegationRecord, StoredRecord};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::collect::{
    ActiveRunSummary, AgentPolicySummary, AgentSection, BranchEntry, BranchesSection,
    DeadRunSummary, LogSection, RecentRunSummary, RevisionSummary, StackItem, WorkspaceSummary,
    WorkspacesSection,
};
use crate::commands::log::{prefix, CHANGE_PREFIX, RUN_PREFIX};
use crate::commands::status::{revision_full, revision_prefix};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::delegation_path;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

const MAX_STACK_DEPTH: usize = 64;
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;
const MAX_WC_REV_FILE_LEN: u64 = 4096;
const MAX_DEAD_RUNS: usize = 10;
const MAX_RECENT_RUNS: usize = 10;

fn read_delegation_record(repo: &Repo, run: &[u8; 16], named: &[u8]) -> Option<DelegationRecord> {
    let BoundedFile::Bytes(bytes) = regular_file::read_bounded_following_symlinks(
        &delegation_path(repo, run),
        MAX_DELEGATION_FILE_LEN,
    )
    .ok()?
    else {
        return None;
    };
    let signed = StoredRecord::decode(&bytes)
        .ok()?
        .to_signed::<DelegationRecord>()
        .ok()?;
    if signed.entry_id(repo.config().hash) != named {
        return None;
    }
    signed.decode_record().ok()
}

pub(super) fn index_branches_by_rev(view: &View) -> HashMap<ObjectId, Vec<String>> {
    let mut map: HashMap<ObjectId, Vec<String>> = HashMap::new();
    for (name, rev) in view.branches() {
        map.entry(rev.clone()).or_default().push(escape(name));
    }
    map
}

pub(super) fn collect_agent_section(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &RunContext,
    profile_opt: Option<&str>,
) -> Result<AgentSection, CliError> {
    let layered = ctx.layered_preferences(Some(repo.dir()))?;
    let policy = resolve_policy_summary(&layered, profile_opt)?;
    let active_run = collect_active_run(repo, idx);
    let (dead_runs, recent_runs) = collect_run_health(repo, idx);
    Ok(AgentSection {
        active_run,
        policy,
        dead_runs,
        recent_runs,
    })
}

fn collect_run_health(repo: &Repo, idx: &OpIndex) -> (Vec<DeadRunSummary>, Vec<RecentRunSummary>) {
    struct RunLifecycle<'a> {
        start: &'a IndexedOp,
        closing: Option<&'a IndexedOp>,
    }

    let mut runs: Vec<RunLifecycle<'_>> = Vec::new();
    let mut by_run: HashMap<&[u8], usize> = HashMap::new();
    let mut by_start_op: HashMap<&ObjectId, usize> = HashMap::new();
    let mut ended_runs: HashSet<&[u8]> = HashSet::new();
    let mut closed_starts: HashSet<&ObjectId> = HashSet::new();

    for op in idx.ops() {
        match op.op_type {
            op_type::RUN_START => {
                let Some(run) = op.run.as_deref() else {
                    continue;
                };
                if !by_run.contains_key(run) {
                    let pos = runs.len();
                    runs.push(RunLifecycle {
                        start: op,
                        closing: None,
                    });
                    by_run.insert(run, pos);
                    by_start_op.insert(&op.op_id, pos);
                }
            }
            op_type::RUN_END => {
                if let Some(run) = op.run.as_deref() {
                    ended_runs.insert(run);
                    if let Some(entry) = by_run.get(run).and_then(|&pos| runs.get_mut(pos))
                        && entry.closing.is_none()
                    {
                        entry.closing = Some(op);
                    }
                }
            }
            op_type::RUN_CLOSED => {
                if let Some(target) = op.second_input.as_ref() {
                    closed_starts.insert(target);
                    if let Some(entry) = by_start_op.get(target).and_then(|&pos| runs.get_mut(pos))
                        && entry.closing.is_none()
                    {
                        entry.closing = Some(op);
                    }
                }
            }
            _ => {}
        }
    }

    let mut dead_runs = Vec::new();
    let mut recent_runs = Vec::new();

    for entry in runs.iter().rev() {
        if dead_runs.len() >= MAX_DEAD_RUNS && recent_runs.len() >= MAX_RECENT_RUNS {
            break;
        }
        let Some(run_bytes) = entry.start.run.as_deref() else {
            continue;
        };
        let Ok(run16) = <[u8; 16]>::try_from(run_bytes) else {
            continue;
        };
        let is_open =
            !ended_runs.contains(run_bytes) && !closed_starts.contains(&entry.start.op_id);
        if is_open {
            if dead_runs.len() >= MAX_DEAD_RUNS {
                continue;
            }
            if probe_active_run_lock(repo, &run16).unwrap_or(false) {
                continue;
            }
            let run_id = hex::encode(run16);
            let run_id_prefix = prefix(&run_id, RUN_PREFIX).to_owned();
            let meta = read_run_metadata(repo, &run16);
            let workspace = meta
                .workspace_name
                .map(|w| escape(w.as_bytes()))
                .unwrap_or_else(|| Repo::DEFAULT_WORKSPACE_NAME.to_owned());
            let recovery = format!("ord agent close {run_id_prefix}");
            let started_at = idx
                .operation(entry.start.position)
                .map(|r| r.client_time)
                .unwrap_or(0);
            dead_runs.push(DeadRunSummary {
                run_id,
                run_id_prefix,
                workspace,
                description: meta.description.map(|d| escape(d.as_bytes())),
                started_at,
                recovery,
            });
        } else if recent_runs.len() < MAX_RECENT_RUNS {
            let run_id = hex::encode(run16);
            let run_id_prefix = prefix(&run_id, RUN_PREFIX).to_owned();
            let meta = read_run_metadata(repo, &run16);
            let workspace = meta
                .workspace_name
                .map(|w| escape(w.as_bytes()))
                .unwrap_or_else(|| Repo::DEFAULT_WORKSPACE_NAME.to_owned());
            let status = match entry.closing {
                Some(op) if op.op_type == op_type::RUN_END => "ended",
                Some(_) => "closed",
                None if ended_runs.contains(run_bytes) => "ended",
                None => "closed",
            };
            let started_at = idx
                .operation(entry.start.position)
                .map(|r| r.client_time)
                .unwrap_or(0);
            let ended_at = entry
                .closing
                .and_then(|op| idx.operation(op.position).ok().map(|r| r.client_time));
            recent_runs.push(RecentRunSummary {
                run_id,
                run_id_prefix,
                status,
                workspace,
                description: meta.description.map(|d| escape(d.as_bytes())),
                started_at,
                ended_at,
                exit_code: meta.exit_code,
                timed_out: meta.timed_out,
                discarded: meta.discarded,
            });
        }
    }

    (dead_runs, recent_runs)
}

fn collect_active_run(repo: &Repo, idx: &OpIndex) -> Option<ActiveRunSummary> {
    // Only inspect ORD_AGENT_RUN (public run ID); NEVER read ORD_AGENT_KEY.
    let raw = crate::env::var_os(AGENT_RUN_VAR)?.into_string().ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = hex::decode(trimmed).ok()?;
    let run16: [u8; 16] = decoded.try_into().ok()?;
    let run_id = hex::encode(run16);
    let run_id_prefix = prefix(&run_id, RUN_PREFIX).to_owned();
    let meta = read_run_metadata(repo, &run16);
    let active = probe_active_run_lock(repo, &run16).unwrap_or(false);

    let mut workload = None;
    let mut scope = Vec::new();
    let mut deny_paths = Vec::new();
    if let Some(start_op) =
        idx.ops().iter().rev().find(|op| {
            op.op_type == op_type::RUN_START && op.run.as_deref() == Some(run16.as_slice())
        })
        && let Ok(start_record) = idx.operation(start_op.position)
        && let Some(deleg_id) = start_record.delegation.as_deref()
        && let Some(deleg) = read_delegation_record(repo, &run16, deleg_id)
    {
        if !deleg.workload.is_empty() {
            workload = Some(escape(&deleg.workload));
        }
        let (allow, deny) = delegation_scope_patterns(&deleg, &repo.config().repository);
        scope = allow.iter().map(|p| escape(p)).collect();
        deny_paths = deny.iter().map(|p| escape(p)).collect();
    }

    Some(ActiveRunSummary {
        run_id,
        run_id_prefix,
        workload,
        scope,
        deny_paths,
        description: meta.description.map(|d| escape(d.as_bytes())),
        workspace: meta.workspace_name.map(|w| escape(w.as_bytes())),
        active,
    })
}

fn resolve_policy_summary(
    layered: &LayeredPreferences,
    profile_opt: Option<&str>,
) -> Result<AgentPolicySummary, CliError> {
    let profile = if let Some(raw_name) = profile_opt {
        validate_agent_profile_name(raw_name)?;
        if !layered.has_agent_profile(raw_name) {
            return Err(CliError::UnknownAgentProfile(raw_name.to_owned()));
        }
        Some(raw_name.to_owned())
    } else {
        None
    };

    let mut name = DEFAULT_AGENT_NAME.to_owned();
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultName) {
        name = val.to_owned();
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultName) {
        name = val.to_owned();
    }
    if let Some(ref prof) = profile {
        let key = PrefKey::AgentProfile {
            name: prof.clone(),
            field: AgentProfileField::Name,
        };
        if let Some(val) = layered.global().get(&key) {
            name = val.to_owned();
        }
        if let Some(val) = layered.local().get(&key) {
            name = val.to_owned();
        }
    }

    let mut ttl = AgentDuration::DEFAULT_TTL;
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultHours) {
        let h = parse_agent_hours("agent.default_hours", val)?;
        ttl = Duration::from_secs(h.saturating_mul(3_600));
    }
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultTtl) {
        ttl = AgentDuration::parse_ttl("agent.default_ttl", val)?;
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultHours) {
        let h = parse_agent_hours("agent.default_hours", val)?;
        ttl = Duration::from_secs(h.saturating_mul(3_600));
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultTtl) {
        ttl = AgentDuration::parse_ttl("agent.default_ttl", val)?;
    }
    if let Some(ref prof) = profile {
        let hours_key = PrefKey::AgentProfile {
            name: prof.clone(),
            field: AgentProfileField::Hours,
        };
        let ttl_key = PrefKey::AgentProfile {
            name: prof.clone(),
            field: AgentProfileField::Ttl,
        };
        if let Some(val) = layered.global().get(&hours_key) {
            let h = parse_agent_hours(&hours_key.as_key_string(), val)?;
            ttl = Duration::from_secs(h.saturating_mul(3_600));
        }
        if let Some(val) = layered.global().get(&ttl_key) {
            ttl = AgentDuration::parse_ttl(&ttl_key.as_key_string(), val)?;
        }
        if let Some(val) = layered.local().get(&hours_key) {
            let h = parse_agent_hours(&hours_key.as_key_string(), val)?;
            ttl = Duration::from_secs(h.saturating_mul(3_600));
        }
        if let Some(val) = layered.local().get(&ttl_key) {
            ttl = AgentDuration::parse_ttl(&ttl_key.as_key_string(), val)?;
        }
    }

    let mut timeout: Option<Duration> = None;
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultTimeout) {
        timeout = Some(AgentDuration::parse_timeout("agent.default_timeout", val)?);
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultTimeout) {
        timeout = Some(AgentDuration::parse_timeout("agent.default_timeout", val)?);
    }
    if let Some(ref prof) = profile {
        let key = PrefKey::AgentProfile {
            name: prof.clone(),
            field: AgentProfileField::Timeout,
        };
        let key_str = key.as_key_string();
        if let Some(val) = layered.global().get(&key) {
            timeout = Some(AgentDuration::parse_timeout(&key_str, val)?);
        }
        if let Some(val) = layered.local().get(&key) {
            timeout = Some(AgentDuration::parse_timeout(&key_str, val)?);
        }
    }

    let mut on_scope_violation = ScopeViolationAction::DEFAULT;
    if let Some(val) = layered.global().get(&PrefKey::AgentOnScopeViolation) {
        on_scope_violation = ScopeViolationAction::parse_pref("agent.on_scope_violation", val)?;
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentOnScopeViolation) {
        on_scope_violation = ScopeViolationAction::parse_pref("agent.on_scope_violation", val)?;
    }
    if let Some(ref prof) = profile {
        let key = PrefKey::AgentProfile {
            name: prof.clone(),
            field: AgentProfileField::OnScopeViolation,
        };
        let key_str = key.as_key_string();
        if let Some(val) = layered.global().get(&key) {
            on_scope_violation = ScopeViolationAction::parse_pref(&key_str, val)?;
        }
        if let Some(val) = layered.local().get(&key) {
            on_scope_violation = ScopeViolationAction::parse_pref(&key_str, val)?;
        }
    }

    let mut remote_actions = RemoteActionsPolicy::DEFAULT;
    if let Some(val) = layered.global().get(&PrefKey::AgentRemoteActions) {
        remote_actions = RemoteActionsPolicy::parse_pref("agent.remote_actions", val)?;
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentRemoteActions) {
        remote_actions = RemoteActionsPolicy::parse_pref("agent.remote_actions", val)?;
    }
    if let Some(ref prof) = profile {
        let key = PrefKey::AgentProfile {
            name: prof.clone(),
            field: AgentProfileField::RemoteActions,
        };
        let key_str = key.as_key_string();
        if let Some(val) = layered.global().get(&key) {
            remote_actions = RemoteActionsPolicy::parse_pref(&key_str, val)?;
        }
        if let Some(val) = layered.local().get(&key) {
            remote_actions = RemoteActionsPolicy::parse_pref(&key_str, val)?;
        }
    }

    let mut scope = vec![DEFAULT_AGENT_SCOPE.to_owned()];
    if let Some(val) = layered.global().get(&PrefKey::AgentDefaultScope) {
        scope = parse_agent_pattern_list("agent.default_scope", val)?;
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDefaultScope) {
        scope = parse_agent_pattern_list("agent.default_scope", val)?;
    }
    if let Some(ref prof) = profile {
        let key = PrefKey::AgentProfile {
            name: prof.clone(),
            field: AgentProfileField::Scope,
        };
        let key_str = key.as_key_string();
        if let Some(val) = layered.global().get(&key) {
            scope = parse_agent_pattern_list(&key_str, val)?;
        }
        if let Some(val) = layered.local().get(&key) {
            scope = parse_agent_pattern_list(&key_str, val)?;
        }
    }

    let mut deny_paths: Vec<String> = Vec::new();
    let mut push_deny = |pat: String| {
        if !deny_paths.contains(&pat) {
            deny_paths.push(pat);
        }
    };
    if let Some(val) = layered.global().get(&PrefKey::AgentDenyPaths) {
        for pat in parse_agent_pattern_list("agent.deny_paths", val)? {
            push_deny(pat);
        }
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentDenyPaths) {
        for pat in parse_agent_pattern_list("agent.deny_paths", val)? {
            push_deny(pat);
        }
    }
    if let Some(ref prof) = profile {
        let key = PrefKey::AgentProfile {
            name: prof.clone(),
            field: AgentProfileField::DenyPaths,
        };
        let key_str = key.as_key_string();
        if let Some(val) = layered.global().get(&key) {
            for pat in parse_agent_pattern_list(&key_str, val)? {
                push_deny(pat);
            }
        }
        if let Some(val) = layered.local().get(&key) {
            for pat in parse_agent_pattern_list(&key_str, val)? {
                push_deny(pat);
            }
        }
    }

    Ok(AgentPolicySummary {
        profile,
        name: escape(name.as_bytes()),
        ttl: AgentDuration::format(ttl),
        ttl_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
        timeout: timeout.map(AgentDuration::format),
        timeout_ms: timeout.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        on_scope_violation: on_scope_violation.as_str(),
        remote_actions: remote_actions.as_str(),
        scope: scope.into_iter().map(|s| escape(s.as_bytes())).collect(),
        deny_paths: deny_paths
            .into_iter()
            .map(|s| escape(s.as_bytes()))
            .collect(),
        profiles: layered.agent_profile_names(),
    })
}

fn effective_active_branch(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    colocated: bool,
) -> Result<Option<Vec<u8>>, CliError> {
    if let Ok(Some(local_head)) = head::read(repo) {
        return Ok(match local_head {
            LocalHead::Attached(name) if view.branch(&name).is_some() => Some(name),
            LocalHead::Attached(_) | LocalHead::Detached => None,
        });
    }
    if colocated
        && let Some(sync_id) = idx.last_git_sync()
        && let Ok(bytes) = store.get(sync_id)
        && let Ok(sync) = GitSyncRecord::decode(&bytes)
    {
        if let Some(HeadState::Attached(ref_name)) =
            sync.head_for_workspace(repo.workspace_name().as_bytes())
            && let Some(branch) = ref_name.strip_prefix(b"refs/heads/")
            && !branch.is_empty()
            && view.branch(branch).is_some()
        {
            return Ok(Some(branch.to_vec()));
        }
        return Ok(None);
    }
    let wc = load_change(store, repo.workspace_working_copy(view)?)?;
    if !wc.parents.is_empty() && view.branch(b"main") == wc.parents.first() {
        return Ok(Some(b"main".to_vec()));
    }
    Ok(None)
}

fn load_branch_upstreams(repo: &Repo, colocated: bool) -> HashMap<Vec<u8>, BranchUpstream> {
    if !colocated {
        return HashMap::new();
    }
    if let Ok(dirs) = crate::git::colocate::resolve_git_dirs(repo.root())
        && !has_configured_branch_upstream(&dirs.common_dir)
    {
        return HashMap::new();
    }
    match crate::git::config::find_and_read_best_effort(repo) {
        Ok(crate::git::config::FoundGitConfig::Ready(git, _cfg)) => observe_all_upstreams(&git),
        _ => HashMap::new(),
    }
}

pub(super) fn collect_branches_section(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    parent_rev: Option<&ObjectId>,
    branches_by_rev: &HashMap<ObjectId, Vec<String>>,
    colocated: bool,
) -> Result<BranchesSection, CliError> {
    let active = effective_active_branch(repo, store, idx, view, colocated)?;
    let upstreams = load_branch_upstreams(repo, colocated);
    let mut change_cache: HashMap<ObjectId, Change> = HashMap::new();

    let mut branches = Vec::with_capacity(view.branches().len());
    for (name, rev) in view.branches() {
        let change = load_change_cached(store, &mut change_cache, rev)?;
        let change_id = change.id.render();
        let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
        let is_active = active.as_deref() == Some(name.as_slice());
        branches.push(BranchEntry {
            name: escape(name),
            revision: revision_full(rev),
            revision_prefix: revision_prefix(rev),
            change_id,
            change_id_prefix,
            active: is_active,
            upstream: upstreams.get(name.as_slice()).cloned(),
        });
    }

    // Build branch stack walking back from active branch (or working-copy parent)
    // until reaching a trunk branch (`main`/`master`) or root, bounded by MAX_STACK_DEPTH.
    let trunk_rev = view
        .branch(b"main")
        .or_else(|| view.branch(b"master"))
        .cloned();
    let start_rev = active
        .as_deref()
        .and_then(|b| view.branch(b).cloned())
        .or_else(|| parent_rev.cloned());

    let mut stack = Vec::new();
    if let Some(mut cur) = start_rev {
        let mut seen = HashSet::new();
        while stack.len() < MAX_STACK_DEPTH && seen.insert(cur.clone()) {
            let change = load_change_cached(store, &mut change_cache, &cur)?;
            let change_id = change.id.render();
            let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
            let first_line = first_line_escaped(&change.description);
            let rev_branches = branches_by_rev.get(&cur).cloned().unwrap_or_default();
            let is_trunk = trunk_rev.as_ref() == Some(&cur);
            stack.push(StackItem {
                change_id,
                change_id_prefix,
                revision: revision_full(&cur),
                revision_prefix: revision_prefix(&cur),
                branches: rev_branches,
                description: first_line,
            });
            if is_trunk {
                break;
            }
            match change.parents.first() {
                Some(next) => cur = next.clone(),
                None => break,
            }
        }
    }

    let (head_state, active_branch) = match &active {
        Some(name) => ("attached", Some(escape(name))),
        None => ("detached", None),
    };

    Ok(BranchesSection {
        head_state,
        active_branch,
        stack,
        branches,
    })
}

pub(super) fn collect_log_section(
    store: &dyn ObjectStore,
    wc_rev: &ObjectId,
    branches_by_rev: &HashMap<ObjectId, Vec<String>>,
    limit: usize,
) -> Result<LogSection, CliError> {
    let mut revisions = Vec::with_capacity(limit.min(64));
    if limit == 0 {
        return Ok(LogSection { limit, revisions });
    }
    let mut cur = Some(wc_rev.clone());
    let mut seen = HashSet::new();
    while let Some(rev) = cur {
        if revisions.len() >= limit || !seen.insert(rev.clone()) {
            break;
        }
        let change = load_change(store, &rev)?;
        let change_id = change.id.render();
        let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
        let is_wc = rev == *wc_rev;
        let next = change.parents.first().cloned();
        revisions.push(RevisionSummary {
            change_id,
            change_id_prefix,
            revision: revision_full(&rev),
            revision_prefix: revision_prefix(&rev),
            time_ms: change.time,
            description: first_line_escaped(&change.description),
            branches: branches_by_rev.get(&rev).cloned().unwrap_or_default(),
            is_working_copy: is_wc,
        });
        cur = next;
    }
    Ok(LogSection { limit, revisions })
}

pub(super) fn collect_workspaces_section(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    persisted_wc_rev: &ObjectId,
    cached_wc_rev: Option<&Option<ObjectId>>,
) -> Result<WorkspacesSection, CliError> {
    let current_name = repo.workspace_name().to_owned();
    let active_by_ws = collect_active_runs_by_workspace(repo, idx);

    let mut entries: Vec<(String, ObjectId, bool)> =
        Vec::with_capacity(1usize.saturating_add(view.workspaces().len()));
    entries.push((
        Repo::DEFAULT_WORKSPACE_NAME.to_owned(),
        view.default_working_copy().clone(),
        current_name == Repo::DEFAULT_WORKSPACE_NAME,
    ));
    for (name_bytes, rev) in view.workspaces() {
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let current = current_name.as_bytes() == name_bytes.as_slice();
        entries.push((name, rev.clone(), current));
    }

    let mut tree_cache = TreeCache::new(store);
    let mut workspaces = Vec::with_capacity(entries.len());
    for (name, rev, current) in entries {
        let change = load_change(store, &rev)?;
        let change_id = change.id.render();
        let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
        let path = if name == Repo::DEFAULT_WORKSPACE_NAME {
            repo.dir().parent().map(PathBuf::from)
        } else {
            workspace_registry::read_workspace_root(repo.dir(), &name)
                .ok()
                .flatten()
        };
        let available = (current && path.as_deref() == Some(repo.root()))
            || path
                .as_ref()
                .is_some_and(|p| p.is_dir() && fs::read_dir(p).is_ok());
        let stale = if current {
            match cached_wc_rev {
                Some(observed) => observed.as_ref() != Some(persisted_wc_rev),
                None => repo.read_wc_rev().ok().flatten().as_ref() != Some(persisted_wc_rev),
            }
        } else if available {
            path.as_deref()
                .and_then(read_sibling_wc_rev)
                .is_some_and(|recorded| recorded != rev)
        } else {
            false
        };
        let has_conflict = tree_cache.has_conflict(&change.tree).unwrap_or(false);
        let active_runs = active_by_ws.get(&name).cloned().unwrap_or_default();
        workspaces.push(WorkspaceSummary {
            name,
            current,
            change_id,
            change_id_prefix,
            revision: revision_full(&rev),
            revision_prefix: revision_prefix(&rev),
            description: first_line_escaped(&change.description),
            path,
            available,
            active_runs,
            has_conflict,
            stale,
        });
    }

    Ok(WorkspacesSection {
        current: current_name,
        workspaces,
    })
}

fn collect_active_runs_by_workspace(repo: &Repo, idx: &OpIndex) -> BTreeMap<String, Vec<String>> {
    let mut closed: HashSet<Vec<u8>> = HashSet::new();
    for op in idx.ops() {
        if op.op_type == op_type::RUN_CLOSED
            && let Some(run) = &op.run
        {
            closed.insert(run.clone());
        }
    }
    let mut by_ws: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for op in idx.ops() {
        if op.op_type != op_type::RUN_START {
            continue;
        }
        let Some(run) = &op.run else {
            continue;
        };
        if closed.contains(run) {
            continue;
        }
        let Ok(run16) = <[u8; 16]>::try_from(run.as_slice()) else {
            continue;
        };
        if !probe_active_run_lock(repo, &run16).unwrap_or(false) {
            continue;
        }
        let meta = read_run_metadata(repo, &run16);
        let ws = meta
            .workspace_name
            .unwrap_or_else(|| Repo::DEFAULT_WORKSPACE_NAME.to_owned());
        by_ws.entry(ws).or_default().push(hex::encode(run16));
    }
    by_ws
}

fn load_change_cached<'a>(
    store: &dyn ObjectStore,
    cache: &'a mut HashMap<ObjectId, Change>,
    id: &ObjectId,
) -> Result<&'a Change, CliError> {
    if !cache.contains_key(id) {
        let change = load_change(store, id)?;
        cache.insert(id.clone(), change);
    }
    cache
        .get(id)
        .ok_or_else(|| CliError::from(KernelError::InvalidParams("missing cached change")))
}

fn read_sibling_wc_rev(workspace_root: &Path) -> Option<ObjectId> {
    let path = workspace_root.join(".ord").join("wc-rev");
    let BoundedFile::Bytes(bytes) = regular_file::read_bounded(&path, MAX_WC_REV_FILE_LEN).ok()?
    else {
        return None;
    };
    let text = std::str::from_utf8(&bytes).ok()?.trim();
    ObjectId::parse(text).ok()
}

fn first_line_escaped(bytes: &[u8]) -> String {
    let line = bytes.split(|&b| b == b'\n').next().unwrap_or_default();
    escape(line)
}

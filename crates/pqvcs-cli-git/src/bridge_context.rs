//! Cached per-invocation Git bridge state and working-copy Git rules.

use std::collections::BTreeSet;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::hash::ObjectId;

use crate::git::binary::Git;
use crate::git::colocate;
use crate::git::config::{self, GitConfig};
use crate::git::index;
use crate::git::mapping::Mapping;
use crate::git::refs::GitState;

/// Explicit `HEAD` attachment preference for a colocated Git export (e.g. from
/// `ord switch` or `ord undo` reversing a switch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesiredHead {
    /// Attach `HEAD` to this full ref name (e.g. `refs/heads/feat/login`) when
    /// it points to the exported working-copy parent commit.
    Attached(Vec<u8>),
    /// Detach `HEAD` at the exported working-copy parent commit.
    Detached,
}

/// Cached per-invocation Git bridge and working-copy state shared across
/// command preparation, rendering, and completion so routine colocated
/// commands avoid repeating Git discovery, config reads, ref scans, mapping
/// replays, working-copy state loads, and bridge-mark loads.
#[derive(Debug, Default)]
pub struct BridgeContext {
    mapping: Option<(usize, Option<ObjectId>, Mapping)>,
    git: Option<Git>,
    config: Option<GitConfig>,
    git_state: Option<GitState>,
    wc_state: Option<WcState>,
    bridge_marked: Option<BTreeSet<Vec<u8>>>,
    desired_head: Option<DesiredHead>,
}

impl BridgeContext {
    /// Stores a [`Mapping`] keyed by the current `idx.git_syncs()` snapshot.
    pub fn set_mapping(&mut self, idx: &OpIndex, mapping: Mapping) {
        let syncs = idx.git_syncs();
        self.mapping = Some((syncs.len(), syncs.last().cloned(), mapping));
    }

    /// Returns the cached [`Mapping`] if `idx.git_syncs()` has not changed
    /// since it was cached.
    pub fn mapping(&self, idx: &OpIndex) -> Option<&Mapping> {
        let (count, last, mapping) = self.mapping.as_ref()?;
        let syncs = idx.git_syncs();
        (*count == syncs.len() && last.as_ref() == syncs.last()).then_some(mapping)
    }

    /// Takes the cached [`Mapping`] if `idx.git_syncs()` has not changed,
    /// clearing any stale entry.
    pub fn take_mapping(&mut self, idx: &OpIndex) -> Option<Mapping> {
        let fresh = self.mapping(idx).is_some();
        if fresh {
            self.mapping.take().map(|(_, _, mapping)| mapping)
        } else {
            self.mapping = None;
            None
        }
    }

    /// Returns the cached [`Git`] handle, if any.
    pub fn git(&self) -> Option<&Git> {
        self.git.as_ref()
    }

    /// Takes the cached [`Git`] handle, if any.
    pub fn take_git(&mut self) -> Option<Git> {
        self.git.take()
    }

    /// Stores a [`Git`] handle for reuse in this command.
    pub fn set_git(&mut self, git: Git) {
        self.git = Some(git);
    }

    /// Returns the cached [`GitConfig`], if any.
    pub fn config(&self) -> Option<&GitConfig> {
        self.config.as_ref()
    }

    /// Takes the cached [`GitConfig`], if any.
    pub fn take_config(&mut self) -> Option<GitConfig> {
        self.config.take()
    }

    /// Stores a [`GitConfig`] for reuse in this command.
    pub fn set_config(&mut self, config: GitConfig) {
        self.config = Some(config);
    }

    /// Returns the cached [`GitState`], if any.
    pub fn git_state(&self) -> Option<&GitState> {
        self.git_state.as_ref()
    }

    /// Takes the cached [`GitState`], if any.
    pub fn take_git_state(&mut self) -> Option<GitState> {
        self.git_state.take()
    }

    /// Stores a [`GitState`] for reuse in this command.
    pub fn set_git_state(&mut self, state: GitState) {
        self.git_state = Some(state);
    }

    /// Returns the cached [`WcState`], if any.
    pub fn wc_state(&self) -> Option<&WcState> {
        self.wc_state.as_ref()
    }

    /// Takes the cached [`WcState`], if any.
    pub fn take_wc_state(&mut self) -> Option<WcState> {
        self.wc_state.take()
    }

    /// Stores a [`WcState`] for reuse in this command.
    pub fn set_wc_state(&mut self, state: WcState) {
        self.wc_state = Some(state);
    }

    /// Returns the cached bridge-marked paths, if any.
    pub fn bridge_marked(&self) -> Option<&BTreeSet<Vec<u8>>> {
        self.bridge_marked.as_ref()
    }

    /// Stores bridge-marked paths for reuse in this command.
    pub fn set_bridge_marked(&mut self, marked: BTreeSet<Vec<u8>>) {
        self.bridge_marked = Some(marked);
    }

    /// Returns the explicit `HEAD` attachment preference for the next export, if any.
    pub fn desired_head(&self) -> Option<&DesiredHead> {
        self.desired_head.as_ref()
    }

    /// Takes the explicit `HEAD` attachment preference for the next export, if any.
    pub fn take_desired_head(&mut self) -> Option<DesiredHead> {
        self.desired_head.take()
    }

    /// Sets an explicit `HEAD` attachment preference for the next colocated Git export.
    pub fn set_desired_head(&mut self, head: DesiredHead) {
        self.desired_head = Some(head);
    }

    /// Clears the cached [`Mapping`].
    pub fn invalidate_mapping(&mut self) {
        self.mapping = None;
    }

    /// Clears the cached [`GitState`].
    pub fn invalidate_git_state(&mut self) {
        self.git_state = None;
    }

    /// Clears the cached [`WcState`].
    pub fn invalidate_wc_state(&mut self) {
        self.wc_state = None;
    }

    /// Clears state that a Git export mutates (`Mapping`, `GitState`, and
    /// `bridge_marked`).
    pub fn invalidate_after_export(&mut self) {
        self.mapping = None;
        self.git_state = None;
        self.bridge_marked = None;
    }
}

/// Reads the Git settings and sparse-checkout marks a Snapshot needs. A
/// Repository that isn't colocated, or whose bridge is off because Git is
/// missing or refused ownership, has only the Windows rule. `sparse_paths`
/// itself starts no Git process when sparse checkout is off.
pub fn git_wc_rules(repo: &Repo, ctx: Option<&mut BridgeContext>) -> Result<GitWcRules, CliError> {
    git_wc_rules_inner(repo, ctx, true)
}

/// Like [`git_wc_rules`], but strictly read-only: reuses a valid
/// `.ord/git/config-cache` without writing one on cache miss.
pub fn git_wc_rules_read_only(repo: &Repo) -> Result<GitWcRules, CliError> {
    git_wc_rules_inner(repo, None, false)
}

fn git_wc_rules_inner(
    repo: &Repo,
    mut ctx: Option<&mut BridgeContext>,
    write_cache_on_miss: bool,
) -> Result<GitWcRules, CliError> {
    let mut rules = GitWcRules::default();
    if !colocate::is_colocated(repo) {
        return Ok(rules);
    }
    let dot_git = colocate::validate_dot_git(repo.root())?;
    let cached = match ctx.as_deref().and_then(BridgeContext::config).cloned() {
        Some(cfg) => {
            colocate::validate_supported_layout(&cfg)?;
            Some(cfg)
        }
        None => config::read_cache_valid(repo)?,
    };
    let (git, cfg) = if let Some(cfg) = cached {
        rules.symlinks_as_files |= !cfg.symlinks;
        let sparse_file = dot_git
            .join("info")
            .join("sparse-checkout")
            .try_exists()
            .unwrap_or(false);
        if !cfg.sparse_checkout && !sparse_file {
            if let Some(ctx) = ctx.as_deref_mut() {
                if ctx.config().is_none() {
                    ctx.set_config(cfg);
                }
            }
            return Ok(rules);
        }
        let git = match ctx.as_deref_mut().and_then(BridgeContext::take_git) {
            Some(git) => git,
            None => match Git::find(repo.root()) {
                Ok(git) => git,
                Err(_) => return Ok(rules),
            },
        };
        (git, cfg)
    } else {
        let (git, cfg) = match ctx.as_deref_mut().and_then(BridgeContext::take_git) {
            Some(git) => match config::read(&git, repo) {
                Ok(cfg) => (git, cfg),
                Err(CliError::GitOwnershipRefused(_)) => return Ok(rules),
                Err(error) => return Err(error),
            },
            None => {
                let found = if write_cache_on_miss {
                    config::find_and_read(repo)
                } else {
                    config::find_and_read_read_only(repo)
                };
                match found {
                    Ok(config::FoundGitConfig::Ready(git, cfg)) => (git, *cfg),
                    Ok(config::FoundGitConfig::Unavailable(_))
                    | Err(CliError::GitOwnershipRefused(_)) => return Ok(rules),
                    Err(error) => return Err(error),
                }
            }
        };
        rules.symlinks_as_files |= !cfg.symlinks;
        (git, cfg)
    };
    let sparse = index::sparse_paths(&git, &cfg)?;
    if !sparse.is_empty() {
        let mut newly_loaded_bridge = None;
        let bridge = match ctx.as_deref().and_then(BridgeContext::bridge_marked) {
            Some(marked) => marked,
            None => newly_loaded_bridge.insert(index::bridge_marked(repo)?),
        };
        rules.sparse = sparse
            .into_iter()
            .filter(|path| !bridge.contains(path))
            .collect();
        if let (Some(ctx), Some(marked)) = (ctx.as_deref_mut(), newly_loaded_bridge) {
            ctx.set_bridge_marked(marked);
        }
    }
    if let Some(ctx) = ctx {
        ctx.set_git(git);
        ctx.set_config(cfg);
    }
    Ok(rules)
}

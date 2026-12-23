//! Cached per-invocation Git bridge and working-copy state shared across
//! pre-snapshot preparation, command rendering, and post-command export.

use std::collections::BTreeSet;

use pqvcs_kernel::hash::ObjectId;

use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::mapping::Mapping;
use crate::git::refs::GitState;
use crate::ops::OpIndex;
use crate::wc::state::WcState;

/// Cached per-invocation Git bridge and working-copy state shared across
/// preparation, command rendering, and export so routine colocated commands
/// avoid repeating Git discovery, config reads, ref scans, mapping replays,
/// working-copy state loads, and bridge-mark loads.
#[derive(Debug, Default)]
pub struct BridgeContext {
    mapping: Option<(usize, Option<ObjectId>, Mapping)>,
    git: Option<Git>,
    config: Option<GitConfig>,
    git_state: Option<GitState>,
    wc_state: Option<WcState>,
    bridge_marked: Option<BTreeSet<Vec<u8>>>,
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

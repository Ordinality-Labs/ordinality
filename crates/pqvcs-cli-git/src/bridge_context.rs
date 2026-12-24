//! Cached per-invocation Git bridge state and working-copy Git rules.

use std::collections::BTreeSet;
use std::path::PathBuf;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::git::binary::Git;
use crate::git::colocate::{self, BridgeConfig};
use crate::git::config::{self, GitConfig, ValidatedConfigCache};
use crate::git::index;
use crate::git::mapping::Mapping;
use crate::git::refs::GitState;
use crate::git::MAX_EXPORT_MARKER_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BridgeConfigProbe {
    Absent,
    NotRegular,
    Valid(BridgeConfig),
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportPendingProbe {
    Absent,
    Present { index_pending: bool },
    Fallback,
}

#[derive(Debug, Clone)]
enum ConfigCacheProbe {
    Valid(Box<ValidatedConfigCache>),
    Miss,
}

/// Per-command cache of colocated Git filesystem probes: `.ord/git/config`
/// metadata, validated `.git` directory presence, `.ord/git/export-pending`
/// status, and parsed `.ord/git/config-cache`.
///
/// Invalidated whenever a command performs a Git import or export mutation.
#[derive(Debug, Default)]
pub struct ColocatedProbe {
    bridge_config: Option<BridgeConfigProbe>,
    dot_git: Option<PathBuf>,
    export_pending: Option<ExportPendingProbe>,
    config_cache: Option<ConfigCacheProbe>,
}

impl ColocatedProbe {
    /// Clears all cached probe results after a Git import or export mutation.
    pub fn invalidate(&mut self) {
        self.bridge_config = None;
        self.dot_git = None;
        self.export_pending = None;
        self.config_cache = None;
    }

    fn probe_bridge_config(&mut self, repo: &Repo) -> BridgeConfigProbe {
        if let Some(cached) = self.bridge_config {
            return cached;
        }
        let state = match colocate::read_config(repo) {
            Ok(Some(cfg)) => BridgeConfigProbe::Valid(cfg),
            Ok(None) => BridgeConfigProbe::Absent,
            Err(CliError::GitData(".ord/git/config is not a regular file")) => {
                BridgeConfigProbe::NotRegular
            }
            Err(_) => BridgeConfigProbe::Fallback,
        };
        self.bridge_config = Some(state);
        state
    }

    /// Whether the repository is colocated (`.ord/git/config` is a regular file),
    /// probing `.ord/git/config` at most once per command.
    pub fn is_colocated(&mut self, repo: &Repo) -> bool {
        match self.probe_bridge_config(repo) {
            BridgeConfigProbe::Valid(_) => true,
            BridgeConfigProbe::Absent | BridgeConfigProbe::NotRegular => false,
            BridgeConfigProbe::Fallback => colocate::is_colocated(repo),
        }
    }

    /// Returns the parsed `.ord/git/config` metadata, reusing the cached probe
    /// when valid or absent.
    pub fn bridge_config(&mut self, repo: &Repo) -> Result<Option<BridgeConfig>, CliError> {
        match self.probe_bridge_config(repo) {
            BridgeConfigProbe::Valid(cfg) => Ok(Some(cfg)),
            BridgeConfigProbe::Absent => Ok(None),
            BridgeConfigProbe::NotRegular => {
                Err(CliError::GitData(".ord/git/config is not a regular file"))
            }
            BridgeConfigProbe::Fallback => colocate::read_config(repo),
        }
    }

    /// Validates `<repo.root()>/.git` as a real local directory at most once
    /// per command and returns its path.
    pub fn validate_dot_git(&mut self, repo: &Repo) -> Result<PathBuf, CliError> {
        if let Some(dot_git) = &self.dot_git {
            return Ok(dot_git.clone());
        }
        let dot_git = colocate::validate_dot_git(repo.root())?;
        self.dot_git = Some(dot_git.clone());
        Ok(dot_git)
    }

    fn probe_export_pending(&mut self, repo: &Repo) -> ExportPendingProbe {
        if let Some(cached) = self.export_pending {
            return cached;
        }
        let path = repo.dir().join("git").join(crate::git::sync::MARKER);
        let state = match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
            Ok(BoundedFile::NotFound) => ExportPendingProbe::Absent,
            Ok(BoundedFile::Bytes(bytes)) => ExportPendingProbe::Present {
                index_pending: bytes
                    .split(|byte| *byte == b'\n')
                    .any(|line| line == b"index = pending"),
            },
            Ok(BoundedFile::NotRegular | BoundedFile::TooLarge) | Err(_) => {
                ExportPendingProbe::Fallback
            }
        };
        self.export_pending = Some(state);
        state
    }

    /// Whether `.ord/git/export-pending` is currently present on disk, reusing
    /// the cached probe when possible.
    pub fn has_pending_export(&mut self, repo: &Repo) -> bool {
        match self.probe_export_pending(repo) {
            ExportPendingProbe::Absent => false,
            ExportPendingProbe::Present { .. } => true,
            ExportPendingProbe::Fallback => crate::git::sync::has_pending_export(repo),
        }
    }

    /// Whether `.ord/git/export-pending` records a pending Git index update,
    /// reusing the cached probe when possible and preserving exact error
    /// reporting on invalid marker files.
    pub fn pending_index_update(&mut self, repo: &Repo) -> Result<bool, CliError> {
        match self.probe_export_pending(repo) {
            ExportPendingProbe::Absent => Ok(false),
            ExportPendingProbe::Present { index_pending } => Ok(index_pending),
            ExportPendingProbe::Fallback => {
                let path = repo.dir().join("git").join(crate::git::sync::MARKER);
                match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
                    Ok(BoundedFile::Bytes(bytes)) => Ok(bytes
                        .split(|byte| *byte == b'\n')
                        .any(|line| line == b"index = pending")),
                    Ok(BoundedFile::NotFound) => Ok(false),
                    Ok(BoundedFile::NotRegular) => Err(CliError::GitData(
                        ".ord/git/export-pending is not a regular file",
                    )),
                    Ok(BoundedFile::TooLarge) => Err(CliError::GitData(
                        ".ord/git/export-pending exceeds size limit",
                    )),
                    Err(source) => Err(CliError::Io { path, source }),
                }
            }
        }
    }

    /// Validates and caches `.ord/git/config-cache` at most once per command,
    /// assuming `.git` has already been validated (or validating it once first).
    pub(crate) fn config_cache(
        &mut self,
        repo: &Repo,
    ) -> Result<Option<ValidatedConfigCache>, CliError> {
        self.validate_dot_git(repo)?;
        if let Some(cached) = &self.config_cache {
            return Ok(match cached {
                ConfigCacheProbe::Valid(valid) => Some((**valid).clone()),
                ConfigCacheProbe::Miss => None,
            });
        }
        let result = config::read_cache_valid_validated(repo)?;
        self.config_cache = Some(match &result {
            Some(valid) => ConfigCacheProbe::Valid(Box::new(valid.clone())),
            None => ConfigCacheProbe::Miss,
        });
        Ok(result)
    }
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
    probe: ColocatedProbe,
}

impl BridgeContext {
    /// Returns the cached [`ColocatedProbe`] for this command invocation.
    pub fn probe(&self) -> &ColocatedProbe {
        &self.probe
    }

    /// Returns a mutable handle to the cached [`ColocatedProbe`].
    pub fn probe_mut(&mut self) -> &mut ColocatedProbe {
        &mut self.probe
    }

    /// Invalidates the cached [`ColocatedProbe`].
    pub fn invalidate_probe(&mut self) {
        self.probe.invalidate();
    }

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

    /// Clears state that a Git export mutates (`Mapping`, `GitState`,
    /// `bridge_marked`, and [`ColocatedProbe`]).
    pub fn invalidate_after_export(&mut self) {
        self.mapping = None;
        self.git_state = None;
        self.bridge_marked = None;
        self.probe.invalidate();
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
    let colocated = match ctx.as_deref_mut() {
        Some(ctx) => ctx.probe_mut().is_colocated(repo),
        None => colocate::is_colocated(repo),
    };
    if !colocated {
        rules.colocated_git = Some(false);
        return Ok(rules);
    }
    let dot_git = match ctx.as_deref_mut() {
        Some(ctx) => ctx.probe_mut().validate_dot_git(repo)?,
        None => colocate::validate_dot_git(repo.root())?,
    };
    rules.colocated_git = Some(true);
    let cached = match ctx.as_deref().and_then(BridgeContext::config).cloned() {
        Some(cfg) => {
            colocate::validate_supported_layout(&cfg)?;
            Some((cfg, None))
        }
        None => match ctx.as_deref_mut() {
            Some(ctx) => ctx
                .probe_mut()
                .config_cache(repo)?
                .map(|valid| (valid.config, valid.git_version)),
            None => config::read_cache_valid_validated(repo)?
                .map(|valid| (valid.config, valid.git_version)),
        },
    };
    let (git, cfg) = if let Some((cfg, git_version)) = cached {
        let cached_git = git_version.and_then(|(exe, version)| {
            let root = std::path::absolute(repo.root()).ok()?;
            Git::from_cached_version(root, exe, version)
        });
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
                if ctx.git().is_none() {
                    if let Some(git) = cached_git {
                        ctx.set_git(git);
                    }
                }
            }
            return Ok(rules);
        }
        let git = match ctx
            .as_deref_mut()
            .and_then(BridgeContext::take_git)
            .or(cached_git)
        {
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

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::git::binary::test_support::TestDir;
    use pqvcs_cli_core::repo::Repo;
    use pqvcs_kernel::crypto::Profile;
    use pqvcs_kernel::git::ObjectFormat;
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::{BridgeContext, ColocatedProbe};

    #[test]
    fn colocated_probe_caches_and_invalidates_export_pending_and_config() {
        let dir = TestDir::new("colocated-probe");
        let root = dir.path().join("wc");
        fs::create_dir_all(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

        let mut ctx = BridgeContext::default();
        assert!(!ctx.probe_mut().is_colocated(&repo));
        assert_eq!(ctx.probe_mut().bridge_config(&repo).unwrap(), None);
        assert!(!ctx.probe_mut().has_pending_export(&repo));
        assert!(!ctx.probe_mut().pending_index_update(&repo).unwrap());

        // Create .git, .ord/git/config, and .ord/git/export-pending on disk.
        // Without invalidation, the cached probe still returns the cached values.
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(repo.dir().join("git")).unwrap();
        fs::write(
            repo.dir().join("git").join("config"),
            b"format = 1\nobject_format = sha1\n",
        )
        .unwrap();
        fs::write(
            repo.dir().join("git").join("export-pending"),
            b"sync = sha384:00\nfrom = none\nindex = pending\n",
        )
        .unwrap();
        assert!(!ctx.probe_mut().is_colocated(&repo));
        assert!(!ctx.probe_mut().has_pending_export(&repo));

        // After invalidation, the probe observes the new on-disk state.
        ctx.invalidate_probe();
        assert!(ctx.probe_mut().is_colocated(&repo));
        assert_eq!(
            ctx.probe_mut()
                .bridge_config(&repo)
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha1
        );
        assert_eq!(
            ctx.probe_mut().validate_dot_git(&repo).unwrap(),
            root.join(".git")
        );
        assert!(ctx.probe_mut().has_pending_export(&repo));
        assert!(ctx.probe_mut().pending_index_update(&repo).unwrap());

        // invalidate_after_export also clears the probe.
        fs::remove_file(repo.dir().join("git").join("export-pending")).unwrap();
        assert!(ctx.probe_mut().has_pending_export(&repo));
        ctx.invalidate_after_export();
        assert!(!ctx.probe_mut().has_pending_export(&repo));
        assert!(!ctx.probe_mut().pending_index_update(&repo).unwrap());
    }

    #[test]
    fn colocated_probe_preserves_non_regular_marker_error() {
        let dir = TestDir::new("colocated-probe-non-regular");
        let root = dir.path().join("wc");
        fs::create_dir_all(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        fs::create_dir_all(repo.dir().join("git").join("export-pending")).unwrap();

        let mut probe = ColocatedProbe::default();
        // A directory is not a file, matching sync::marker_exists.
        assert!(!probe.has_pending_export(&repo));
        // pending_index_update still fails closed with GitData.
        let err = probe.pending_index_update(&repo).unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "unexpected error: {err}"
        );
    }
}

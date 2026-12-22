use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::{colocate, config, index};
use crate::repo::Repo;

/// Git's working-copy rules for one Snapshot (Requirements 11.1, 11.3).
pub(super) struct GitWcRules {
    /// Read a plain file whose bytes equal a symlink's target back as that
    /// symlink: always on Windows, elsewhere when `core.symlinks` is false.
    pub(super) symlinks_as_files: bool,
    /// Skip-worktree paths Git's sparse checkout marked, excluding the
    /// Bridge's own marks.
    pub(super) sparse: Vec<Vec<u8>>,
}

/// Reads the Git settings and sparse-checkout marks a Snapshot needs. A
/// Repository that isn't colocated, or whose bridge is off because Git is
/// missing or refused ownership, has only the Windows rule. `sparse_paths`
/// itself starts no Git process when sparse checkout is off.
pub(super) fn git_wc_rules(
    repo: &Repo,
    mut ctx: Option<&mut crate::commands::BridgeContext>,
) -> Result<GitWcRules, CliError> {
    let mut rules = GitWcRules {
        symlinks_as_files: cfg!(windows),
        sparse: Vec::new(),
    };
    if !colocate::is_colocated(repo) {
        return Ok(rules);
    }
    let cached = ctx
        .as_deref()
        .and_then(crate::commands::BridgeContext::config)
        .cloned()
        .or_else(|| config::read_cache_valid(repo));
    let (git, cfg) = if let Some(cfg) = cached {
        rules.symlinks_as_files |= !cfg.symlinks;
        let sparse_file = repo
            .root()
            .join(".git/info/sparse-checkout")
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
        let git = match ctx
            .as_deref_mut()
            .and_then(crate::commands::BridgeContext::take_git)
        {
            Some(git) => git,
            None => match Git::find(repo.root()) {
                Ok(git) => git,
                Err(_) => return Ok(rules),
            },
        };
        (git, cfg)
    } else {
        let git = match ctx
            .as_deref_mut()
            .and_then(crate::commands::BridgeContext::take_git)
        {
            Some(git) => git,
            None => match Git::find(repo.root()) {
                Ok(git) => git,
                Err(_) => return Ok(rules),
            },
        };
        let cfg = match config::read(&git, repo) {
            Ok(cfg) => cfg,
            Err(CliError::GitOwnershipRefused(_)) => return Ok(rules),
            Err(error) => return Err(error),
        };
        rules.symlinks_as_files |= !cfg.symlinks;
        (git, cfg)
    };
    let sparse = index::sparse_paths(&git, &cfg)?;
    if !sparse.is_empty() {
        let mut newly_loaded_bridge = None;
        let bridge = match ctx
            .as_deref()
            .and_then(crate::commands::BridgeContext::bridge_marked)
        {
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

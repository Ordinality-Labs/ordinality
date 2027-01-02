//! Shared CLI startup state reused across alias expansion, UI preference
//! loading, fast-path execution, and standard command dispatch.

use std::path::{Path, PathBuf};

use pqvcs_cli_runtime::term::UiPreferences;

use crate::commands::RunContext;
use crate::prefs::{
    global_preferences_path, read_preferences_if_exists, LayeredPreferences, Preferences,
};
use crate::repo::Repo;
use crate::term::{ColorChoice, Presentation, TimeChoice, Verbosity};
use crate::CliError;

/// Returns whether explicit CLI flags already determine every `ui.*` setting
/// consulted by [`Presentation::resolve_with_prefs`] (color, pager, and
/// timestamp format), allowing startup to skip eager preference file reads.
pub(super) fn cli_flags_decide_ui_prefs(
    color: Option<ColorChoice>,
    no_pager: bool,
    time: Option<TimeChoice>,
    verbosity: Verbosity,
) -> bool {
    matches!(color, Some(ColorChoice::Always | ColorChoice::Never))
        && (no_pager || verbosity.is_quiet())
        && time.is_some()
}

#[cfg(test)]
thread_local! {
    static STARTUP_UI_PREFS_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_startup_ui_prefs_loads() {
    STARTUP_UI_PREFS_LOADS.with(|c| c.set(0));
}

#[cfg(test)]
pub(super) fn startup_ui_prefs_loads() -> usize {
    STARTUP_UI_PREFS_LOADS.with(std::cell::Cell::get)
}

/// Controls whether CLI startup performs repository discovery and preference
/// loading before command dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartupPrefsMode {
    /// Skip both repository discovery and preference loading (`version`, `completions`).
    None,
    /// Skip repository discovery and load only global user preferences (`init`, `clone`).
    GlobalOnly,
    /// Discover the nearest repository and load layered (global + local) preferences.
    Repository,
}

#[derive(Default)]
pub(super) struct StartupUiContext {
    pub(super) ui_prefs: UiPreferences,
    pub(super) resolved_ctx: Option<RunContext>,
}

struct CachedStartupResolution {
    change_dir: Vec<PathBuf>,
    repository: Option<PathBuf>,
    ctx: RunContext,
    layered_prefs: Option<LayeredPreferences>,
}

/// Per-invocation startup cache shared across alias expansion, UI preference
/// loading, and command dispatch so working-directory lookup, ancestor `.ord`
/// discovery, and preference file reads run at most once on the common path.
#[derive(Default)]
pub(super) struct StartupState {
    caller_cwd: Option<PathBuf>,
    cached: Option<CachedStartupResolution>,
}

impl StartupState {
    pub(super) fn new(caller_cwd: Option<&Path>) -> Self {
        Self {
            caller_cwd: caller_cwd.map(Path::to_path_buf),
            cached: None,
        }
    }

    pub(super) fn resolve_caller_cwd(&mut self) -> Result<&Path, CliError> {
        if self.caller_cwd.is_none() {
            let cwd = std::env::current_dir().map_err(|source| CliError::Io {
                path: PathBuf::from("<current directory>"),
                source,
            })?;
            self.caller_cwd = Some(cwd);
        }
        Ok(self.caller_cwd.as_deref().unwrap_or_else(|| Path::new("")))
    }

    pub(super) fn cache_alias_resolution(
        &mut self,
        change_dir: Vec<PathBuf>,
        repository: Option<PathBuf>,
        ctx: RunContext,
        layered_prefs: LayeredPreferences,
    ) {
        self.cached = Some(CachedStartupResolution {
            change_dir,
            repository,
            ctx,
            layered_prefs: Some(layered_prefs),
        });
    }

    /// Takes a previously cached [`RunContext`] if and only if it was resolved
    /// for the exact same `(-C, -R)` flags; otherwise drops any stale cache.
    pub(super) fn take_matching_context(
        &mut self,
        change_dir: &[PathBuf],
        repository: Option<&Path>,
    ) -> Option<RunContext> {
        let matches = self.cached.as_ref().is_some_and(|entry| {
            entry.change_dir == change_dir && entry.repository.as_deref() == repository
        });
        if matches {
            self.cached.take().map(|entry| entry.ctx)
        } else {
            if let Some(stale) = self.cached.take() {
                stale.ctx.invalidate_repo_cache();
            }
            None
        }
    }

    /// Loads UI preferences and resolves [`RunContext`] according to `mode`,
    /// reusing cached startup results when `(-C, -R)` flags match and
    /// invalidating stale cache entries when alias expansion or trailing flags
    /// changed `-C` or `-R`.
    pub(super) fn load_ui_preferences(
        &mut self,
        change_dir: &[PathBuf],
        repository: Option<&Path>,
        mode: StartupPrefsMode,
    ) -> StartupUiContext {
        #[cfg(test)]
        STARTUP_UI_PREFS_LOADS.with(|c| c.set(c.get().saturating_add(1)));

        if mode == StartupPrefsMode::None || (!change_dir.is_empty() && repository.is_some()) {
            if let Some(stale) = self.cached.take() {
                stale.ctx.invalidate_repo_cache();
            }
            return StartupUiContext::default();
        }

        let matches_cached = self.cached.as_ref().is_some_and(|entry| {
            entry.change_dir == change_dir && entry.repository.as_deref() == repository
        });
        if matches_cached && let Some(entry) = self.cached.take() {
            return match mode {
                StartupPrefsMode::Repository => {
                    let ui_prefs = entry
                        .layered_prefs
                        .as_ref()
                        .map(UiPreferences::from_layered)
                        .unwrap_or_default();
                    StartupUiContext {
                        ui_prefs,
                        resolved_ctx: Some(entry.ctx),
                    }
                }
                StartupPrefsMode::GlobalOnly => {
                    entry.ctx.invalidate_repo_cache();
                    attach_global_only_preferences(entry.ctx, entry.layered_prefs)
                }
                StartupPrefsMode::None => StartupUiContext::default(),
            };
        }

        if let Some(stale) = self.cached.take() {
            stale.ctx.invalidate_repo_cache();
        }
        let Ok(cwd) = self.resolve_caller_cwd() else {
            return StartupUiContext::default();
        };
        let Ok(ctx) = RunContext::resolve_from(cwd, change_dir, repository) else {
            return StartupUiContext::default();
        };

        match mode {
            StartupPrefsMode::None => StartupUiContext::default(),
            StartupPrefsMode::GlobalOnly => attach_global_only_preferences(ctx, None),
            StartupPrefsMode::Repository => {
                let (ctx, repo_dir) = discover_and_attach(ctx);
                let fallback_match_path =
                    (!ctx.repo_dir().as_os_str().is_empty()).then_some(ctx.repo_dir());
                match LayeredPreferences::load_with_match_path(
                    repo_dir.as_deref(),
                    fallback_match_path,
                ) {
                    Ok(layered) => {
                        let ui_prefs = UiPreferences::from_layered(&layered);
                        let ctx = ctx.with_layered_preferences(repo_dir, layered);
                        StartupUiContext {
                            ui_prefs,
                            resolved_ctx: Some(ctx),
                        }
                    }
                    Err(_) => StartupUiContext {
                        ui_prefs: UiPreferences::default(),
                        resolved_ctx: Some(ctx),
                    },
                }
            }
        }
    }

    /// Loads global-only UI preferences onto a directory-free [`RunContext`]
    /// without querying the process working directory (`std::env::current_dir`),
    /// reusing any alias-cached global layer when `(-C, -R)` are absent.
    pub(super) fn load_global_ui_preferences_without_directory(&mut self) -> StartupUiContext {
        #[cfg(test)]
        STARTUP_UI_PREFS_LOADS.with(|c| c.set(c.get().saturating_add(1)));

        let matches_cached = self
            .cached
            .as_ref()
            .is_some_and(|entry| entry.change_dir.is_empty() && entry.repository.is_none());
        if matches_cached && let Some(entry) = self.cached.take() {
            entry.ctx.invalidate_repo_cache();
            return attach_global_only_preferences(entry.ctx, entry.layered_prefs);
        }
        if let Some(stale) = self.cached.take() {
            stale.ctx.invalidate_repo_cache();
        }
        let ctx = RunContext::without_directory(Presentation::plain());
        attach_global_only_preferences(ctx, None)
    }
}

fn attach_global_only_preferences(
    ctx: RunContext,
    cached_layered: Option<LayeredPreferences>,
) -> StartupUiContext {
    let match_path = (!ctx.repo_dir().as_os_str().is_empty()).then(|| ctx.repo_dir().to_path_buf());
    if let Some(layered) = cached_layered {
        let global_only = LayeredPreferences::from_layers_with_context(
            layered.global().clone(),
            Preferences::new(),
            match_path.as_deref(),
            &[],
        );
        let ui_prefs = UiPreferences::from_layered(&global_only);
        let ctx = if global_preferences_path().is_ok() {
            ctx.with_layered_preferences(None, global_only)
        } else {
            ctx
        };
        return StartupUiContext {
            ui_prefs,
            resolved_ctx: Some(ctx),
        };
    }
    match global_preferences_path().and_then(|path| read_preferences_if_exists(&path)) {
        Ok(global) => {
            let layered = LayeredPreferences::from_layers_with_context(
                global,
                Preferences::new(),
                match_path.as_deref(),
                &[],
            );
            let ui_prefs = UiPreferences::from_layered(&layered);
            let ctx = ctx.with_layered_preferences(None, layered);
            StartupUiContext {
                ui_prefs,
                resolved_ctx: Some(ctx),
            }
        }
        Err(_) => StartupUiContext {
            ui_prefs: UiPreferences::default(),
            resolved_ctx: Some(ctx),
        },
    }
}

pub(super) fn discover_and_attach(ctx: RunContext) -> (RunContext, Option<PathBuf>) {
    match Repo::discover_repo_with_handoff(ctx.repo_dir()) {
        Ok(Some((discovered, handoff))) => {
            let repo_dir = discovered.repo_dir.clone();
            (
                ctx.with_verified_discovered_repo(Some((discovered, handoff))),
                Some(repo_dir),
            )
        }
        Ok(None) => (ctx.with_verified_discovered_repo(None), None),
        Err(_) => (ctx, None),
    }
}

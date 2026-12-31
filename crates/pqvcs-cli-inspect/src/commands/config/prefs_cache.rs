//! Cache-aware preference loading helpers for `ord config list` and `ord config get`.

use std::path::Path;

use crate::commands::RunContext;
use crate::error::CliError;
use crate::prefs::{
    global_preferences_path, local_preferences_path, read_local_preferences_if_exists,
    read_preferences_if_exists, Preferences,
};

pub(super) fn load_global_preferences(ctx: &RunContext) -> Result<Preferences, CliError> {
    let global_path = global_preferences_path()?;
    match ctx.cached_global_preferences() {
        Some(prefs) => Ok(prefs),
        None => read_preferences_if_exists(&global_path),
    }
}

pub(super) fn load_local_preferences(
    ctx: &RunContext,
    repo_dir: &Path,
) -> Result<Preferences, CliError> {
    match ctx.cached_local_preferences(repo_dir) {
        Some(prefs) => Ok(prefs),
        None => read_local_preferences_if_exists(&local_preferences_path(repo_dir)),
    }
}

//! `ord doctor [--json]`: checks local environment, device key store,
//! preferences, Git binary/colocation, and repository health.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::colocate;
use crate::json::{self, Json};
use crate::keys::ensure_key_store_outside_repo;
use crate::ops::OpIndex;
use crate::prefs::{global_preferences_path, LayeredPreferences, PrefKey};
use crate::repo::{LockMode, Repo};
use crate::term::print_direct;

/// Arguments of `ord doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckStatus {
    Ok,
    Warn,
    Error,
    Info,
}

impl CheckStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Info => "info",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Info => "info",
        }
    }
}

#[derive(Debug)]
struct DoctorCheck {
    name: &'static str,
    status: CheckStatus,
    message: String,
}

/// Runs environment and repository health checks without mutating repository
/// state or requiring an initialized `.ord` repository.
pub fn doctor(args: &DoctorArgs, ctx: &RunContext) -> Result<(), CliError> {
    let presentation = ctx.presentation();
    let work_dir = ctx.repo_dir();
    presentation.verbose(&format!(
        "running doctor in {}",
        escape(work_dir.as_os_str().as_encoded_bytes())
    ));

    let mut checks = Vec::with_capacity(4);

    // 1. Device key store check.
    let key_store = match KeyStore::device_default() {
        Ok(store) => {
            let dir_display = escape(store.dir().as_os_str().as_encoded_bytes());
            let message = match fs::metadata(store.dir()) {
                Ok(meta) if meta.is_dir() => {
                    format!("device key store directory ready at {dir_display}")
                }
                Ok(_) => {
                    checks.push(DoctorCheck {
                        name: "keystore",
                        status: CheckStatus::Error,
                        message: format!("device key store path is not a directory: {dir_display}"),
                    });
                    return emit_report(args, ctx, false, &checks);
                }
                Err(_) => {
                    format!("device key store path {dir_display} (will be created on first init)")
                }
            };
            checks.push(DoctorCheck {
                name: "keystore",
                status: CheckStatus::Ok,
                message,
            });
            Some(store)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "keystore",
                status: CheckStatus::Error,
                message: err.to_string(),
            });
            None
        }
    };

    // 2. Repository discovery and health check.
    let mut in_repository = false;
    let mut discovered_repo_dir: Option<PathBuf> = None;
    let mut opened_repo: Option<Repo> = None;

    match Repo::discover_dir(work_dir) {
        Ok(None) => {
            checks.push(DoctorCheck {
                name: "repository",
                status: CheckStatus::Info,
                message: "not inside an ord repository".to_owned(),
            });
        }
        Ok(Some(repo_dir)) => {
            in_repository = true;
            discovered_repo_dir = Some(repo_dir);
            match Repo::open(work_dir, LockMode::Read) {
                Ok(repo) => {
                    let root_display = escape(repo.root().as_os_str().as_encoded_bytes());
                    let key_outside = match &key_store {
                        Some(store) => ensure_key_store_outside_repo(repo.root(), store),
                        None => Ok(()),
                    };
                    match (key_outside, OpIndex::open_read_only(&repo)) {
                        (Err(err), _) => {
                            checks.push(DoctorCheck {
                                name: "repository",
                                status: CheckStatus::Error,
                                message: format!("repository at {root_display}: {err}"),
                            });
                        }
                        (Ok(()), Err(err)) => {
                            checks.push(DoctorCheck {
                                name: "repository",
                                status: CheckStatus::Error,
                                message: format!("repository at {root_display}: {err}"),
                            });
                        }
                        (Ok(()), Ok((idx, _))) => {
                            let profile = match repo.config().profile {
                                Profile::Default => "default",
                                Profile::Strict => "strict",
                            };
                            let hash = repo.config().hash.name();
                            let ops = idx.ops().len();
                            checks.push(DoctorCheck {
                                name: "repository",
                                status: CheckStatus::Ok,
                                message: format!(
                                    "healthy at {root_display} (profile={profile}, hash={hash}, ops={ops})"
                                ),
                            });
                        }
                    }
                    opened_repo = Some(repo);
                }
                Err(err) => {
                    checks.push(DoctorCheck {
                        name: "repository",
                        status: CheckStatus::Error,
                        message: err.to_string(),
                    });
                }
            }
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "repository",
                status: CheckStatus::Error,
                message: err.to_string(),
            });
        }
    }

    // 3. Preferences check.
    if presentation.is_verbose() {
        if let Ok(path) = global_preferences_path() {
            presentation.verbose(&format!(
                "global preferences path: {}",
                escape(path.as_os_str().as_encoded_bytes())
            ));
        }
    }
    match LayeredPreferences::load(discovered_repo_dir.as_deref()) {
        Ok(layered) => {
            let count = layered.effective_entries().len();
            let has_name = layered.configured_get(&PrefKey::UserName).is_some();
            let has_email = layered.configured_get(&PrefKey::UserEmail).is_some();
            let identity = match (has_name, has_email) {
                (true, true) => "user.name and user.email configured",
                (true, false) => "user.name configured, user.email unset",
                (false, true) => "user.name unset, user.email configured",
                (false, false) => "user.name and user.email unset",
            };
            checks.push(DoctorCheck {
                name: "preferences",
                status: CheckStatus::Ok,
                message: format!("valid ({count} configured entries; {identity})"),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "preferences",
                status: CheckStatus::Error,
                message: err.to_string(),
            });
        }
    }

    // 4. Git binary and colocation check.
    let git_search_dir = opened_repo.as_ref().map_or(work_dir, |repo| repo.root());
    match Git::find(git_search_dir) {
        Ok(_) => {
            let message = match &opened_repo {
                Some(repo) if colocate::is_colocated(repo) => {
                    "Git binary available; colocation active".to_owned()
                }
                Some(_) => "Git binary available; colocation inactive".to_owned(),
                None => "Git binary available".to_owned(),
            };
            checks.push(DoctorCheck {
                name: "git",
                status: CheckStatus::Ok,
                message,
            });
        }
        Err(unavailable) => {
            let message = match &opened_repo {
                Some(repo) if colocate::is_colocated(repo) => {
                    format!("Git unavailable ({}); colocation is enabled", unavailable.0)
                }
                _ => format!("Git unavailable ({})", unavailable.0),
            };
            checks.push(DoctorCheck {
                name: "git",
                status: CheckStatus::Warn,
                message,
            });
        }
    }

    emit_report(args, ctx, in_repository, &checks)
}

fn emit_report(
    args: &DoctorArgs,
    ctx: &RunContext,
    in_repository: bool,
    checks: &[DoctorCheck],
) -> Result<(), CliError> {
    let healthy = !checks.iter().any(|c| c.status == CheckStatus::Error);
    if args.json {
        let items: Vec<Json> = checks
            .iter()
            .map(|c| {
                Json::Object(vec![
                    ("name", Json::text(c.name)),
                    ("status", Json::text(c.status.as_str())),
                    ("message", Json::text(c.message.clone())),
                ])
            })
            .collect();
        let data = Json::Object(vec![
            ("healthy", Json::Bool(healthy)),
            ("in_repository", Json::Bool(in_repository)),
            ("checks", Json::Array(items)),
        ]);
        return print_direct(&json::success("doctor", data));
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let mut out = String::new();
    for check in checks {
        if presentation.is_quiet() && matches!(check.status, CheckStatus::Info | CheckStatus::Warn)
        {
            continue;
        }
        let tag = format!("[{}]", check.status.label());
        let styled_tag = match check.status {
            CheckStatus::Ok => style.ok(&tag),
            CheckStatus::Warn => style.warning(&tag),
            CheckStatus::Error => style.conflict(&tag),
            CheckStatus::Info => style.dim(&tag),
        };
        let _ = writeln!(
            out,
            "{styled_tag} {}: {}",
            style.header(check.name),
            check.message
        );
    }
    print_direct(&out)
}

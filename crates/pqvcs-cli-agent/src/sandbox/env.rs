//! Environment scrubbing for sandboxed `ord agent` child processes.
//!
//! By default in sandboxed modes (`strict` and `workspace`), all inherited host
//! environment variables are cleared before child launch. Only minimal OS
//! runtime variables, explicitly allowlisted names (`--allow-env` /
//! `agent.allow_env`), the approved temporary directory, and the three run
//! variables (`ORD_AGENT_RUN`, `ORD_AGENT_KEY`, `ORD_AGENT_ON_SCOPE_VIOLATION`)
//! are passed to the child.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use pqvcs_cli_core::prefs::SandboxMode;
use pqvcs_kernel::crypto::SecretKey;

use crate::error::CliError;
use crate::keys::{AGENT_KEY_VAR, AGENT_ON_SCOPE_VIOLATION_VAR, AGENT_RUN_VAR};
use crate::prefs::{
    BlastRadiusBudget, ScopeViolationAction, AGENT_MAX_BYTES_VAR, AGENT_MAX_FILES_VAR,
    AGENT_MAX_LINES_VAR,
};

/// Minimal non-secret runtime variables preserved on Unix in sandboxed runs.
#[cfg(unix)]
const UNIX_MINIMAL_RUNTIME_VARS: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "USER",
    "LOGNAME",
    "SHELL",
    "ORD_NON_INTERACTIVE",
    "ORD_GIT_BIN",
];

/// Minimal non-secret runtime variables preserved on Windows in sandboxed runs.
///
/// Includes `LOCALAPPDATA` so child `ord` processes can resolve
/// `default_key_dir()` when `ORD_KEY_DIR` is scrubbed (mirroring `HOME` on
/// Unix), while `ORD_KEY_DIR` / `PQVCS_KEY_DIR` remain scrubbed and the device
/// key store remains protected by the OS sandbox.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WINDOWS_MINIMAL_RUNTIME_VARS: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "OS",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "LOCALAPPDATA",
    "ORD_NON_INTERACTIVE",
    "ORD_GIT_BIN",
];

/// Fallback minimal runtime variables for other platforms.
#[cfg(not(any(unix, windows)))]
const FALLBACK_MINIMAL_RUNTIME_VARS: &[&str] = &["PATH", "LANG", "TERM", "TZ"];

/// Applies the `ORD_AGENT_*` run variables on top of an unconfined
/// command's inherited environment (`--sandbox off`).
pub(crate) fn apply_unconfined_run_env(
    cmd: &mut Command,
    run: &[u8; 16],
    secret: &SecretKey,
    on_scope_violation: ScopeViolationAction,
    budget: BlastRadiusBudget,
) -> Result<(), CliError> {
    cmd.env(AGENT_RUN_VAR, hex::encode(run))
        .env(AGENT_KEY_VAR, secret.to_text()?.as_str())
        .env(AGENT_ON_SCOPE_VIOLATION_VAR, on_scope_violation.as_str());
    for (var, limit) in [
        (AGENT_MAX_FILES_VAR, budget.max_files),
        (AGENT_MAX_LINES_VAR, budget.max_lines),
        (AGENT_MAX_BYTES_VAR, budget.max_bytes),
    ] {
        match limit {
            Some(value) => {
                cmd.env(var, value.to_string());
            }
            None => {
                cmd.env_remove(var);
            }
        }
    }
    Ok(())
}

/// Computes the scrubbed environment key/value pairs for a sandboxed child
/// process, consulting [`pqvcs_cli_core::env::var_os`] so test overlays are
/// respected without reading host secrets.
pub(crate) fn build_scrubbed_env(
    mode: SandboxMode,
    allow_env: &[String],
    temp_dir: &Path,
    workspace_root: &Path,
    proxy_addr: Option<&str>,
) -> Vec<(String, OsString)> {
    #[cfg(windows)]
    {
        build_scrubbed_env_windows(mode, allow_env, temp_dir, workspace_root, proxy_addr)
    }
    #[cfg(not(windows))]
    {
        build_scrubbed_env_unix(mode, allow_env, temp_dir, workspace_root, proxy_addr)
    }
}

#[cfg(not(windows))]
fn build_scrubbed_env_unix(
    mode: SandboxMode,
    allow_env: &[String],
    temp_dir: &Path,
    workspace_root: &Path,
    proxy_addr: Option<&str>,
) -> Vec<(String, OsString)> {
    let mut pairs: Vec<(String, OsString)> = Vec::new();
    let mut push_unique = |name: &str, value: OsString| {
        if let Some((_, existing)) = pairs.iter_mut().find(|(k, _)| k == name) {
            *existing = value;
        } else {
            pairs.push((name.to_owned(), value));
        }
    };

    #[cfg(unix)]
    let runtime_vars = UNIX_MINIMAL_RUNTIME_VARS;
    #[cfg(not(unix))]
    let runtime_vars = FALLBACK_MINIMAL_RUNTIME_VARS;

    for &var in runtime_vars {
        if let Some(val) = pqvcs_cli_core::env::var_os(var) {
            push_unique(var, val);
        }
    }

    // Set HOME to a safe non-secret location in strict mode, or preserve HOME
    // in workspace mode (the OS sandbox still blocks key store reads).
    #[cfg(unix)]
    {
        if mode == SandboxMode::Strict {
            push_unique("HOME", workspace_root.as_os_str().to_os_string());
        } else if let Some(home) = pqvcs_cli_core::env::var_os("HOME") {
            push_unique("HOME", home);
        }
        push_unique("TMPDIR", temp_dir.as_os_str().to_os_string());
    }
    #[cfg(not(unix))]
    {
        let _ = (mode, workspace_root);
        push_unique("TMPDIR", temp_dir.as_os_str().to_os_string());
    }

    if let Some(addr) = proxy_addr {
        let url = OsString::from(format!("http://{addr}"));
        push_unique("HTTP_PROXY", url.clone());
        push_unique("HTTPS_PROXY", url.clone());
        push_unique("http_proxy", url.clone());
        push_unique("https_proxy", url);
    }

    for name in allow_env {
        if let Some(val) = pqvcs_cli_core::env::var_os(name) {
            push_unique(name, val);
        }
    }

    pairs
}

/// Computes the Windows scrubbed environment using case-insensitive key
/// deduplication. Compiled on all platforms so Windows allowlist behavior is
/// unit-tested in cross-platform CI.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_scrubbed_env_windows(
    mode: SandboxMode,
    allow_env: &[String],
    temp_dir: &Path,
    workspace_root: &Path,
    proxy_addr: Option<&str>,
) -> Vec<(String, OsString)> {
    let mut pairs: Vec<(String, OsString)> = Vec::new();
    let mut push_unique = |name: &str, value: OsString| {
        if let Some((_, existing)) = pairs.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
            *existing = value;
        } else {
            pairs.push((name.to_owned(), value));
        }
    };

    for &var in WINDOWS_MINIMAL_RUNTIME_VARS {
        if let Some(val) = pqvcs_cli_core::env::var_os(var) {
            push_unique(var, val);
        }
    }

    // Set USERPROFILE to a safe non-secret location in strict mode, or preserve
    // USERPROFILE in workspace mode (the OS sandbox still blocks key store reads).
    if mode == SandboxMode::Strict {
        push_unique("USERPROFILE", workspace_root.as_os_str().to_os_string());
    } else if let Some(profile) = pqvcs_cli_core::env::var_os("USERPROFILE") {
        push_unique("USERPROFILE", profile);
    }
    push_unique("TEMP", temp_dir.as_os_str().to_os_string());
    push_unique("TMP", temp_dir.as_os_str().to_os_string());

    if let Some(addr) = proxy_addr {
        let url = OsString::from(format!("http://{addr}"));
        push_unique("HTTP_PROXY", url.clone());
        push_unique("HTTPS_PROXY", url);
    }

    for name in allow_env {
        if let Some(val) = pqvcs_cli_core::env::var_os(name) {
            push_unique(name, val);
        }
    }

    pairs
}

/// Clears `cmd`'s inherited environment and applies the scrubbed environment
/// together with `ORD_AGENT_RUN`, `ORD_AGENT_KEY`, and
/// `ORD_AGENT_ON_SCOPE_VIOLATION`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_sandboxed_env(
    cmd: &mut Command,
    mode: SandboxMode,
    allow_env: &[String],
    temp_dir: &Path,
    workspace_root: &Path,
    proxy_addr: Option<&str>,
    run: &[u8; 16],
    secret: &SecretKey,
    on_scope_violation: ScopeViolationAction,
    budget: BlastRadiusBudget,
) -> Result<(), CliError> {
    cmd.env_clear();
    for (name, val) in build_scrubbed_env(mode, allow_env, temp_dir, workspace_root, proxy_addr) {
        cmd.env(name, val);
    }
    apply_unconfined_run_env(cmd, run, secret, on_scope_violation, budget)
}

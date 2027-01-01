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
#[cfg_attr(windows, allow(dead_code))]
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

/// Computes the complete Windows sandboxed environment key/value pairs,
/// combining [`build_scrubbed_env_windows`] with `ORD_AGENT_RUN`,
/// `ORD_AGENT_KEY`, `ORD_AGENT_ON_SCOPE_VIOLATION`, and `ORD_AGENT_MAX_*`.
#[cfg_attr(not(windows), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_sandboxed_env_pairs_windows(
    mode: SandboxMode,
    allow_env: &[String],
    temp_dir: &Path,
    workspace_root: &Path,
    proxy_addr: Option<&str>,
    run: &[u8; 16],
    secret: &SecretKey,
    on_scope_violation: ScopeViolationAction,
    budget: BlastRadiusBudget,
) -> Result<Vec<(String, OsString)>, CliError> {
    let mut pairs =
        build_scrubbed_env_windows(mode, allow_env, temp_dir, workspace_root, proxy_addr);
    let set_var = |pairs: &mut Vec<(String, OsString)>, name: &str, value: OsString| {
        if let Some((_, existing)) = pairs.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
            *existing = value;
        } else {
            pairs.push((name.to_owned(), value));
        }
    };
    let remove_var = |pairs: &mut Vec<(String, OsString)>, name: &str| {
        pairs.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    };

    set_var(&mut pairs, AGENT_RUN_VAR, OsString::from(hex::encode(run)));
    set_var(
        &mut pairs,
        AGENT_KEY_VAR,
        OsString::from(secret.to_text()?.as_str()),
    );
    set_var(
        &mut pairs,
        AGENT_ON_SCOPE_VIOLATION_VAR,
        OsString::from(on_scope_violation.as_str()),
    );
    for (var, limit) in [
        (AGENT_MAX_FILES_VAR, budget.max_files),
        (AGENT_MAX_LINES_VAR, budget.max_lines),
        (AGENT_MAX_BYTES_VAR, budget.max_bytes),
    ] {
        match limit {
            Some(value) => set_var(&mut pairs, var, OsString::from(value.to_string())),
            None => remove_var(&mut pairs, var),
        }
    }
    Ok(pairs)
}

/// Appends a single Windows `CreateProcessW` argument to `out` using standard
/// MSVC CRT `CommandLineToArgvW` quoting rules.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn append_windows_arg_utf16(arg: &[u16], out: &mut Vec<u16>) -> Result<(), CliError> {
    const SPACE: u16 = b' ' as u16;
    const TAB: u16 = b'\t' as u16;
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;

    if arg.contains(&0) {
        return Err(CliError::BadAgentArgs(
            "Windows child argument must not contain NUL",
        ));
    }
    let needs_quotes = arg.is_empty() || arg.iter().any(|&c| c == SPACE || c == TAB || c == QUOTE);
    if !needs_quotes {
        out.extend_from_slice(arg);
        return Ok(());
    }
    out.push(QUOTE);
    let mut backslashes: usize = 0;
    for &c in arg {
        if c == BACKSLASH {
            backslashes = backslashes.saturating_add(1);
        } else if c == QUOTE {
            for _ in 0..backslashes.saturating_mul(2).saturating_add(1) {
                out.push(BACKSLASH);
            }
            backslashes = 0;
            out.push(QUOTE);
        } else {
            for _ in 0..backslashes {
                out.push(BACKSLASH);
            }
            backslashes = 0;
            out.push(c);
        }
    }
    for _ in 0..backslashes.saturating_mul(2) {
        out.push(BACKSLASH);
    }
    out.push(QUOTE);
    Ok(())
}

/// Builds a NUL-terminated UTF-16 command line for Windows `CreateProcessW`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_windows_command_line_utf16(
    program: &[u16],
    args: &[Vec<u16>],
) -> Result<Vec<u16>, CliError> {
    let mut cmdline = Vec::new();
    append_windows_arg_utf16(program, &mut cmdline)?;
    for arg in args {
        cmdline.push(b' ' as u16);
        append_windows_arg_utf16(arg, &mut cmdline)?;
    }
    cmdline.push(0);
    Ok(cmdline)
}

/// Builds a NUL-terminated UTF-16 `cmd.exe /D /S /C ""batch" <args...>"`
/// command line for launching `.bat`/`.cmd` shims under `CreateProcessW`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_windows_batch_command_line_utf16(
    comspec: &[u16],
    batch: &[u16],
    args: &[Vec<u16>],
) -> Result<Vec<u16>, CliError> {
    if batch.is_empty() || batch.contains(&0) || batch.contains(&(b'"' as u16)) {
        return Err(CliError::BadAgentArgs(
            "Windows batch script path must be non-empty and must not contain NUL or quotes",
        ));
    }
    let mut inner = Vec::with_capacity(batch.len().saturating_add(2));
    inner.push(b'"' as u16);
    inner.extend_from_slice(batch);
    inner.push(b'"' as u16);
    for arg in args {
        inner.push(b' ' as u16);
        append_windows_arg_utf16(arg, &mut inner)?;
    }
    let d_flag: Vec<u16> = "/D".encode_utf16().collect();
    let s_flag: Vec<u16> = "/S".encode_utf16().collect();
    let c_flag: Vec<u16> = "/C".encode_utf16().collect();
    let mut cmdline = build_windows_command_line_utf16(comspec, &[d_flag, s_flag, c_flag])?;
    if cmdline.last() == Some(&0) {
        cmdline.pop();
    }
    cmdline.push(b' ' as u16);
    cmdline.push(b'"' as u16);
    cmdline.extend_from_slice(&inner);
    cmdline.push(b'"' as u16);
    cmdline.push(0);
    Ok(cmdline)
}

/// Encodes `KEY=VALUE` pairs as a sorted, double-NUL-terminated UTF-16
/// environment block for `CreateProcessW` with `CREATE_UNICODE_ENVIRONMENT`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_windows_env_block_utf16(
    pairs: &[(Vec<u16>, Vec<u16>)],
) -> Result<Vec<u16>, CliError> {
    const EQUALS: u16 = b'=' as u16;
    let mut sorted: Vec<(&[u16], &[u16])> = Vec::with_capacity(pairs.len());
    for (k, v) in pairs {
        if k.is_empty() || k.contains(&0) || k.contains(&EQUALS) || v.contains(&0) {
            return Err(CliError::BadAgentArgs(
                "Windows environment variable contains invalid NUL or '=' character",
            ));
        }
        sorted.push((k.as_slice(), v.as_slice()));
    }
    sorted.sort_by(|(ka, _), (kb, _)| {
        ka.iter()
            .map(|&c| u8::try_from(c).map_or(c, |b| u16::from(b.to_ascii_uppercase())))
            .cmp(
                kb.iter()
                    .map(|&c| u8::try_from(c).map_or(c, |b| u16::from(b.to_ascii_uppercase()))),
            )
    });
    let mut block = Vec::new();
    for (k, v) in sorted {
        block.extend_from_slice(k);
        block.push(EQUALS);
        block.extend_from_slice(v);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Normalizes a Windows path string for case-insensitive containment checks,
/// stripping any `\\?\` verbatim prefix and trailing separators.
#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_windows_path_str(raw: &str) -> String {
    let stripped = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(raw);
    let mut normalized = stripped.replace('/', "\\").to_ascii_lowercase();
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

/// Returns `true` when `candidate` is equal to or strictly inside `ancestor`
/// under Windows case-insensitive path semantics.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_path_is_within(candidate: &str, ancestor: &str) -> bool {
    let cand = normalize_windows_path_str(candidate);
    let anc = normalize_windows_path_str(ancestor);
    if cand == anc {
        return true;
    }
    if anc.ends_with('\\') {
        cand.starts_with(&anc)
    } else {
        cand.strip_prefix(&anc)
            .is_some_and(|rest| rest.starts_with('\\'))
    }
}

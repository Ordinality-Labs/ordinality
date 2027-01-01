//! macOS Seatbelt (`sandbox-exec`) profile generation and launcher.
//!
//! Profile generation is compiled and unit-tested on all platforms so SBPL
//! policy regressions are caught in cross-platform CI.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};

use super::SandboxConfig;

/// Resolves `path` to its canonical real path when possible.
///
/// On macOS, `/var` -> `/private/var`, `/tmp` -> `/private/tmp`, and
/// `/etc` -> `/private/etc` are symlinks, and Seatbelt evaluates rules
/// against canonical real paths. If `path` does not yet exist on disk,
/// this canonicalizes its deepest existing ancestor and re-appends the
/// remaining path components.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn canonicalize_for_seatbelt(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    for ancestor in path.ancestors().skip(1) {
        if let Ok(canon_anc) = std::fs::canonicalize(ancestor)
            && let Ok(suffix) = path.strip_prefix(ancestor)
        {
            return canon_anc.join(suffix);
        }
    }
    path.to_path_buf()
}

/// Returns the canonicalized path for `path`, plus the raw path when it differs
/// (for example when an ancestor is a symlink such as `/var/folders/...` ->
/// `/private/var/folders/...`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn seatbelt_paths(path: &Path) -> Vec<PathBuf> {
    let canon = canonicalize_for_seatbelt(path);
    if canon == path {
        vec![canon]
    } else {
        vec![canon, path.to_path_buf()]
    }
}

/// Escapes a filesystem path for inclusion inside a Seatbelt SBPL string literal.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn sbpl_escape(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn push_subpaths(out: &mut String, seen: &mut Vec<String>, path: &Path) {
    for resolved in seatbelt_paths(path) {
        let escaped = sbpl_escape(&resolved);
        if !seen.iter().any(|existing| existing == &escaped) {
            let _ = writeln!(out, "  (subpath \"{escaped}\")");
            seen.push(escaped);
        }
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn push_deny_subpaths(out: &mut String, seen: &mut Vec<String>, path: &Path) {
    for resolved in seatbelt_paths(path) {
        let escaped = sbpl_escape(&resolved);
        if !seen.iter().any(|existing| existing == &escaped) {
            let _ = writeln!(out, "(deny file-read* file-write* (subpath \"{escaped}\"))");
            seen.push(escaped);
        }
    }
}

/// Generates a macOS Seatbelt (SBPL) profile enforcing `config`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn generate_seatbelt_profile(config: &SandboxConfig, proxy_port: Option<u16>) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "(version 1)");
    let _ = writeln!(s, "(deny default)");
    let _ = writeln!(
        s,
        "(allow process-exec* process-fork signal sysctl-read mach-lookup)"
    );
    let _ = writeln!(s, "(allow file-read-metadata)");

    // Read policy:
    match config.mode {
        SandboxMode::Workspace => {
            let _ = writeln!(s, "(allow file-read*)");
        }
        SandboxMode::Strict => {
            let _ = writeln!(s, "(allow file-read*");
            let mut read_seen = Vec::new();
            for sys in [
                "/usr",
                "/bin",
                "/sbin",
                "/System",
                "/Library",
                "/private/etc",
                "/etc",
                "/dev",
                "/var",
                "/private/var/select",
            ] {
                let _ = writeln!(s, "  (subpath \"{sys}\")");
                read_seen.push(sys.to_owned());
            }
            push_subpaths(&mut s, &mut read_seen, &config.workspace_root);
            push_subpaths(&mut s, &mut read_seen, &config.repo_dir);
            if let Some(git_dir) = &config.git_dir {
                push_subpaths(&mut s, &mut read_seen, git_dir);
            }
            push_subpaths(&mut s, &mut read_seen, &config.temp_dir);
            for extra in &config.allow_read {
                push_subpaths(&mut s, &mut read_seen, extra);
            }
            for extra in &config.allow_write {
                push_subpaths(&mut s, &mut read_seen, extra);
            }
            let _ = writeln!(s, ")");
        }
        SandboxMode::Off => {
            let _ = writeln!(s, "(allow file-read*)");
        }
    }

    // Write policy: confined strictly to workspace root, repo_dir, git_dir, temp_dir, /dev/null, and --allow-write.
    let _ = writeln!(s, "(allow file-write*");
    let mut write_seen = Vec::new();
    push_subpaths(&mut s, &mut write_seen, &config.workspace_root);
    push_subpaths(&mut s, &mut write_seen, &config.repo_dir);
    if let Some(git_dir) = &config.git_dir {
        push_subpaths(&mut s, &mut write_seen, git_dir);
    }
    push_subpaths(&mut s, &mut write_seen, &config.temp_dir);
    let _ = writeln!(s, "  (literal \"/dev/null\")");
    let _ = writeln!(s, "  (literal \"/dev/tty\")");
    for extra in &config.allow_write {
        push_subpaths(&mut s, &mut write_seen, extra);
    }
    let _ = writeln!(s, ")");

    // Explicit denials MUST appear after all broad `(allow file-read*)` and
    // `(allow file-write* ...)` rules because Seatbelt evaluates SBPL with
    // last-match-wins precedence.
    let mut deny_seen = Vec::new();
    push_deny_subpaths(&mut s, &mut deny_seen, &config.key_store_dir);
    for denied in &config.deny_paths {
        push_deny_subpaths(&mut s, &mut deny_seen, denied);
    }

    // Network policy:
    match config.network {
        NetworkPolicy::Off => {
            let _ = writeln!(s, "(deny network*)");
        }
        NetworkPolicy::Allowlist => {
            let _ = writeln!(s, "(deny network*)");
            if let Some(port) = proxy_port {
                let _ = writeln!(
                    s,
                    "(allow network-outbound (remote ip \"localhost:{port}\"))"
                );
            }
        }
        NetworkPolicy::Host => {
            let _ = writeln!(s, "(allow network*)");
        }
    }

    s
}

#[cfg(target_os = "macos")]
pub(crate) fn probe_backend(
    mode: SandboxMode,
    _network: NetworkPolicy,
) -> Result<super::SandboxBackend, crate::error::CliError> {
    let exec = Path::new("/usr/bin/sandbox-exec");
    if exec.is_file() {
        Ok(super::SandboxBackend::MacOsSeatbelt)
    } else {
        Err(super::sandbox_unavailable(
            mode,
            "/usr/bin/sandbox-exec was not found on this macOS host",
            "verify macOS system utilities are intact or pass '--sandbox off' to run unconfined",
        ))
    }
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn(
    program: &std::ffi::OsStr,
    operands: &[std::ffi::OsString],
    run: &[u8; 16],
    secret: pqvcs_kernel::crypto::SecretKey,
    on_scope_violation: crate::prefs::ScopeViolationAction,
    child_dir: Option<&Path>,
    config: &SandboxConfig,
    backend: super::SandboxBackend,
    allowlist_proxy: Option<super::proxy::AllowlistProxy>,
    redirect_stdout_to_stderr: bool,
) -> Result<super::SandboxedChild, crate::error::CliError> {
    use std::os::unix::process::CommandExt as _;
    use std::process::Command;

    let proxy_addr = allowlist_proxy.as_ref().map(|p| p.addr_string());
    let proxy_port = allowlist_proxy.as_ref().map(|p| p.port());
    let profile = generate_seatbelt_profile(config, proxy_port);

    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-p")
        .arg(&profile)
        .arg("--")
        .arg(program)
        .args(operands);
    if let Some(dir) = child_dir {
        cmd.current_dir(dir);
    }
    if redirect_stdout_to_stderr {
        cmd.stdout(
            super::stderr_stdio().map_err(|e| crate::error::CliError::io(Path::new(program), e))?,
        );
    }
    super::env::apply_sandboxed_env(
        &mut cmd,
        config.mode,
        &config.allow_env,
        &config.temp_dir,
        &config.workspace_root,
        proxy_addr.as_deref(),
        run,
        &secret,
        on_scope_violation,
        config.budget,
    )?;
    cmd.process_group(0);
    let child = cmd
        .spawn()
        .map_err(|e| crate::error::CliError::io(Path::new(program), e))?;
    let guard = match allowlist_proxy {
        Some(proxy) => super::PlatformGuard::Proxy {
            proxy: Some(proxy),
            temp_dirs: vec![config.temp_dir.clone()],
        },
        None => super::PlatformGuard::TempDirs(vec![config.temp_dir.clone()]),
    };
    Ok(super::SandboxedChild::from_std(child, backend, guard))
}

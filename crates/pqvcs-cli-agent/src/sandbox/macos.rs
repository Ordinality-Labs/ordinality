//! macOS Seatbelt (`sandbox-exec`) profile generation and launcher.
//!
//! Profile generation is compiled and unit-tested on all platforms so SBPL
//! policy regressions are caught in cross-platform CI.

use std::fmt::Write as _;
use std::path::Path;

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};

use super::SandboxConfig;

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
            }
            let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(&config.workspace_root));
            let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(&config.repo_dir));
            if let Some(git_dir) = &config.git_dir {
                let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(git_dir));
            }
            let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(&config.temp_dir));
            for extra in &config.allow_read {
                let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(extra));
            }
            for extra in &config.allow_write {
                let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(extra));
            }
            let _ = writeln!(s, ")");
        }
        SandboxMode::Off => {
            let _ = writeln!(s, "(allow file-read*)");
        }
    }

    // Write policy: confined strictly to workspace root, repo_dir, temp_dir, /dev/null, and --allow-write.
    let _ = writeln!(s, "(allow file-write*");
    let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(&config.workspace_root));
    let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(&config.repo_dir));
    if let Some(git_dir) = &config.git_dir {
        let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(git_dir));
    }
    let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(&config.temp_dir));
    let _ = writeln!(s, "  (literal \"/dev/null\")");
    let _ = writeln!(s, "  (literal \"/dev/tty\")");
    for extra in &config.allow_write {
        let _ = writeln!(s, "  (subpath \"{}\")", sbpl_escape(extra));
    }
    let _ = writeln!(s, ")");

    // Explicit denials (evaluated with highest specificity in Seatbelt when placed after allow):
    let _ = writeln!(
        s,
        "(deny file-read* file-write* (subpath \"{}\"))",
        sbpl_escape(&config.key_store_dir)
    );
    for denied in &config.deny_paths {
        let _ = writeln!(
            s,
            "(deny file-read* file-write* (subpath \"{}\"))",
            sbpl_escape(denied)
        );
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
            _proxy: proxy,
            temp_dirs: vec![config.temp_dir.clone()],
        },
        None => super::PlatformGuard::TempDirs(vec![config.temp_dir.clone()]),
    };
    Ok(super::SandboxedChild {
        child,
        backend,
        guard,
    })
}

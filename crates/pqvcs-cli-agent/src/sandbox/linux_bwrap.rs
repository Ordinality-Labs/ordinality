//! Linux `bubblewrap` (`bwrap`) fallback backend for `ord agent`.

use std::ffi::{OsStr, OsString};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

use pqvcs_cli_core::prefs::NetworkPolicy;
use pqvcs_kernel::crypto::SecretKey;

use crate::error::CliError;
use crate::prefs::ScopeViolationAction;

use super::env::apply_sandboxed_env;
use super::linux_net::{prepare_unix_socket_path, BWRAP_PROXY_BRIDGE_SOCK_ENV};
use super::proxy::AllowlistProxy;
use super::{sandbox_unavailable, PlatformGuard, SandboxBackend, SandboxConfig, SandboxedChild};

/// Probes whether `bwrap` (`bubblewrap`) is installed on `PATH` and functional
/// for the requested `network` policy.
pub(super) fn probe_bwrap(network: NetworkPolicy) -> bool {
    let Some(bwrap) = crate::executable::find_on_path(OsStr::new("bwrap")) else {
        return false;
    };
    let mut cmd = Command::new(bwrap);
    cmd.args(["--ro-bind", "/", "/"]);
    if matches!(network, NetworkPolicy::Off | NetworkPolicy::Allowlist) {
        cmd.arg("--unshare-net");
    }
    cmd.args(["--", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.status().is_ok_and(|s| s.success())
}

/// Spawns `program` under `bwrap` with read-only host root, writable workspace
/// and temp directories, `0000` tmpfs overmounts on the device key store and
/// concrete `--deny-path` directories, scrubbed environment, and `--unshare-net`
/// (with a Unix-socket allowlist proxy bridge in `NetworkPolicy::Allowlist` mode).
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_bwrap(
    program: &OsStr,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    on_scope_violation: ScopeViolationAction,
    child_dir: Option<&Path>,
    config: &SandboxConfig,
) -> Result<SandboxedChild, CliError> {
    let bwrap = crate::executable::find_on_path(OsStr::new("bwrap")).ok_or_else(|| {
        sandbox_unavailable(
            config.mode,
            "bwrap binary was not found on PATH",
            "install bubblewrap (bwrap) or pass '--sandbox off' to run unconfined",
        )
    })?;

    let mut temp_dirs = vec![config.temp_dir.clone()];
    let mut extra_bind_dir = None;
    let mut allowlist_proxy = None;
    let mut bridge_socket_path = None;

    if config.network == NetworkPolicy::Allowlist {
        let (sock_path, fallback_dir) =
            prepare_unix_socket_path(&config.temp_dir, run, config.mode)?;
        let proxy =
            AllowlistProxy::start_unix(config.network_allowlist.clone(), sock_path.clone())
                .map_err(|e| {
                    if let Some(ref dir) = fallback_dir {
                        let _ = std::fs::remove_dir_all(dir);
                    }
                    sandbox_unavailable(
                        config.mode,
                        format!("failed to initialize allowlist Unix proxy bridge: {e}"),
                        "ensure the sandbox temp directory is writable or pass '--sandbox off' to run unconfined",
                    )
                })?;
        if let Some(dir) = fallback_dir {
            temp_dirs.push(dir.clone());
            extra_bind_dir = Some(dir);
        }
        bridge_socket_path = Some(sock_path);
        allowlist_proxy = Some(proxy);
    }

    let mut cmd = Command::new(bwrap);
    cmd.args(["--die-with-parent", "--ro-bind", "/", "/"]);
    cmd.args(["--dev", "/dev", "--proc", "/proc"]);
    if matches!(
        config.network,
        NetworkPolicy::Off | NetworkPolicy::Allowlist
    ) {
        cmd.arg("--unshare-net");
    }

    for rw in [&config.workspace_root, &config.repo_dir, &config.temp_dir] {
        if rw.exists() {
            cmd.arg("--bind").arg(rw).arg(rw);
        }
    }
    if let Some(ref extra_dir) = extra_bind_dir
        && extra_dir.exists()
    {
        cmd.arg("--bind").arg(extra_dir).arg(extra_dir);
    }
    if let Some(git_dir) = &config.git_dir
        && git_dir.exists()
    {
        cmd.arg("--bind").arg(git_dir).arg(git_dir);
    }
    for rw in &config.allow_write {
        if rw.exists() {
            cmd.arg("--bind").arg(rw).arg(rw);
        }
    }
    if config.key_store_dir.exists() {
        cmd.args(["--perms", "0000", "--tmpfs"])
            .arg(&config.key_store_dir);
    }
    for denied in &config.deny_paths {
        if denied.is_dir() {
            cmd.args(["--perms", "0000", "--tmpfs"]).arg(denied);
        }
    }
    if let Some(dir) = child_dir {
        cmd.arg("--chdir").arg(dir);
    }

    if let Some(ref sock_path) = bridge_socket_path {
        let current_exe = std::env::current_exe().map_err(|e| {
            sandbox_unavailable(
                config.mode,
                format!(
                    "failed to locate current executable for bwrap allowlist proxy bridge: {e}"
                ),
                "pass '--sandbox off' to explicitly run unconfined",
            )
        })?;
        cmd.arg("--").arg(current_exe).arg(program).args(operands);
        apply_sandboxed_env(
            &mut cmd,
            config.mode,
            &config.allow_env,
            &config.temp_dir,
            &config.workspace_root,
            None,
            run,
            &secret,
            on_scope_violation,
            config.budget,
        )?;
        cmd.env(BWRAP_PROXY_BRIDGE_SOCK_ENV, sock_path);
    } else {
        cmd.arg("--").arg(program).args(operands);
        apply_sandboxed_env(
            &mut cmd,
            config.mode,
            &config.allow_env,
            &config.temp_dir,
            &config.workspace_root,
            None,
            run,
            &secret,
            on_scope_violation,
            config.budget,
        )?;
    }
    cmd.process_group(0);

    let child = cmd
        .spawn()
        .map_err(|e| CliError::io(Path::new(program), e))?;
    let guard = match allowlist_proxy {
        Some(proxy) => PlatformGuard::Proxy {
            proxy: Some(proxy),
            net_bridge: None,
            temp_dirs,
        },
        None => PlatformGuard::TempDirs(temp_dirs),
    };
    Ok(SandboxedChild::from_std(
        child,
        SandboxBackend::LinuxBwrap,
        guard,
    ))
}

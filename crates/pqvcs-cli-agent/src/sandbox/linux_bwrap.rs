//! Linux `bubblewrap` (`bwrap`) fallback backend for `ord agent`.

use std::ffi::{OsStr, OsString};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::Command;

use pqvcs_cli_core::prefs::NetworkPolicy;
use pqvcs_kernel::crypto::SecretKey;

use crate::error::CliError;
use crate::prefs::ScopeViolationAction;

use super::env::apply_sandboxed_env;
use super::proxy::AllowlistProxy;
use super::{sandbox_unavailable, PlatformGuard, SandboxBackend, SandboxConfig, SandboxedChild};

/// Spawns `program` under `bwrap` with read-only host root, writable workspace
/// and temp directories, `0000` tmpfs overmounts on the device key store and
/// concrete `--deny-path` directories, scrubbed environment, and optional
/// `--unshare-net`.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_bwrap(
    program: &OsStr,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    on_scope_violation: ScopeViolationAction,
    child_dir: Option<&Path>,
    config: &SandboxConfig,
    allowlist_proxy: Option<AllowlistProxy>,
) -> Result<SandboxedChild, CliError> {
    let bwrap = crate::executable::find_on_path(OsStr::new("bwrap")).ok_or_else(|| {
        sandbox_unavailable(
            config.mode,
            "bwrap binary was not found on PATH",
            "install bubblewrap (bwrap) or pass '--sandbox off' to run unconfined",
        )
    })?;

    let mut cmd = Command::new(bwrap);
    cmd.args(["--die-with-parent", "--ro-bind", "/", "/"]);
    cmd.args(["--dev", "/dev", "--proc", "/proc"]);
    if config.network == NetworkPolicy::Off {
        cmd.arg("--unshare-net");
    }

    for rw in [&config.workspace_root, &config.repo_dir, &config.temp_dir] {
        if rw.exists() {
            cmd.arg("--bind").arg(rw).arg(rw);
        }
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
    cmd.arg("--").arg(program).args(operands);

    let proxy_addr = allowlist_proxy.as_ref().map(|p| p.addr_string());
    apply_sandboxed_env(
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
        .map_err(|e| CliError::io(Path::new(program), e))?;
    let temp_dirs = vec![config.temp_dir.clone()];
    let guard = match allowlist_proxy {
        Some(proxy) => PlatformGuard::Proxy {
            _proxy: proxy,
            temp_dirs,
        },
        None => PlatformGuard::TempDirs(temp_dirs),
    };
    Ok(SandboxedChild {
        child,
        backend: SandboxBackend::LinuxBwrap,
        guard,
    })
}

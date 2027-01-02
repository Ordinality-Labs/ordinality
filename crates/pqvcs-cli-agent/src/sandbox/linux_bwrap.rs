//! Linux `bubblewrap` (`bwrap`) fallback backend for `ord agent`.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
use pqvcs_kernel::crypto::SecretKey;

use crate::error::CliError;
use crate::prefs::ScopeViolationAction;

use super::env::apply_sandboxed_env;
use super::linux::STRICT_SYSTEM_DIRS;
use super::linux_net::{prepare_unix_socket_path, BWRAP_PROXY_BRIDGE_SOCK_ENV};
use super::proxy::AllowlistProxy;
use super::{sandbox_unavailable, PlatformGuard, SandboxBackend, SandboxConfig, SandboxedChild};

/// If `resolv_conf` is a symlink whose canonical target is a regular file
/// strictly inside `run_root`, returns that canonical path for narrow RO bind
/// inside the sandbox's private `/run` tmpfs when `NetworkPolicy::Host` is
/// active. Never returns a directory, socket, FIFO, or device.
pub(super) fn resolve_host_resolv_conf_under_run_with(
    resolv_conf: &Path,
    run_root: &Path,
) -> Option<PathBuf> {
    if !fs::symlink_metadata(resolv_conf)
        .ok()?
        .file_type()
        .is_symlink()
    {
        return None;
    }
    let canonical = fs::canonicalize(resolv_conf).ok()?;
    let canonical_run = fs::canonicalize(run_root).unwrap_or_else(|_| run_root.to_path_buf());
    if !canonical.starts_with(&canonical_run) || canonical == canonical_run {
        return None;
    }
    fs::symlink_metadata(&canonical)
        .ok()?
        .file_type()
        .is_file()
        .then_some(canonical)
}

/// Resolves `/etc/resolv.conf` when it symlinks to a regular file under `/run`.
pub(super) fn resolve_host_resolv_conf_under_run() -> Option<PathBuf> {
    resolve_host_resolv_conf_under_run_with(Path::new("/etc/resolv.conf"), Path::new("/run"))
}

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

/// RAII cleanup helper for the private per-run bwrap staging directory if
/// command setup or process spawning fails before [`PlatformGuard`] takes
/// ownership.
struct StagingDirGuard(Option<PathBuf>);

impl StagingDirGuard {
    fn take(&mut self) -> Option<PathBuf> {
        self.0.take()
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Returns whether any canonicalized denied target (`key_store_dir` or
/// `deny_paths`) exists as a non-directory (regular file).
fn has_denied_regular_files(config: &SandboxConfig) -> bool {
    let mut denied_targets = vec![config.key_store_dir.clone()];
    denied_targets.extend(config.deny_paths.iter().cloned());
    for target in denied_targets {
        let resolved = fs::canonicalize(&target).unwrap_or(target);
        if resolved.exists() && !resolved.is_dir() {
            return true;
        }
    }
    false
}

/// Creates a private per-run staging directory outside `config.temp_dir` and
/// an empty `0000` file inside it for overmounting denied regular files.
fn prepare_deny_file_staging(
    run: &[u8; 16],
    config: &SandboxConfig,
) -> Result<Option<(StagingDirGuard, PathBuf)>, CliError> {
    if !has_denied_regular_files(config) {
        return Ok(None);
    }

    let run_hex = hex::encode(run);
    let prefix = run_hex.get(..12).unwrap_or(run_hex.as_str());
    let staging_dir =
        std::env::temp_dir().join(format!("ord-agent-bwrap-{prefix}-{}", std::process::id()));
    fs::create_dir_all(&staging_dir).map_err(|e| CliError::io(staging_dir.as_path(), e))?;
    let _ = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700));
    let staging_canonical = fs::canonicalize(&staging_dir).unwrap_or(staging_dir);
    let guard = StagingDirGuard(Some(staging_canonical.clone()));

    let deny_file_src = staging_canonical.join(".ord_deny_file");
    let _file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&deny_file_src)
        .map_err(|e| CliError::io(deny_file_src.as_path(), e))?;
    fs::set_permissions(&deny_file_src, fs::Permissions::from_mode(0o000))
        .map_err(|e| CliError::io(deny_file_src.as_path(), e))?;

    Ok(Some((guard, deny_file_src)))
}

/// Constructs the `bwrap` argument vector (excluding `-- <program> <operands>`)
/// from `config`, `program`, `child_dir`, optional `deny_file_src`, and
/// optional `extra_bind_dir` (e.g. a fallback Unix proxy socket directory).
pub(super) fn build_bwrap_args(
    config: &SandboxConfig,
    program: &OsStr,
    child_dir: Option<&Path>,
    deny_file_src: Option<&Path>,
    extra_bind_dir: Option<&Path>,
) -> Result<Vec<OsString>, CliError> {
    let mut args = vec![OsString::from("--die-with-parent")];

    let mut seen_ro: Vec<PathBuf> = Vec::new();
    if config.mode == SandboxMode::Strict {
        let mut root_entries: Vec<(OsString, PathBuf)> = fs::read_dir("/")
            .map_err(|e| CliError::io(Path::new("/"), e))?
            .flatten()
            .map(|entry| (entry.file_name(), entry.path()))
            .collect();
        root_entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, host_path) in root_entries {
            let name_str = name.to_string_lossy();
            if !STRICT_SYSTEM_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&host_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&host_path) {
                    args.push(OsString::from("--symlink"));
                    args.push(target.into_os_string());
                    args.push(host_path.into_os_string());
                }
            } else if meta.is_dir() {
                args.push(OsString::from("--ro-bind"));
                args.push(host_path.as_os_str().to_os_string());
                args.push(host_path.as_os_str().to_os_string());
                seen_ro.push(host_path);
            }
        }
    } else {
        args.push(OsString::from("--ro-bind"));
        args.push(OsString::from("/"));
        args.push(OsString::from("/"));
    }

    args.push(OsString::from("--dev"));
    args.push(OsString::from("/dev"));
    args.push(OsString::from("--proc"));
    args.push(OsString::from("/proc"));
    // Isolate `/run` with a private empty tmpfs (masking host `/run` in
    // workspace mode) so host AF_UNIX sockets under `/run` are never reachable.
    args.push(OsString::from("--tmpfs"));
    args.push(OsString::from("/run"));
    if config.network == NetworkPolicy::Host
        && let Some(resolv_target) = resolve_host_resolv_conf_under_run()
    {
        args.push(OsString::from("--ro-bind"));
        args.push(resolv_target.as_os_str().to_os_string());
        args.push(resolv_target.as_os_str().to_os_string());
        seen_ro.push(resolv_target);
    }
    let nixos_current_system = Path::new("/run/current-system");
    if nixos_current_system.is_dir() {
        args.push(OsString::from("--ro-bind"));
        args.push(nixos_current_system.as_os_str().to_os_string());
        args.push(nixos_current_system.as_os_str().to_os_string());
        seen_ro.push(nixos_current_system.to_path_buf());
    }

    if config.mode == SandboxMode::Strict {
        let mut ro_candidates: Vec<PathBuf> = config.allow_read.clone();
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
        {
            ro_candidates.push(parent.to_path_buf());
        }
        let prog_path = Path::new(program);
        if prog_path.is_absolute()
            && let Some(parent) = prog_path.parent()
        {
            ro_candidates.push(parent.to_path_buf());
        }
        for path in ro_candidates {
            let canonical = fs::canonicalize(&path).unwrap_or(path);
            if !canonical.exists() || canonical == Path::new("/") || seen_ro.contains(&canonical) {
                continue;
            }
            args.push(OsString::from("--ro-bind"));
            args.push(canonical.as_os_str().to_os_string());
            args.push(canonical.as_os_str().to_os_string());
            seen_ro.push(canonical);
        }
    }
    if matches!(
        config.network,
        NetworkPolicy::Off | NetworkPolicy::Allowlist
    ) {
        args.push(OsString::from("--unshare-net"));
    }

    let mut rw_candidates = vec![
        config.workspace_root.clone(),
        config.repo_dir.clone(),
        config.temp_dir.clone(),
    ];
    if let Some(extra_dir) = extra_bind_dir {
        rw_candidates.push(extra_dir.to_path_buf());
    }
    if let Some(git_dir) = &config.git_dir {
        rw_candidates.push(git_dir.clone());
    }
    rw_candidates.extend(config.allow_write.iter().cloned());

    let mut seen_rw: Vec<PathBuf> = Vec::new();
    for path in rw_candidates {
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        if !canonical.exists() || seen_rw.contains(&canonical) {
            continue;
        }
        args.push(OsString::from("--bind"));
        args.push(canonical.as_os_str().to_os_string());
        args.push(canonical.as_os_str().to_os_string());
        seen_rw.push(canonical);
    }

    let mut denied_targets = vec![config.key_store_dir.clone()];
    denied_targets.extend(config.deny_paths.iter().cloned());
    let mut seen_denied: Vec<PathBuf> = Vec::new();
    for target in denied_targets {
        let resolved = fs::canonicalize(&target).unwrap_or(target);
        if !resolved.exists() || seen_denied.contains(&resolved) {
            continue;
        }
        seen_denied.push(resolved.clone());
        if resolved.is_dir() {
            args.push(OsString::from("--perms"));
            args.push(OsString::from("0000"));
            args.push(OsString::from("--tmpfs"));
            args.push(resolved.into_os_string());
        } else if let Some(deny_src) = deny_file_src {
            args.push(OsString::from("--ro-bind"));
            args.push(deny_src.as_os_str().to_os_string());
            args.push(resolved.into_os_string());
        }
    }

    let cwd_path = child_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| config.workspace_root.clone());
    let cwd_canonical = fs::canonicalize(&cwd_path).unwrap_or(cwd_path);
    args.push(OsString::from("--chdir"));
    args.push(cwd_canonical.into_os_string());

    Ok(args)
}

/// Spawns `program` under `bwrap` with read-only host mounts (full `/` in
/// `workspace` mode or `STRICT_SYSTEM_DIRS` + allowlisted paths in `strict`
/// mode), writable workspace and temp directories, `0000` tmpfs / `0000` file
/// overmounts on the device key store and concrete `--deny-path` targets,
/// scrubbed environment, and `--unshare-net` (with a Unix-socket allowlist
/// proxy bridge in `NetworkPolicy::Allowlist` mode).
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_bwrap(
    program: &OsStr,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    on_scope_violation: ScopeViolationAction,
    child_dir: Option<&Path>,
    config: &SandboxConfig,
    redirect_stdout_to_stderr: bool,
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

    let mut staging = prepare_deny_file_staging(run, config)?;
    let deny_file_src = staging.as_ref().map(|(_, file)| file.as_path());
    let bwrap_args = build_bwrap_args(
        config,
        program,
        child_dir,
        deny_file_src,
        extra_bind_dir.as_deref(),
    )?;

    let mut cmd = Command::new(bwrap);
    cmd.args(bwrap_args);
    if redirect_stdout_to_stderr {
        cmd.stdout(super::stderr_stdio().map_err(|e| CliError::io(Path::new(program), e))?);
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
    if let Some((staging_guard, _)) = staging.as_mut()
        && let Some(staging_dir) = staging_guard.take()
    {
        temp_dirs.push(staging_dir);
    }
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

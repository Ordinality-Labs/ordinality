//! Native OS process, filesystem, environment, and network sandboxing for `ord agent`.
//!
//! Enforces containment before spawning the child process without requiring
//! Docker or any background daemon:
//! - Linux: Landlock LSM (when supported by the kernel) combined with
//!   unprivileged user, mount, and network namespaces, or `bwrap` fallback.
//! - macOS: Seatbelt (`sandbox-exec`) profiles.
//! - Windows: AppContainer isolation with Windows Job Objects for
//!   process-tree termination.
//!
//! Whenever a sandboxed mode (`strict` or `workspace`) is requested and the
//! host OS cannot enforce it, this module fails closed with
//! [`CliError::SandboxUnavailable`] and never silently falls back to
//! unconfined execution.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
use pqvcs_kernel::crypto::SecretKey;

use crate::error::CliError;
use crate::prefs::{BlastRadiusBudget, ScopeViolationAction};

pub(crate) mod env;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_bwrap;
#[cfg(target_os = "linux")]
mod linux_landlock;
#[cfg(target_os = "linux")]
pub(crate) mod linux_net;
pub(crate) mod macos;
pub(crate) mod proxy;
#[cfg(windows)]
mod windows;

#[cfg(all(test, target_os = "linux"))]
mod linux_bwrap_tests;
#[cfg(all(test, target_os = "linux"))]
mod linux_tests;
#[cfg(test)]
mod tests;

/// Test-only environment variable that forces sandbox probing to report
/// unavailable so fail-closed diagnostics can be verified deterministically on
/// hosts that do support OS sandboxing.
#[cfg(any(test, debug_assertions))]
pub(crate) const FORCE_SANDBOX_UNAVAILABLE_ENV: &str = "ORD_TEST_FORCE_SANDBOX_UNAVAILABLE";

/// Active native OS sandbox backend selected for an `ord agent` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum SandboxBackend {
    /// No OS sandbox (`--sandbox off`).
    None,
    /// Linux Landlock LSM + unprivileged user/mount/network namespaces.
    LinuxLandlockUserns,
    /// Linux unprivileged user/mount/network namespaces (when kernel lacks Landlock).
    LinuxMountUserns,
    /// Linux `bwrap` (`bubblewrap`) fallback.
    LinuxBwrap,
    /// macOS Seatbelt (`sandbox-exec`).
    MacOsSeatbelt,
    /// Windows AppContainer + Job Object.
    WindowsAppContainer,
}

impl SandboxBackend {
    /// Stable lowercase backend identifier recorded in `RunMetadata` and JSON output.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::LinuxLandlockUserns => "linux-landlock-userns",
            Self::LinuxMountUserns => "linux-mount-userns",
            Self::LinuxBwrap => "linux-bwrap",
            Self::MacOsSeatbelt => "macos-seatbelt",
            Self::WindowsAppContainer => "windows-appcontainer",
        }
    }
}

/// Resolved filesystem, environment, and network confinement configuration for
/// a single `ord agent` child launch.
#[derive(Debug, Clone)]
pub(crate) struct SandboxConfig {
    /// Effective sandbox mode (`strict`, `workspace`, or `off`).
    pub(crate) mode: SandboxMode,
    /// Effective outbound network policy (`off`, `allowlist`, or `host`).
    pub(crate) network: NetworkPolicy,
    /// Normalized allowed outbound hosts (`host` or `host:port`) for `allowlist` mode.
    pub(crate) network_allowlist: Vec<String>,
    /// Active (or `--isolated`) workspace root where writes are permitted.
    pub(crate) workspace_root: PathBuf,
    /// Primary repository `.ord` directory (writable for `ord save` / metadata).
    pub(crate) repo_dir: PathBuf,
    /// Optional colocated `.git` common directory when outside `workspace_root`.
    pub(crate) git_dir: Option<PathBuf>,
    /// Local device key store directory verified outside the repo (blocked from reads/writes).
    pub(crate) key_store_dir: PathBuf,
    /// Concrete filesystem paths derived from `--deny-path` rules (blocked before launch).
    pub(crate) deny_paths: Vec<PathBuf>,
    /// Additional host paths permitted for reading (`--allow-read`).
    pub(crate) allow_read: Vec<PathBuf>,
    /// Additional host paths permitted for writing (`--allow-write`).
    pub(crate) allow_write: Vec<PathBuf>,
    /// Additional host environment variable names permitted in the child (`--allow-env`).
    pub(crate) allow_env: Vec<String>,
    /// Approved per-run temporary directory for child scratch files.
    pub(crate) temp_dir: PathBuf,
    /// Optional blast-radius budget caps propagated to child `ORD_AGENT_MAX_*` env vars.
    pub(crate) budget: BlastRadiusBudget,
}

#[cfg(test)]
impl SandboxConfig {
    pub(crate) fn off_for_tests() -> Self {
        let tmp = std::env::temp_dir();
        Self {
            mode: SandboxMode::Off,
            network: NetworkPolicy::Off,
            network_allowlist: Vec::new(),
            workspace_root: tmp.clone(),
            repo_dir: tmp.clone(),
            git_dir: None,
            key_store_dir: tmp.clone(),
            deny_paths: Vec::new(),
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            allow_env: Vec::new(),
            temp_dir: tmp,
            budget: BlastRadiusBudget::default(),
        }
    }
}

/// Platform-specific cleanup or process-tree handle tied to a running child.
#[allow(dead_code)]
pub(crate) enum PlatformGuard {
    /// No extra platform resource handle.
    None,
    /// Temporary directories/files to clean up after the child exits.
    TempDirs(Vec<PathBuf>),
    /// Local HTTP CONNECT allowlist proxy plus optional Linux netns bridge and temp dirs.
    Proxy {
        /// Running allowlist proxy (stopped on drop).
        proxy: Option<proxy::AllowlistProxy>,
        /// Optional Linux TCP-to-Unix forwarder across the isolated network namespace.
        #[cfg(target_os = "linux")]
        net_bridge: Option<linux_net::TcpToUnixBridge>,
        /// Temporary directories to remove on drop.
        temp_dirs: Vec<PathBuf>,
    },
    /// Windows Job Object + optional AppContainer cleanup + optional proxy.
    #[cfg(windows)]
    Windows(windows::WindowsSandboxGuard),
}

impl fmt::Debug for PlatformGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("PlatformGuard::None"),
            Self::TempDirs(dirs) => f
                .debug_tuple("PlatformGuard::TempDirs")
                .field(dirs)
                .finish(),
            Self::Proxy { temp_dirs, .. } => f
                .debug_struct("PlatformGuard::Proxy")
                .field("temp_dirs", temp_dirs)
                .finish_non_exhaustive(),
            #[cfg(windows)]
            Self::Windows(_) => f.write_str("PlatformGuard::Windows(..)"),
        }
    }
}

impl Drop for PlatformGuard {
    fn drop(&mut self) {
        match self {
            Self::None => {}
            Self::TempDirs(dirs) => {
                for dir in dirs.drain(..) {
                    let _ = fs::remove_dir_all(dir);
                }
            }
            Self::Proxy {
                proxy,
                #[cfg(target_os = "linux")]
                net_bridge,
                temp_dirs: dirs,
            } => {
                #[cfg(target_os = "linux")]
                {
                    let _ = net_bridge.take();
                }
                let _ = proxy.take();
                for dir in dirs.drain(..) {
                    let _ = fs::remove_dir_all(dir);
                }
            }
            #[cfg(windows)]
            Self::Windows(_) => {}
        }
    }
}

/// Underlying process handle for a supervised child.
#[derive(Debug)]
pub(crate) enum ChildHandle {
    /// Standard library child process handle.
    Std(Child),
    /// Native Win32 process handle launched via `CreateProcessW` inside AppContainer.
    #[cfg(windows)]
    Windows(windows::WindowsChild),
}

/// Supervised child process paired with its sandbox backend and process-tree guard.
#[derive(Debug)]
pub(crate) struct SandboxedChild {
    /// The spawned child process handle.
    child: ChildHandle,
    /// Backend that launched this child.
    #[allow(dead_code)]
    pub(crate) backend: SandboxBackend,
    /// Platform cleanup and process-tree handle.
    guard: PlatformGuard,
}

impl SandboxedChild {
    /// Wraps a [`Child`] with its sandbox backend and platform guard.
    pub(crate) fn from_std(child: Child, backend: SandboxBackend, guard: PlatformGuard) -> Self {
        Self {
            child: ChildHandle::Std(child),
            backend,
            guard,
        }
    }

    /// Wraps a Win32 [`windows::WindowsChild`] with its sandbox backend and platform guard.
    #[cfg(windows)]
    pub(crate) fn from_windows(
        child: windows::WindowsChild,
        backend: SandboxBackend,
        guard: PlatformGuard,
    ) -> Self {
        Self {
            child: ChildHandle::Windows(child),
            backend,
            guard,
        }
    }

    /// Wraps a plain [`Child`] with no extra sandbox guard.
    #[cfg(not(windows))]
    pub(crate) fn unconfined(child: Child) -> Self {
        Self::from_std(child, SandboxBackend::None, PlatformGuard::None)
    }

    /// Returns the OS process identifier of the spawned child.
    pub(crate) fn id(&self) -> u32 {
        match &self.child {
            ChildHandle::Std(child) => child.id(),
            #[cfg(windows)]
            ChildHandle::Windows(child) => child.id(),
        }
    }

    /// Non-blocking poll for child exit status.
    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.child {
            ChildHandle::Std(child) => child.try_wait(),
            #[cfg(windows)]
            ChildHandle::Windows(child) => child.try_wait(),
        }
    }

    /// Blocks until the child process exits and returns its exit status.
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.child {
            ChildHandle::Std(child) => child.wait(),
            #[cfg(windows)]
            ChildHandle::Windows(child) => child.wait(),
        }
    }

    /// Terminates the entire process tree (Unix process group or Windows Job
    /// Object) when a supervision deadline expires.
    pub(crate) fn terminate_tree(&mut self, force: bool) {
        #[cfg(windows)]
        {
            if let PlatformGuard::Windows(ref guard) = self.guard {
                guard.terminate_job();
            }
            let _ = force;
            match &mut self.child {
                ChildHandle::Std(child) => {
                    let _ = child.kill();
                }
                ChildHandle::Windows(child) => {
                    let _ = child.kill();
                }
            }
        }
        #[cfg(unix)]
        {
            let _ = &self.guard;
            let pid = self.id();
            crate::signal::terminate_unix_process_group(pid, force);
            if force {
                match &mut self.child {
                    ChildHandle::Std(child) => {
                        let _ = child.kill();
                    }
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (force, &self.guard);
            match &mut self.child {
                ChildHandle::Std(child) => {
                    let _ = child.kill();
                }
            }
        }
    }
}

/// Probes the host OS to determine which native sandbox backend is available
/// for `mode` and `network`. Fails closed with [`CliError::SandboxUnavailable`]
/// when `mode.is_enabled()` and no native backend can enforce containment.
pub(crate) fn probe_sandbox_backend(
    mode: SandboxMode,
    network: NetworkPolicy,
) -> Result<SandboxBackend, CliError> {
    if !mode.is_enabled() {
        return Ok(SandboxBackend::None);
    }

    #[cfg(any(test, debug_assertions))]
    if pqvcs_cli_core::env::var(FORCE_SANDBOX_UNAVAILABLE_ENV)
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return Err(sandbox_unavailable(
            mode,
            "forced unavailable by ORD_TEST_FORCE_SANDBOX_UNAVAILABLE",
            "enable kernel sandboxing (user namespaces / Landlock on Linux, sandbox-exec on macOS, or AppContainer on Windows) or pass '--sandbox off' to run unconfined",
        ));
    }

    #[cfg(target_os = "linux")]
    {
        linux::probe_backend(mode, network)
    }
    #[cfg(target_os = "macos")]
    {
        macos::probe_backend(mode, network)
    }
    #[cfg(windows)]
    {
        windows::probe_backend(mode, network)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = network;
        Err(sandbox_unavailable(
            mode,
            "this operating system has no supported native sandbox backend",
            "pass '--sandbox off' to explicitly opt out and run unconfined",
        ))
    }
}

/// Probes the host OS backend name for display in `ord agent policy` without
/// failing the read-only policy inspection command.
pub(crate) fn describe_sandbox_backend(mode: SandboxMode, network: NetworkPolicy) -> &'static str {
    match probe_sandbox_backend(mode, network) {
        Ok(backend) => backend.as_str(),
        Err(_) => "unavailable",
    }
}

/// Constructs a fail-closed [`CliError::SandboxUnavailable`] diagnostic.
pub(crate) fn sandbox_unavailable(
    mode: SandboxMode,
    reason: impl Into<String>,
    remediation: impl Into<String>,
) -> CliError {
    CliError::SandboxUnavailable {
        mode: mode.as_str(),
        reason: reason.into(),
        remediation: remediation.into(),
    }
}

/// Resolves concrete filesystem paths from `--deny-path` glob patterns so the
/// OS sandbox can block reads and writes to them before process launch.
///
/// Patterns without wildcard metacharacters (`*`, `?`, `[`) resolve directly
/// to `<workspace_root>/<pattern>`. Directory-subtree globs ending in `/**`
/// (or `/*`) whose prefix contains no wildcards resolve to
/// `<workspace_root>/<prefix>` so the entire denied subtree is blocked at the
/// OS level while post-hoc `enforce_view_diff_scope` continues enforcing
/// arbitrary glob patterns.
pub(crate) fn extract_concrete_deny_paths(
    workspace_root: &Path,
    deny_patterns: &[String],
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for pattern in deny_patterns {
        let candidate = if let Some(prefix) = pattern
            .strip_suffix("/**")
            .or_else(|| pattern.strip_suffix("/*"))
        {
            if !prefix.is_empty() && !has_glob_meta(prefix) {
                Some(workspace_root.join(prefix))
            } else {
                None
            }
        } else if !has_glob_meta(pattern) {
            Some(workspace_root.join(pattern))
        } else {
            None
        };
        if let Some(path) = candidate
            && !out.contains(&path)
        {
            out.push(path);
        }
    }
    out
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern
        .bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b']'))
}

/// Resolves user-supplied `--allow-read` / `--allow-write` path strings
/// relative to `workspace_root` when not already absolute.
pub(crate) fn resolve_allow_paths(workspace_root: &Path, raw: &[String]) -> Vec<PathBuf> {
    let mut resolved = Vec::with_capacity(raw.len());
    for entry in raw {
        let candidate = Path::new(entry);
        let full = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            workspace_root.join(candidate)
        };
        let canonical = fs::canonicalize(&full).unwrap_or(full);
        if !resolved.contains(&canonical) {
            resolved.push(canonical);
        }
    }
    resolved
}

/// Creates a dedicated per-run temporary directory for the sandboxed child.
pub(crate) fn create_sandbox_temp_dir(run: &[u8; 16]) -> Result<PathBuf, CliError> {
    let run_hex = hex::encode(run);
    let prefix = run_hex.get(..12).unwrap_or(run_hex.as_str());
    let base = std::env::temp_dir();
    let dir = base.join(format!("ord-agent-tmp-{prefix}-{}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| CliError::io(dir.as_path(), e))?;
    Ok(fs::canonicalize(&dir).unwrap_or(dir))
}

/// Duplicates the current process's standard error handle as a child [`Stdio`]
/// so child standard output can be redirected to stderr in `--json` mode.
pub(super) fn stderr_stdio() -> io::Result<std::process::Stdio> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;
        io::stderr()
            .as_fd()
            .try_clone_to_owned()
            .map(std::process::Stdio::from)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle as _;
        io::stderr()
            .as_handle()
            .try_clone_to_owned()
            .map(std::process::Stdio::from)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(std::process::Stdio::inherit())
    }
}

/// Spawns `program` with `operands` under the resolved [`SandboxConfig`] and
/// probed [`SandboxBackend`].
#[allow(clippy::too_many_arguments, dead_code)]
pub(crate) fn spawn_sandboxed(
    program: &OsStr,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    on_scope_violation: ScopeViolationAction,
    child_dir: Option<&Path>,
    config: &SandboxConfig,
    backend: SandboxBackend,
) -> Result<SandboxedChild, CliError> {
    spawn_sandboxed_with_stdio(
        program,
        operands,
        run,
        secret,
        on_scope_violation,
        child_dir,
        config,
        backend,
        false,
    )
}

/// Spawns `program` with `operands` under the resolved [`SandboxConfig`] and
/// probed [`SandboxBackend`], optionally redirecting child stdout to stderr
/// (used when `--json` is active so child output cannot corrupt the JSON envelope).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_sandboxed_with_stdio(
    program: &OsStr,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    on_scope_violation: ScopeViolationAction,
    child_dir: Option<&Path>,
    config: &SandboxConfig,
    backend: SandboxBackend,
    redirect_stdout_to_stderr: bool,
) -> Result<SandboxedChild, CliError> {
    if !config.mode.is_enabled() || backend == SandboxBackend::None {
        let mut cmd = crate::executable::command_for_script(program, child_dir)
            .map_err(|e| CliError::io(Path::new(program), e))?;
        cmd.args(operands);
        if redirect_stdout_to_stderr {
            cmd.stdout(stderr_stdio().map_err(|e| CliError::io(Path::new(program), e))?);
        }
        env::apply_unconfined_run_env(&mut cmd, run, &secret, on_scope_violation, config.budget)?;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            return windows::spawn_unconfined_with_job(cmd, program);
        }
        #[cfg(not(windows))]
        {
            let child = cmd
                .spawn()
                .map_err(|e| CliError::io(Path::new(program), e))?;
            return Ok(SandboxedChild::unconfined(child));
        }
    }

    #[cfg(not(target_os = "linux"))]
    let allowlist_proxy = if config.network == NetworkPolicy::Allowlist {
        Some(proxy::AllowlistProxy::start(
            config.network_allowlist.clone(),
        )?)
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    {
        linux::spawn(
            program,
            operands,
            run,
            secret,
            on_scope_violation,
            child_dir,
            config,
            backend,
            redirect_stdout_to_stderr,
        )
    }
    #[cfg(target_os = "macos")]
    {
        macos::spawn(
            program,
            operands,
            run,
            secret,
            on_scope_violation,
            child_dir,
            config,
            backend,
            allowlist_proxy,
            redirect_stdout_to_stderr,
        )
    }
    #[cfg(windows)]
    {
        windows::spawn(
            program,
            operands,
            run,
            secret,
            on_scope_violation,
            child_dir,
            config,
            backend,
            allowlist_proxy,
            redirect_stdout_to_stderr,
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (
            program,
            operands,
            run,
            secret,
            on_scope_violation,
            child_dir,
            allowlist_proxy,
        );
        Err(sandbox_unavailable(
            config.mode,
            "this operating system has no supported native sandbox backend",
            "pass '--sandbox off' to explicitly opt out and run unconfined",
        ))
    }
}

//! Shared external forge CLI command runner with a test/debug in-process hook.
//!
//! Consolidates subprocess execution across `gh` (`ORD_GH`), `glab` (`ORD_GLAB`),
//! `az` (`ORD_AZ`), and `tea` (`ORD_TEA`). In production release builds (neither
//! `test` nor `debug_assertions`), the in-process interceptor compiles out with
//! zero thread-local state or runtime overhead.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::display::escape;
use crate::error::CliError;

/// Maximum number of raw stderr bytes preserved from a failed forge CLI invocation.
pub(crate) const MAX_FORGE_STDERR_BYTES: usize = 4096;

/// Static specification of an external forge CLI tool.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ForgeCommandSpec<'a> {
    /// Short tool label used in error messages and test hook dispatch (`"gh"`, `"glab"`, `"az"`, `"tea"`).
    pub(crate) tool: &'a str,
    /// Environment variable overriding the executable path (e.g. `"ORD_GH"`).
    pub(crate) env_var: &'a str,
    /// Default executable name on `PATH` when `env_var` is unset.
    pub(crate) default_exe: &'a str,
    /// Non-interactive environment variables applied to the child process.
    pub(crate) extra_env: &'a [(&'a str, &'a str)],
}

/// Command specification for GitHub CLI (`gh`).
pub(crate) const GH_SPEC: ForgeCommandSpec<'static> = ForgeCommandSpec {
    tool: "gh",
    env_var: crate::forge::github::GH_ENV,
    default_exe: "gh",
    extra_env: &[("GH_PROMPT_DISABLED", "1")],
};

/// Command specification for GitLab CLI (`glab`).
pub(crate) const GLAB_SPEC: ForgeCommandSpec<'static> = ForgeCommandSpec {
    tool: "glab",
    env_var: crate::forge::gitlab::GLAB_ENV,
    default_exe: "glab",
    extra_env: &[("GLAB_NO_PROMPT", "1"), ("NO_PROMPT", "1")],
};

/// Command specification for Azure DevOps CLI (`az`).
pub(crate) const AZ_SPEC: ForgeCommandSpec<'static> = ForgeCommandSpec {
    tool: "az",
    env_var: crate::forge::azure::AZ_ENV,
    default_exe: "az",
    extra_env: &[
        ("AZURE_CORE_NO_COLOR", "1"),
        ("AZURE_CORE_ONLY_SHOW_ERRORS", "true"),
    ],
};

/// Command specification for Gitea/Forgejo CLI (`tea`).
pub(crate) const TEA_SPEC: ForgeCommandSpec<'static> = ForgeCommandSpec {
    tool: "tea",
    env_var: crate::forge::tea::TEA_ENV,
    default_exe: "tea",
    extra_env: &[],
};

/// Runs a forge CLI command, consulting the thread-local in-process test
/// interceptor when installed in `test` or `debug_assertions` builds.
pub(crate) fn run_forge_command(
    spec: &ForgeCommandSpec<'_>,
    args: &[String],
) -> Result<String, CliError> {
    run_forge_command_with_options(spec, args, None, None)
}

/// Runs a forge CLI command with an optional UTF-8 stdin payload, consulting
/// the thread-local in-process test interceptor when installed in `test` or
/// `debug_assertions` builds.
pub(crate) fn run_forge_command_with_stdin(
    spec: &ForgeCommandSpec<'_>,
    args: &[String],
    stdin_payload: Option<&str>,
) -> Result<String, CliError> {
    run_forge_command_with_options(spec, args, stdin_payload, None)
}

/// Runs a forge CLI command with an optional working directory override,
/// consulting the thread-local in-process test interceptor when installed in
/// `test` or `debug_assertions` builds.
pub(crate) fn run_forge_command_in_dir(
    spec: &ForgeCommandSpec<'_>,
    args: &[String],
    working_dir: Option<&Path>,
) -> Result<String, CliError> {
    run_forge_command_with_options(spec, args, None, working_dir)
}

fn run_forge_command_with_options(
    spec: &ForgeCommandSpec<'_>,
    args: &[String],
    stdin_payload: Option<&str>,
    working_dir: Option<&Path>,
) -> Result<String, CliError> {
    #[cfg(any(test, debug_assertions))]
    if let Some(output) = test_hook::try_intercept_with_stdin(spec.tool, args, stdin_payload) {
        if output.exit_code != 0 {
            return Err(format_forge_command_failure_code(
                spec.tool,
                Some(output.exit_code),
                &output.stderr,
            ));
        }
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }

    let exe = crate::env::var_os(spec.env_var).unwrap_or_else(|| spec.default_exe.into());
    let mut command = Command::new(exe);
    command.args(args);
    for (key, value) in spec.extra_env {
        command.env(key, value);
    }
    command
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::env::apply_to_command(&mut command);
    if let Some(dir) = working_dir {
        command.current_dir(dir);
    }

    let output = if let Some(payload) = stdin_payload {
        let mut child = command.spawn().map_err(|error| {
            CliError::Forge(format!(
                "{} could not be started: {}",
                spec.tool,
                crate::display::escape(error.to_string().as_bytes())
            ))
        })?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
        }
        child.wait_with_output().map_err(|error| {
            CliError::Forge(format!(
                "{} could not be started: {}",
                spec.tool,
                crate::display::escape(error.to_string().as_bytes())
            ))
        })?
    } else {
        command.output().map_err(|error| {
            CliError::Forge(format!(
                "{} could not be started: {}",
                spec.tool,
                crate::display::escape(error.to_string().as_bytes())
            ))
        })?
    };
    if !output.status.success() {
        return Err(format_forge_command_failure(
            spec.tool,
            output.status,
            &output.stderr,
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(not(any(test, debug_assertions)))]
mod prod {
    /// Zero-sized snapshot of the thread-local forge hook in release builds.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct ForgeHookSnapshot;

    /// Captures the calling thread's forge command hook (no-op in release builds).
    pub(crate) fn snapshot_test_hook() -> ForgeHookSnapshot {
        ForgeHookSnapshot
    }

    impl ForgeHookSnapshot {
        /// Runs `f` with the captured hook active on the current thread (no-op in release builds).
        pub(crate) fn apply_scoped<R>(&self, f: impl FnOnce() -> R) -> R {
            f()
        }
    }
}

#[cfg(not(any(test, debug_assertions)))]
pub(crate) use prod::snapshot_test_hook;

/// Returns `true` when an in-process forge CLI test hook is currently
/// installed on this thread (always `false` in production release builds).
#[cfg(not(any(test, debug_assertions)))]
pub(crate) fn has_active_test_hook() -> bool {
    false
}

/// Thread-local in-process forge CLI command interceptor for isolated tests.
#[cfg(any(test, debug_assertions))]
pub mod test_hook {
    use std::cell::RefCell;
    use std::fmt;
    use std::marker::PhantomData;
    use std::rc::Rc;
    use std::sync::Arc;

    /// Simulated exit code and captured output returned by an in-process forge
    /// CLI command interceptor.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ForgeCommandOutput {
        /// Simulated process exit status code (`0` for success).
        pub exit_code: i32,
        /// Captured standard output bytes.
        pub stdout: Vec<u8>,
        /// Captured standard error bytes.
        pub stderr: Vec<u8>,
    }

    impl ForgeCommandOutput {
        /// Creates a successful (`exit_code = 0`) response with `stdout`.
        pub fn ok(stdout: impl Into<Vec<u8>>) -> Self {
            Self {
                exit_code: 0,
                stdout: stdout.into(),
                stderr: Vec::new(),
            }
        }

        /// Creates a failed response with `exit_code` and `stderr`.
        pub fn err(exit_code: i32, stderr: impl Into<Vec<u8>>) -> Self {
            Self {
                exit_code,
                stdout: Vec::new(),
                stderr: stderr.into(),
            }
        }

        /// Creates a response with explicit `exit_code`, `stdout`, and `stderr`.
        pub fn with_output(
            exit_code: i32,
            stdout: impl Into<Vec<u8>>,
            stderr: impl Into<Vec<u8>>,
        ) -> Self {
            Self {
                exit_code,
                stdout: stdout.into(),
                stderr: stderr.into(),
            }
        }
    }

    type ForgeHandler = Arc<dyn Fn(&str, &[String]) -> ForgeCommandOutput + Send + Sync>;

    thread_local! {
        static INTERCEPTOR: RefCell<Option<ForgeHandler>> = const { RefCell::new(None) };
        static CURRENT_STDIN: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    /// Returns the stdin payload passed to the currently executing intercepted
    /// forge command, if any (for example `az devops invoke --in-file -`).
    pub fn current_stdin() -> Option<String> {
        CURRENT_STDIN.with(|cell| cell.borrow().clone())
    }

    /// Invokes the calling thread's installed forge interceptor, if any.
    #[cfg(test)]
    pub(crate) fn try_intercept(tool: &str, args: &[String]) -> Option<ForgeCommandOutput> {
        try_intercept_with_stdin(tool, args, None)
    }

    /// Invokes the calling thread's installed forge interceptor with optional
    /// stdin payload, if any.
    pub(crate) fn try_intercept_with_stdin(
        tool: &str,
        args: &[String],
        stdin_payload: Option<&str>,
    ) -> Option<ForgeCommandOutput> {
        let handler = INTERCEPTOR.with(|cell| cell.borrow().clone())?;
        struct StdinRestore(Option<String>);
        impl Drop for StdinRestore {
            fn drop(&mut self) {
                let prev = self.0.take();
                CURRENT_STDIN.with(|cell| {
                    *cell.borrow_mut() = prev;
                });
            }
        }
        let previous = CURRENT_STDIN.with(|cell| {
            std::mem::replace(&mut *cell.borrow_mut(), stdin_payload.map(str::to_owned))
        });
        let _restore = StdinRestore(previous);
        Some(handler(tool, args))
    }

    /// Restores the calling thread's previous forge command interceptor on drop.
    pub struct ForgeCommandGuard {
        previous: Option<ForgeHandler>,
        _not_send: PhantomData<Rc<()>>,
    }

    impl fmt::Debug for ForgeCommandGuard {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ForgeCommandGuard")
                .field("has_previous", &self.previous.is_some())
                .finish()
        }
    }

    impl ForgeCommandGuard {
        /// Installs `handler` as the active forge CLI command interceptor for
        /// the current thread until the returned guard is dropped.
        pub fn install<F>(handler: F) -> Self
        where
            F: Fn(&str, &[String]) -> ForgeCommandOutput + Send + Sync + 'static,
        {
            let handler: ForgeHandler = Arc::new(handler);
            let previous = INTERCEPTOR.with(|cell| cell.borrow_mut().replace(handler));
            Self {
                previous,
                _not_send: PhantomData,
            }
        }
    }

    impl Drop for ForgeCommandGuard {
        fn drop(&mut self) {
            let prev = self.previous.take();
            INTERCEPTOR.with(|cell| {
                *cell.borrow_mut() = prev;
            });
        }
    }

    /// Snapshot of the calling thread's active forge command interceptor for
    /// propagation into scoped worker threads.
    #[derive(Clone, Default)]
    pub(crate) struct ForgeHookSnapshot {
        handler: Option<ForgeHandler>,
    }

    impl fmt::Debug for ForgeHookSnapshot {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ForgeHookSnapshot")
                .field("active", &self.handler.is_some())
                .finish()
        }
    }

    /// Returns `true` when an in-process forge CLI interceptor is active on the
    /// calling thread.
    pub(crate) fn is_active() -> bool {
        INTERCEPTOR.with(|cell| cell.borrow().is_some())
    }

    /// Captures the calling thread's active forge command interceptor.
    pub(crate) fn snapshot_test_hook() -> ForgeHookSnapshot {
        ForgeHookSnapshot {
            handler: INTERCEPTOR.with(|cell| cell.borrow().clone()),
        }
    }

    impl ForgeHookSnapshot {
        /// Runs `f` with the captured forge interceptor active on the current
        /// thread, restoring any previous interceptor when `f` returns or unwinds.
        pub(crate) fn apply_scoped<R>(&self, f: impl FnOnce() -> R) -> R {
            let Some(handler) = self.handler.clone() else {
                return f();
            };
            struct Restore(Option<ForgeHandler>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    let prev = self.0.take();
                    INTERCEPTOR.with(|cell| {
                        *cell.borrow_mut() = prev;
                    });
                }
            }
            let previous = INTERCEPTOR.with(|cell| cell.borrow_mut().replace(handler));
            let _restore = Restore(previous);
            f()
        }
    }
}

#[cfg(any(test, debug_assertions))]
pub(crate) use test_hook::snapshot_test_hook;

/// Returns `true` when an in-process forge CLI test hook is currently
/// installed on this thread (always `false` in production release builds).
#[cfg(any(test, debug_assertions))]
pub(crate) fn has_active_test_hook() -> bool {
    test_hook::is_active()
}

/// Formats a failed external forge CLI invocation (`gh`/`glab`), preserving the
/// exit status and bounded, control-escaped multi-line stderr.
pub(crate) fn format_forge_command_failure(
    tool: &str,
    status: std::process::ExitStatus,
    stderr: &[u8],
) -> CliError {
    format_forge_command_failure_code(tool, status.code(), stderr)
}

/// Formats a failed forge CLI invocation from an optional exit code and raw stderr.
pub(crate) fn format_forge_command_failure_code(
    tool: &str,
    code: Option<i32>,
    stderr: &[u8],
) -> CliError {
    let exit_desc = match code {
        Some(code) => format!("exit status {code}"),
        None => "terminated by signal".to_owned(),
    };
    let truncated = stderr.len() > MAX_FORGE_STDERR_BYTES;
    let slice = stderr.get(..MAX_FORGE_STDERR_BYTES).unwrap_or(stderr);
    let mut lines = Vec::new();
    for raw_line in slice.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let trimmed = trim_ascii_spaces(line);
        if !trimmed.is_empty() {
            lines.push(escape(trimmed));
        }
    }
    let detail = if lines.is_empty() {
        "no error output".to_owned()
    } else if truncated {
        format!("{} ... (stderr truncated)", lines.join(" | "))
    } else {
        lines.join(" | ")
    };
    CliError::Forge(format!("{tool} failed ({exit_desc}): {detail}"))
}

fn trim_ascii_spaces(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |idx| idx.saturating_add(1));
    bytes.get(start..end).unwrap_or(&[])
}

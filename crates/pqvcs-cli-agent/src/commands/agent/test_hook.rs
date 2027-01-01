//! Thread-local in-process `ord agent` child-execution hook for isolated tests.
//!
//! Mirrors `pqvcs_cli_rehearse::forge::runner::test_hook`: in release builds
//! (neither `test` nor `debug_assertions`), this entire module compiles out
//! with zero thread-local state or runtime overhead.

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::keys::{AGENT_KEY_VAR, AGENT_ON_SCOPE_VIOLATION_VAR, AGENT_RUN_VAR};
use crate::prefs::ScopeViolationAction;

/// Context passed to an in-process `ord agent` child closure.
#[derive(Debug, Clone)]
pub struct AgentChildContext {
    /// Program name passed to `ord agent -- <program> <args...>`.
    pub program: OsString,
    /// Arguments passed after `<program>`.
    pub args: Vec<OsString>,
    /// Hex-encoded 16-byte run identifier (`ORD_AGENT_RUN`).
    pub run_id: String,
    /// Serialized ephemeral agent secret key (`ORD_AGENT_KEY`).
    pub agent_key: String,
    /// Effective working directory for the child run.
    pub work_dir: PathBuf,
    /// Effective scope violation action (`ORD_AGENT_ON_SCOPE_VIOLATION`).
    pub on_scope_violation: ScopeViolationAction,
}

/// Simulated child execution result returned by an in-process `ord agent` hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentChildOutcome {
    /// The child exited normally with `exit_code` and optional captured output.
    Exit {
        /// Simulated process exit status code (`0` for success).
        exit_code: i32,
        /// Captured standard output bytes forwarded to `ord agent`'s stdout.
        stdout: Vec<u8>,
        /// Captured standard error bytes forwarded to `ord agent`'s stderr.
        stderr: Vec<u8>,
    },
    /// The child exceeded its supervision deadline (`--timeout` or delegation TTL).
    TimedOut {
        /// Whether force-kill (`SIGKILL` / `TerminateProcess`) was needed.
        forced_kill: bool,
    },
}

impl AgentChildOutcome {
    /// Creates a successful (`exit_code = 0`) outcome with no output.
    pub fn ok() -> Self {
        Self::Exit {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    /// Creates an outcome with the given `exit_code` and no output.
    pub fn exit(exit_code: i32) -> Self {
        Self::Exit {
            exit_code,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    /// Creates an outcome with explicit `exit_code`, `stdout`, and `stderr`.
    pub fn with_output(
        exit_code: i32,
        stdout: impl Into<Vec<u8>>,
        stderr: impl Into<Vec<u8>>,
    ) -> Self {
        Self::Exit {
            exit_code,
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    /// Creates an immediate simulated timeout outcome.
    pub fn timed_out(forced_kill: bool) -> Self {
        Self::TimedOut { forced_kill }
    }
}

type AgentChildHandler = Rc<dyn Fn(&AgentChildContext) -> AgentChildOutcome>;

thread_local! {
    static INTERCEPTOR: RefCell<Option<AgentChildHandler>> = const { RefCell::new(None) };
}

/// Returns `true` when an in-process agent child interceptor is installed on the
/// current thread.
pub(crate) fn is_installed() -> bool {
    INTERCEPTOR.with(|cell| cell.borrow().is_some())
}

/// Invokes the calling thread's installed agent child interceptor, if any,
/// while scoping `ORD_AGENT_RUN`, `ORD_AGENT_KEY`, and
/// `ORD_AGENT_ON_SCOPE_VIOLATION` via a thread-local `EnvGuard`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_in_process(
    program: &OsStr,
    operands: &[OsString],
    run: &[u8; 16],
    secret: pqvcs_kernel::crypto::SecretKey,
    on_scope_violation: ScopeViolationAction,
    work_dir: &Path,
    budget: crate::signal::DelegationBudget,
    timeout: Option<std::time::Duration>,
    ctx: &crate::commands::RunContext,
) -> Result<crate::signal::ChildWaitOutcome, crate::error::CliError> {
    let secret_text = secret.to_text()?;
    let outcome = try_run(
        program,
        operands,
        run,
        secret_text.as_str(),
        on_scope_violation,
        work_dir,
    )
    .unwrap_or_else(AgentChildOutcome::ok);
    drop(secret_text);
    drop(secret);
    Ok(match outcome {
        AgentChildOutcome::Exit {
            exit_code,
            stdout,
            stderr,
        } => {
            if !stdout.is_empty() {
                if ctx.is_json() {
                    let _ = std::io::Write::write_all(&mut ctx.stderr_writer(), &stdout);
                } else {
                    let _ = std::io::Write::write_all(&mut ctx.stdout_writer(), &stdout);
                }
            }
            if !stderr.is_empty() {
                let _ = std::io::Write::write_all(&mut ctx.stderr_writer(), &stderr);
            }
            crate::signal::simulated_exit_outcome(exit_code)
        }
        AgentChildOutcome::TimedOut { forced_kill } => {
            crate::signal::simulated_timeout_outcome(budget, timeout, forced_kill)
        }
    })
}

fn try_run(
    program: &OsStr,
    operands: &[OsString],
    run: &[u8; 16],
    agent_key: &str,
    on_scope_violation: ScopeViolationAction,
    work_dir: &Path,
) -> Option<AgentChildOutcome> {
    let handler = INTERCEPTOR.with(|cell| cell.borrow().clone())?;
    let run_id = hex::encode(run);
    let mut env_guard = pqvcs_cli_core::env::EnvGuard::new();
    env_guard.set(AGENT_RUN_VAR, &run_id);
    env_guard.set(AGENT_KEY_VAR, agent_key);
    env_guard.set(AGENT_ON_SCOPE_VIOLATION_VAR, on_scope_violation.as_str());
    let ctx = AgentChildContext {
        program: program.to_os_string(),
        args: operands.to_vec(),
        run_id,
        agent_key: agent_key.to_owned(),
        work_dir: work_dir.to_path_buf(),
        on_scope_violation,
    };
    let outcome = handler(&ctx);
    drop(env_guard);
    Some(outcome)
}

/// Restores the calling thread's previous agent child interceptor on drop.
pub struct AgentChildGuard {
    previous: Option<AgentChildHandler>,
    _not_send: PhantomData<Rc<()>>,
}

impl fmt::Debug for AgentChildGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentChildGuard")
            .field("has_previous", &self.previous.is_some())
            .finish()
    }
}

impl AgentChildGuard {
    /// Installs `handler` as the active `ord agent` child interceptor for the
    /// current thread until the returned guard is dropped.
    pub fn install<F>(handler: F) -> Self
    where
        F: Fn(&AgentChildContext) -> AgentChildOutcome + 'static,
    {
        let handler: AgentChildHandler = Rc::new(handler);
        let previous = INTERCEPTOR.with(|cell| cell.borrow_mut().replace(handler));
        Self {
            previous,
            _not_send: PhantomData,
        }
    }
}

impl Drop for AgentChildGuard {
    fn drop(&mut self) {
        let prev = self.previous.take();
        INTERCEPTOR.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

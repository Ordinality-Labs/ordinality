//! Thread-local in-process Git command interceptor for isolated tests.
//!
//! Mirrors `pqvcs_cli_rehearse::forge::runner::test_hook`: in release builds
//! (neither `test` nor `debug_assertions`), this entire module compiles out
//! with zero thread-local state or runtime overhead.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fmt;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::Arc;

/// Simulated exit code and captured output returned by an in-process Git
/// command interceptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCommandOutput {
    /// Simulated process exit status code (`0` for success).
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
}

impl GitCommandOutput {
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

type GitHandler = Arc<dyn Fn(&[String]) -> Option<GitCommandOutput> + Send + Sync>;

thread_local! {
    static INTERCEPTOR: RefCell<Option<GitHandler>> = const { RefCell::new(None) };
}

/// Invokes the calling thread's installed Git interceptor, if any, mapping a
/// non-zero exit code to [`pqvcs_cli_core::error::CliError`].
pub(super) fn try_intercept_output(
    args: &[&OsStr],
) -> Option<Result<Vec<u8>, pqvcs_cli_core::error::CliError>> {
    let output = try_intercept(args)?;
    if output.exit_code != 0 {
        let name = super::command_name(args);
        return Some(Err(super::git_error(
            &name,
            Some(output.exit_code),
            String::from_utf8_lossy(super::cut_stderr(&output.stderr)).into_owned(),
        )));
    }
    Some(Ok(output.stdout))
}

/// Invokes the calling thread's installed Git interceptor for interactive
/// unit-returning commands.
pub(super) fn try_intercept_unit(
    args: &[&OsStr],
) -> Option<Result<(), pqvcs_cli_core::error::CliError>> {
    try_intercept_output(args).map(|res| res.map(|_| ()))
}

/// Invokes the calling thread's installed Git interceptor, if any.
/// Returning `None` falls through to executing the real Git binary.
pub(super) fn try_intercept(args: &[&OsStr]) -> Option<GitCommandOutput> {
    let handler = INTERCEPTOR.with(|cell| cell.borrow().clone())?;
    let owned: Vec<String> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    handler(&owned)
}

/// Restores the calling thread's previous Git command interceptor on drop.
pub struct GitCommandGuard {
    previous: Option<GitHandler>,
    _not_send: PhantomData<Rc<()>>,
}

impl fmt::Debug for GitCommandGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitCommandGuard")
            .field("has_previous", &self.previous.is_some())
            .finish()
    }
}

impl GitCommandGuard {
    /// Installs `handler` as the active Git command interceptor for the current
    /// thread until the returned guard is dropped. Returning `None` from
    /// `handler` delegates that invocation to the real Git executable.
    pub fn install<F>(handler: F) -> Self
    where
        F: Fn(&[String]) -> Option<GitCommandOutput> + Send + Sync + 'static,
    {
        let handler: GitHandler = Arc::new(handler);
        let previous = INTERCEPTOR.with(|cell| cell.borrow_mut().replace(handler));
        Self {
            previous,
            _not_send: PhantomData,
        }
    }
}

impl Drop for GitCommandGuard {
    fn drop(&mut self) {
        let prev = self.previous.take();
        INTERCEPTOR.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

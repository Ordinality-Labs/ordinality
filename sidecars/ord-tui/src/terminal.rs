//! Terminal session guard, idempotent restore helper, and panic hook for `ord-tui`.

use std::io::{self, IsTerminal, Write};
use std::panic::PanicHookInfo;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;

use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};

static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOUSE_CAPTURED: AtomicBool = AtomicBool::new(false);

/// Returns `true` if a terminal raw-mode / alternate-screen session is currently marked active.
pub fn is_terminal_active() -> bool {
    TERMINAL_ACTIVE.load(Ordering::SeqCst)
}

/// Idempotently restores terminal state (disables mouse capture if active, disables raw mode,
/// leaves the alternate screen, and flushes stdout).
///
/// Safe to call from both [`Drop`] and a panic hook: only the first call after entering a
/// terminal session performs the teardown sequence; subsequent calls are no-ops.
pub fn restore_terminal() {
    restore_terminal_with(|| {
        if MOUSE_CAPTURED.swap(false, Ordering::SeqCst) {
            let _ = execute!(io::stdout(), DisableMouseCapture);
        }
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        let _ = io::stdout().flush();
    });
}

/// Runs `restore_fn` at most once while `TERMINAL_ACTIVE` is `true`, then marks the session
/// inactive. Exposed for deterministic verification of idempotent restore semantics.
pub fn restore_terminal_with<F: FnOnce()>(restore_fn: F) -> bool {
    if !TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
        return false;
    }
    restore_fn();
    true
}

/// Composes a panic hook that invokes `restore_fn` before chaining to `previous`.
pub fn chain_panic_hook<R, P>(
    restore_fn: R,
    previous: P,
) -> Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static>
where
    R: Fn() + Sync + Send + 'static,
    P: Fn(&PanicHookInfo<'_>) + Sync + Send + 'static,
{
    Box::new(move |panic_info| {
        restore_fn();
        previous(panic_info);
    })
}

/// Installs a process-wide panic hook (once) that idempotently restores the terminal before
/// chaining to the previously registered panic hook so panic diagnostics remain visible on stderr.
pub fn install_panic_hook() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(chain_panic_hook(restore_terminal, previous));
    });
}

/// RAII guard that enters raw mode and the alternate screen on creation and restores them on drop.
pub struct TerminalGuard {
    mouse_captured: bool,
}

impl TerminalGuard {
    /// Enters raw mode, switches to the alternate screen, and optionally enables mouse capture.
    pub fn enter(enable_mouse: bool) -> io::Result<Self> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(io::Error::other(
                "ord-tui requires an interactive terminal (stdin and stdout must be a TTY)",
            ));
        }
        enable_raw_mode()?;
        TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
        if let Err(err) = execute!(io::stdout(), EnterAlternateScreen) {
            restore_terminal();
            return Err(err);
        }
        if enable_mouse {
            if let Err(err) = execute!(io::stdout(), EnableMouseCapture) {
                restore_terminal();
                return Err(err);
            }
            MOUSE_CAPTURED.store(true, Ordering::SeqCst);
        }
        Ok(Self {
            mouse_captured: enable_mouse,
        })
    }

    /// Returns whether mouse capture is currently active on this terminal guard.
    pub fn mouse_captured(&self) -> bool {
        self.mouse_captured
    }

    /// Toggles terminal mouse capture if the requested state differs from the current state.
    pub fn set_mouse_capture(&mut self, enabled: bool) -> io::Result<()> {
        if self.mouse_captured == enabled {
            return Ok(());
        }
        if enabled {
            execute!(io::stdout(), EnableMouseCapture)?;
        } else {
            execute!(io::stdout(), DisableMouseCapture)?;
        }
        self.mouse_captured = enabled;
        MOUSE_CAPTURED.store(enabled, Ordering::SeqCst);
        Ok(())
    }

    /// Suspends raw mode, mouse capture, and the alternate screen so an interactive external
    /// command (such as `$EDITOR`, `:`, or a custom command) can own the foreground terminal,
    /// then reliably restores the alternate screen, raw mode, and mouse capture before returning —
    /// even when `f` returns an error or the child exits with a non-zero status.
    pub fn suspend_for<T, F>(&mut self, f: F) -> io::Result<T>
    where
        F: FnOnce() -> T,
    {
        let restore_mouse = self.mouse_captured;
        suspend_and_resume_with(
            || {
                if restore_mouse && MOUSE_CAPTURED.swap(false, Ordering::SeqCst) {
                    let _ = execute!(io::stdout(), DisableMouseCapture);
                }
                let _ = disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen);
                TERMINAL_ACTIVE.store(false, Ordering::SeqCst);
                io::stdout().flush()
            },
            f,
            || {
                let mut first_err: Option<io::Error> = None;
                if let Err(err) = execute!(io::stdout(), EnterAlternateScreen) {
                    first_err.get_or_insert(err);
                }
                if let Err(err) = enable_raw_mode() {
                    first_err.get_or_insert(err);
                } else {
                    TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
                }
                if restore_mouse {
                    if let Err(err) = execute!(io::stdout(), EnableMouseCapture) {
                        first_err.get_or_insert(err);
                    } else {
                        MOUSE_CAPTURED.store(true, Ordering::SeqCst);
                    }
                }
                if let Err(err) = io::stdout().flush() {
                    first_err.get_or_insert(err);
                }
                match first_err {
                    Some(err) => Err(err),
                    None => Ok(()),
                }
            },
        )
    }
}

/// Deterministic helper implementing the suspend -> run -> always-resume protocol.
/// Exposed for unit tests verifying teardown/restore ordering on both success and failure.
pub fn suspend_and_resume_with<T, S, F, R>(suspend: S, run: F, resume: R) -> io::Result<T>
where
    S: FnOnce() -> io::Result<()>,
    F: FnOnce() -> T,
    R: FnOnce() -> io::Result<()>,
{
    suspend()?;
    let output = run();
    resume()?;
    Ok(output)
}

/// Writes an OSC 52 clipboard sequence for `text` to `writer` and flushes it.
pub fn write_osc52_to<W: Write>(writer: &mut W, text: &str, in_tmux: bool) -> io::Result<()> {
    let seq = crate::clipboard::encode_osc52(text, in_tmux);
    writer.write_all(seq.as_bytes())?;
    writer.flush()
}

/// Writes an OSC 52 clipboard sequence for `text` to stdout and flushes it,
/// automatically wrapping in tmux DCS passthrough when `TMUX` is set.
pub fn write_osc52(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout();
    write_osc52_to(&mut stdout, text, crate::clipboard::in_tmux_env())
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

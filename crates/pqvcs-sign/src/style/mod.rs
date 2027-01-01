//! Zero-dependency ANSI SGR styling and color-enablement resolution for
//! `pqvcs-sign`.
//!
//! All untrusted bytes from signature files, claims, and external metadata MUST
//! be escaped via [`crate::display::escape`] before being wrapped in ANSI SGR
//! sequences.

use std::ffi::OsString;

pub(crate) use pqvcs_sign_cli_schema::ColorChoice;

/// Color policy derived solely from process environment variables under
/// `--color=auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnvColorPolicy {
    /// Force ANSI color on regardless of terminal state (`CLICOLOR_FORCE`).
    Always,
    /// Disable ANSI color regardless of terminal state (`NO_COLOR`, `TERM=dumb`, `CLICOLOR=0`).
    Never,
    /// Defer color enablement to each output stream's terminal check.
    UseTty,
}

/// Evaluates the environment-variable color policy once in standard precedence:
/// 1. Non-empty `NO_COLOR`, `TERM=dumb`, or `CLICOLOR=0` disables color.
/// 2. Non-empty, non-`"0"` `CLICOLOR_FORCE` enables color.
/// 3. Otherwise, defer to each stream's terminal state.
pub(crate) fn resolve_env_color_policy(env: impl Fn(&str) -> Option<OsString>) -> EnvColorPolicy {
    if env("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return EnvColorPolicy::Never;
    }
    if env("TERM").is_some_and(|v| v == "dumb") {
        return EnvColorPolicy::Never;
    }
    if env("CLICOLOR").is_some_and(|v| v == "0") {
        return EnvColorPolicy::Never;
    }
    if env("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0") {
        return EnvColorPolicy::Always;
    }
    EnvColorPolicy::UseTty
}

/// Resolves whether a single output stream (stdout or stderr) should emit ANSI
/// SGR styling, using standard precedence:
/// 1. `--json` or `--color=never` disables color.
/// 2. `--color=always` enables color.
/// 3. For `--color=auto`, non-empty `NO_COLOR`, `TERM=dumb`, or `CLICOLOR=0`
///    disables color.
/// 4. Non-empty, non-`"0"` `CLICOLOR_FORCE` enables color.
/// 5. Otherwise, match `is_tty()`.
pub(crate) fn resolve_stream_color_with_env(
    choice: ColorChoice,
    is_json: bool,
    env: impl Fn(&str) -> Option<OsString>,
    is_tty: impl FnOnce() -> bool,
) -> bool {
    if is_json || choice == ColorChoice::Never {
        return false;
    }
    if choice == ColorChoice::Always {
        return true;
    }
    match resolve_env_color_policy(env) {
        EnvColorPolicy::Always => true,
        EnvColorPolicy::Never => false,
        EnvColorPolicy::UseTty => is_tty(),
    }
}

/// Resolves whether a single stream should emit ANSI styling against the
/// process environment.
pub(crate) fn resolve_stream_color(
    choice: ColorChoice,
    is_json: bool,
    is_tty: impl FnOnce() -> bool,
) -> bool {
    resolve_stream_color_with_env(choice, is_json, |name| std::env::var_os(name), is_tty)
}

/// Resolves whether a single output stream should emit ANSI SGR styling,
/// gating interactive `--color=auto` ANSI on Win32 VT enablement and
/// attempting VT enablement when forced color targets a TTY.
pub(crate) fn resolve_stream_color_with_env_and_vt(
    choice: ColorChoice,
    is_json: bool,
    env: impl Fn(&str) -> Option<OsString>,
    is_tty: impl FnOnce() -> bool,
    enable_vt: impl FnOnce() -> pqvcs_platform_signers::win_console::VtEnableResult,
) -> bool {
    if is_json || choice == ColorChoice::Never {
        return false;
    }
    if choice == ColorChoice::Always {
        if is_tty() {
            let _ = enable_vt();
        }
        return true;
    }
    match resolve_env_color_policy(env) {
        EnvColorPolicy::Always => {
            if is_tty() {
                let _ = enable_vt();
            }
            true
        }
        EnvColorPolicy::Never => false,
        EnvColorPolicy::UseTty => {
            if !is_tty() {
                return false;
            }
            !matches!(
                enable_vt(),
                pqvcs_platform_signers::win_console::VtEnableResult::Failed
            )
        }
    }
}

/// Resolves whether a single stream should emit ANSI styling against the
/// process environment, gating interactive ANSI on Win32 VT enablement.
pub(crate) fn resolve_stream_color_with_vt(
    choice: ColorChoice,
    is_json: bool,
    is_tty: impl FnOnce() -> bool,
    enable_vt: impl FnOnce() -> pqvcs_platform_signers::win_console::VtEnableResult,
) -> bool {
    resolve_stream_color_with_env_and_vt(
        choice,
        is_json,
        |name| std::env::var_os(name),
        is_tty,
        enable_vt,
    )
}

/// Resolves independent `(stdout_color, stderr_color)` flags using caller-supplied
/// environment and terminal probes, evaluating the environment policy at most once
/// and probing each terminal only when neither flags nor environment decide color.
#[cfg(test)]
pub(crate) fn resolve_stdio_colors_with_env_and_tty(
    choice: ColorChoice,
    is_json: bool,
    env: impl Fn(&str) -> Option<OsString>,
    stdout_is_tty: impl FnOnce() -> bool,
    stderr_is_tty: impl FnOnce() -> bool,
) -> (bool, bool) {
    if is_json || choice == ColorChoice::Never {
        return (false, false);
    }
    if choice == ColorChoice::Always {
        return (true, true);
    }
    match resolve_env_color_policy(env) {
        EnvColorPolicy::Always => (true, true),
        EnvColorPolicy::Never => (false, false),
        EnvColorPolicy::UseTty => (stdout_is_tty(), stderr_is_tty()),
    }
}

/// Zero-dependency semantic ANSI SGR styler for `pqvcs-sign` output.
///
/// When `enabled` is `false`, every styling method returns the input text
/// verbatim with zero ANSI escape bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SignStyle {
    enabled: bool,
}

impl SignStyle {
    /// Creates a [`SignStyle`] with explicit enablement.
    pub(crate) const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Plain, unstyled output with zero ANSI escape bytes.
    #[cfg(test)]
    pub(crate) const fn plain() -> Self {
        Self { enabled: false }
    }

    /// Whether ANSI SGR escape sequences will be emitted.
    #[cfg(test)]
    pub(crate) const fn is_enabled(self) -> bool {
        self.enabled
    }

    fn paint(self, code: &str, text: &str) -> String {
        if !self.enabled || text.is_empty() {
            return text.to_owned();
        }
        format!("\x1b[{code}m{text}\x1b[0m")
    }

    /// Positive status header (`verified`, `signed`, `attested`, `rotated`, `Created ...`): bold green.
    pub(crate) fn ok(self, text: &str) -> String {
        self.paint("1;32", text)
    }

    /// Negative or error header (`NOT VERIFIED`, `pqvcs-sign:`, `revoked`): bold red.
    pub(crate) fn err(self, text: &str) -> String {
        self.paint("1;31", text)
    }

    /// Warning banner or caution (`not verified: ...`, `warning:`, interim notes): bold yellow.
    pub(crate) fn warn(self, text: &str) -> String {
        self.paint("1;33", text)
    }

    /// Checked claims section header: cyan.
    pub(crate) fn checked(self, text: &str) -> String {
        self.paint("36", text)
    }

    /// Unchecked claims section header: yellow.
    pub(crate) fn unchecked(self, text: &str) -> String {
        self.paint("33", text)
    }

    /// Key_ID hex identifier: cyan.
    pub(crate) fn key_id(self, text: &str) -> String {
        self.paint("36", text)
    }

    /// Metadata field label (`digest`, `length`, `key`, `profile`, ...): dim.
    pub(crate) fn label(self, text: &str) -> String {
        self.paint("2", text)
    }

    /// Primary emphasis (tool name in `--version`): bold.
    pub(crate) fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }

    /// Secondary guidance or placeholder (`(none)`, trust hints, build metadata): dim.
    pub(crate) fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }
}

/// Strips ANSI CSI SGR sequences (`\x1b[...m`), preserving standalone `\x1b`
/// bytes and all non-escape text.
#[cfg(test)]
pub(crate) fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            let _ = chars.by_ref().find(|&c| c == 'm');
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests;

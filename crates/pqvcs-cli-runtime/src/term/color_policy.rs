//! Per-stream ANSI color policy resolution shared between stdout and stderr.

use crate::console::VtEnableResult;

use super::ColorChoice;

/// Resolved per-stream color policy before TTY / Win32 VT probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamColorPolicy {
    /// Color is definitively disabled (no TTY or VT probe needed).
    Disabled,
    /// Color is forced on (`--color=always`, `CLICOLOR_FORCE`, or `ui.color=always`);
    /// Win32 VT enablement is still attempted if the stream is a TTY.
    Forced,
    /// Color depends on interactive TTY detection and Win32 VT enablement.
    Auto,
}

/// Resolves per-stream color policy for non-JSON commands using standard
/// precedence: explicit `--color`, then non-empty `NO_COLOR` or `TERM=dumb`,
/// then non-empty `CLICOLOR_FORCE`, then `ui.color` preference (when `--color`
/// was omitted), and finally automatic TTY/VT detection.
pub(super) fn resolve_color_policy(
    choice: Option<ColorChoice>,
    pref_choice: Option<ColorChoice>,
) -> StreamColorPolicy {
    match choice {
        Some(ColorChoice::Always) => return StreamColorPolicy::Forced,
        Some(ColorChoice::Never) => return StreamColorPolicy::Disabled,
        Some(ColorChoice::Auto) | None => {}
    }
    if crate::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return StreamColorPolicy::Disabled;
    }
    if crate::env::var_os("TERM").is_some_and(|v| v == "dumb") {
        return StreamColorPolicy::Disabled;
    }
    if crate::env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty()) {
        return StreamColorPolicy::Forced;
    }
    if choice.is_none() {
        match pref_choice {
            Some(ColorChoice::Always) => return StreamColorPolicy::Forced,
            Some(ColorChoice::Never) => return StreamColorPolicy::Disabled,
            Some(ColorChoice::Auto) | None => {}
        }
    }
    StreamColorPolicy::Auto
}

/// Applies a resolved [`StreamColorPolicy`] to a stream using lazy TTY and
/// Win32 VT enablement probes.
pub(super) fn apply_color_policy(
    policy: StreamColorPolicy,
    is_tty: &mut impl FnMut() -> bool,
    enable_vt: impl FnOnce() -> VtEnableResult,
) -> bool {
    match policy {
        StreamColorPolicy::Disabled => false,
        StreamColorPolicy::Forced => {
            if is_tty() {
                let _ = enable_vt();
            }
            true
        }
        StreamColorPolicy::Auto => {
            if !is_tty() {
                return false;
            }
            !matches!(enable_vt(), VtEnableResult::Failed)
        }
    }
}

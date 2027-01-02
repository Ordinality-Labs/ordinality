use std::cell::Cell;

use super::{ColorChoice, Presentation, UiPreferences, Verbosity, VtEnableResult};
use crate::env::EnvGuard;

#[test]
fn resolve_with_tty_probes_and_vt_defers_stderr_tty_and_vt_probes() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR_FORCE");

    let run = |color: Option<ColorChoice>, prefs: &UiPreferences| {
        let stderr_tty_calls = Cell::new(0usize);
        let stderr_vt_calls = Cell::new(0usize);
        let pres = Presentation::resolve_with_tty_probes_and_vt(
            color,
            false,
            None,
            false,
            Verbosity::Normal,
            prefs,
            || true,
            || VtEnableResult::Enabled,
            || {
                stderr_tty_calls.set(stderr_tty_calls.get() + 1);
                true
            },
            || {
                stderr_vt_calls.set(stderr_vt_calls.get() + 1);
                VtEnableResult::Enabled
            },
        );
        (pres, stderr_tty_calls.get(), stderr_vt_calls.get())
    };

    let default_prefs = UiPreferences::default();

    // Auto / omitted --color must not invoke stderr TTY or VT closures at startup.
    for choice in [None, Some(ColorChoice::Auto)] {
        let (pres, tty_calls, vt_calls) = run(choice, &default_prefs);
        assert!(pres.color);
        assert_eq!(
            tty_calls, 0,
            "stderr TTY probe must be deferred for {choice:?}"
        );
        assert_eq!(
            vt_calls, 0,
            "stderr VT probe must be deferred for {choice:?}"
        );
        assert!(pres.stderr_color_deferred);
        assert!(!pres.stderr_color);

        // Resolving lazily on first stderr emission probes TTY and VT cleanly.
        let lazy_tty = Cell::new(0usize);
        let lazy_vt = Cell::new(0usize);
        assert!(pres.resolve_stderr_color_with(
            || {
                lazy_tty.set(lazy_tty.get() + 1);
                true
            },
            || {
                lazy_vt.set(lazy_vt.get() + 1);
                VtEnableResult::Enabled
            },
        ));
        assert_eq!(lazy_tty.get(), 1);
        assert_eq!(lazy_vt.get(), 1);

        // Piped stderr skips VT enablement and disables color.
        let piped_vt = Cell::new(0usize);
        assert!(!pres.resolve_stderr_color_with(
            || false,
            || {
                piped_vt.set(piped_vt.get() + 1);
                VtEnableResult::Enabled
            },
        ));
        assert_eq!(piped_vt.get(), 0);

        // Failed Win32 VT enablement disables color on interactive stderr.
        assert!(!pres.resolve_stderr_color_with(|| true, || VtEnableResult::Failed));
    }

    // --color=always and CLICOLOR_FORCE also defer stderr VT probing until stderr output.
    let (forced, tty_calls, vt_calls) = run(Some(ColorChoice::Always), &default_prefs);
    assert!(forced.color);
    assert!(forced.stderr_color);
    assert_eq!(tty_calls, 0);
    assert_eq!(vt_calls, 0);
    assert!(forced.stderr_color_deferred);
    let forced_vt = Cell::new(0usize);
    assert!(forced.resolve_stderr_color_with(
        || true,
        || {
            forced_vt.set(forced_vt.get() + 1);
            VtEnableResult::Enabled
        },
    ));
    assert_eq!(forced_vt.get(), 1);

    // --color=never and NO_COLOR resolve stderr to Disabled with zero probes.
    let (never, tty_calls, vt_calls) = run(Some(ColorChoice::Never), &default_prefs);
    assert!(!never.color);
    assert!(!never.stderr_color);
    assert_eq!(tty_calls, 0);
    assert_eq!(vt_calls, 0);
    assert!(!never.stderr_color_deferred);
    assert!(!never.resolve_stderr_color_with(|| unreachable!(), || unreachable!()));

    env.set("NO_COLOR", "1");
    let (no_color, tty_calls, vt_calls) = run(None, &default_prefs);
    assert!(!no_color.color);
    assert!(!no_color.stderr_color);
    assert_eq!(tty_calls, 0);
    assert_eq!(vt_calls, 0);
    assert!(!no_color.stderr_color_deferred);
    env.remove("NO_COLOR");

    // ui.color=always defers stderr VT probing while honoring precedence.
    let always_prefs = UiPreferences {
        color: Some(ColorChoice::Always),
        ..UiPreferences::default()
    };
    let (pref_always, tty_calls, vt_calls) = run(None, &always_prefs);
    assert!(pref_always.color);
    assert!(pref_always.stderr_color);
    assert_eq!(tty_calls, 0);
    assert_eq!(vt_calls, 0);
    assert!(pref_always.stderr_color_deferred);
}

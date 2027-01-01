use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;

use super::{
    resolve_stdio_colors_with_env_and_tty, resolve_stream_color_with_env, strip_ansi, ColorChoice,
    SignStyle,
};

type StyleFn = fn(SignStyle, &str) -> String;

fn env_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| OsString::from(v))
    }
}

#[test]
fn color_precedence_honors_flags_and_env() {
    // --json always disables color even with --color=always and CLICOLOR_FORCE=1.
    assert!(!resolve_stream_color_with_env(
        ColorChoice::Always,
        true,
        env_map(&[("CLICOLOR_FORCE", "1")]),
        || true
    ));

    // --color=never always disables color even with CLICOLOR_FORCE=1 and TTY.
    assert!(!resolve_stream_color_with_env(
        ColorChoice::Never,
        false,
        env_map(&[("CLICOLOR_FORCE", "1")]),
        || true
    ));

    // --color=always overrides NO_COLOR, TERM=dumb, CLICOLOR=0, and non-TTY.
    assert!(resolve_stream_color_with_env(
        ColorChoice::Always,
        false,
        env_map(&[("NO_COLOR", "1"), ("TERM", "dumb"), ("CLICOLOR", "0")]),
        || false
    ));

    // --color=auto disables on non-empty NO_COLOR even with CLICOLOR_FORCE=1 and TTY.
    assert!(!resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")]),
        || true
    ));
    // Empty NO_COLOR does NOT disable color (per no-color.org).
    assert!(resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[("NO_COLOR", "")]),
        || true
    ));

    // TERM=dumb disables color even with CLICOLOR_FORCE=1 and TTY.
    assert!(!resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[("TERM", "dumb"), ("CLICOLOR_FORCE", "1")]),
        || true
    ));

    // CLICOLOR=0 disables color even with TTY.
    assert!(!resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[("CLICOLOR", "0")]),
        || true
    ));

    // CLICOLOR_FORCE=1 enables color on non-TTY.
    assert!(resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[("CLICOLOR_FORCE", "1")]),
        || false
    ));
    // CLICOLOR_FORCE=0 or empty does NOT force color on non-TTY.
    assert!(!resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[("CLICOLOR_FORCE", "0")]),
        || false
    ));
    assert!(!resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[("CLICOLOR_FORCE", "")]),
        || false
    ));

    // Default --color=auto matches TTY.
    assert!(resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[]),
        || true
    ));
    assert!(!resolve_stream_color_with_env(
        ColorChoice::Auto,
        false,
        env_map(&[]),
        || false
    ));
}

#[test]
fn stdio_colors_resolve_independently() {
    let (out, err) = resolve_stdio_colors_with_env_and_tty(
        ColorChoice::Auto,
        false,
        env_map(&[]),
        || false,
        || true,
    );
    assert!(!out);
    assert!(err);

    let (out, err) = resolve_stdio_colors_with_env_and_tty(
        ColorChoice::Auto,
        false,
        env_map(&[]),
        || true,
        || false,
    );
    assert!(out);
    assert!(!err);
}

#[test]
fn stdio_colors_read_each_env_var_at_most_once() {
    let counts: RefCell<BTreeMap<String, usize>> = RefCell::new(BTreeMap::new());
    let (out, err) = resolve_stdio_colors_with_env_and_tty(
        ColorChoice::Auto,
        false,
        |key| {
            *counts.borrow_mut().entry(key.to_owned()).or_insert(0) += 1;
            None
        },
        || true,
        || false,
    );
    assert!(out);
    assert!(!err);
    let counts = counts.borrow();
    for var in ["NO_COLOR", "TERM", "CLICOLOR", "CLICOLOR_FORCE"] {
        assert_eq!(
            counts.get(var).copied().unwrap_or(0),
            1,
            "expected {var} to be read exactly once"
        );
    }
}

#[test]
fn stdio_colors_skip_tty_probes_when_flags_or_env_decide() {
    type EnvPairs<'a> = &'a [(&'a str, &'a str)];
    let cases: &[(ColorChoice, bool, EnvPairs<'_>, (bool, bool))] = &[
        (ColorChoice::Auto, true, &[], (false, false)),
        (ColorChoice::Never, false, &[], (false, false)),
        (ColorChoice::Always, false, &[], (true, true)),
        (
            ColorChoice::Auto,
            false,
            &[("NO_COLOR", "1")],
            (false, false),
        ),
        (
            ColorChoice::Auto,
            false,
            &[("TERM", "dumb")],
            (false, false),
        ),
        (
            ColorChoice::Auto,
            false,
            &[("CLICOLOR", "0")],
            (false, false),
        ),
        (
            ColorChoice::Auto,
            false,
            &[("CLICOLOR_FORCE", "1")],
            (true, true),
        ),
    ];

    for &(choice, is_json, pairs, expected) in cases {
        let mut stdout_probed = false;
        let mut stderr_probed = false;
        let result = resolve_stdio_colors_with_env_and_tty(
            choice,
            is_json,
            env_map(pairs),
            || {
                stdout_probed = true;
                true
            },
            || {
                stderr_probed = true;
                true
            },
        );
        assert_eq!(
            result, expected,
            "choice={choice:?} is_json={is_json} pairs={pairs:?}"
        );
        assert!(
            !stdout_probed,
            "stdout TTY should not be probed for choice={choice:?} is_json={is_json} pairs={pairs:?}"
        );
        assert!(
            !stderr_probed,
            "stderr TTY should not be probed for choice={choice:?} is_json={is_json} pairs={pairs:?}"
        );
    }
}

#[test]
fn sign_style_plain_and_colored_roundtrip() {
    let plain = SignStyle::plain();
    let colored = SignStyle::new(true);
    assert!(!plain.is_enabled());
    assert!(colored.is_enabled());

    let samples: &[(&str, StyleFn)] = &[
        ("verified", SignStyle::ok),
        ("NOT VERIFIED", SignStyle::err),
        ("not verified: warning", SignStyle::warn),
        ("claims checked:", SignStyle::checked),
        ("unchecked signer claims:", SignStyle::unchecked),
        ("0123456789abcdef", SignStyle::key_id),
        ("digest", SignStyle::label),
        ("pqvcs-sign", SignStyle::bold),
        ("(none)", SignStyle::dim),
    ];

    for &(text, f) in samples {
        assert_eq!(f(plain, text), text);
        assert!(!f(plain, text).contains('\x1b'));

        let styled = f(colored, text);
        assert!(styled.contains('\x1b'), "expected ANSI for {text}");
        assert!(styled.ends_with("\x1b[0m"));
        assert_eq!(strip_ansi(&styled), text);

        // Empty string never emits stray escape codes.
        assert_eq!(f(colored, ""), "");
    }
}

#[test]
fn stream_color_with_vt_gates_auto_and_probes_forced_color() {
    use super::resolve_stream_color_with_env_and_vt;
    use pqvcs_platform_signers::win_console::VtEnableResult;
    use std::cell::Cell;

    for (vt, expected) in [
        (VtEnableResult::Enabled, true),
        (VtEnableResult::NotConsole, true),
        (VtEnableResult::Failed, false),
    ] {
        let calls = Cell::new(0usize);
        let enabled = resolve_stream_color_with_env_and_vt(
            ColorChoice::Auto,
            false,
            env_map(&[]),
            || true,
            || {
                calls.set(calls.get() + 1);
                vt
            },
        );
        assert_eq!(enabled, expected, "vt={vt:?}");
        assert_eq!(calls.get(), 1, "vt={vt:?}");
    }

    // Forced color on TTY attempts VT enablement without downgrading on Failed.
    for (choice, pairs) in [
        (ColorChoice::Always, &[][..]),
        (ColorChoice::Auto, &[("CLICOLOR_FORCE", "1")][..]),
    ] {
        let tty_calls = Cell::new(0usize);
        assert!(resolve_stream_color_with_env_and_vt(
            choice,
            false,
            env_map(pairs),
            || true,
            || {
                tty_calls.set(tty_calls.get() + 1);
                VtEnableResult::Failed
            },
        ));
        assert_eq!(tty_calls.get(), 1, "choice={choice:?} pairs={pairs:?}");

        let pipe_calls = Cell::new(0usize);
        assert!(resolve_stream_color_with_env_and_vt(
            choice,
            false,
            env_map(pairs),
            || false,
            || {
                pipe_calls.set(pipe_calls.get() + 1);
                VtEnableResult::Failed
            },
        ));
        assert_eq!(pipe_calls.get(), 0, "choice={choice:?} pairs={pairs:?}");
    }

    // Non-TTY, --color=never, --json, NO_COLOR, TERM=dumb, and CLICOLOR=0 never invoke VT.
    type EnvPairs<'a> = &'a [(&'a str, &'a str)];
    let suppressed: &[(ColorChoice, bool, EnvPairs<'_>, bool)] = &[
        (ColorChoice::Auto, false, &[], false),
        (ColorChoice::Never, false, &[], true),
        (ColorChoice::Always, true, &[], true),
        (ColorChoice::Auto, false, &[("NO_COLOR", "1")], true),
        (ColorChoice::Auto, false, &[("TERM", "dumb")], true),
        (ColorChoice::Auto, false, &[("CLICOLOR", "0")], true),
    ];
    for &(choice, is_json, pairs, is_tty) in suppressed {
        let calls = Cell::new(0usize);
        assert!(!resolve_stream_color_with_env_and_vt(
            choice,
            is_json,
            env_map(pairs),
            || is_tty,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Enabled
            },
        ));
        assert_eq!(
            calls.get(),
            0,
            "choice={choice:?} is_json={is_json} pairs={pairs:?}"
        );
    }
}

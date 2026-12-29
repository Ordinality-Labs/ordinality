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

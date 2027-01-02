#![cfg(test)]

use std::ffi::OsString;

use super::dispatch::parse_cli_from;
use super::expand_cli_aliases_from;

fn os_args(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

#[test]
fn expand_cli_aliases_skips_and_preserves_all_five_global_flags() {
    use pqvcs_cli_core::env::EnvGuard;

    let tmp =
        std::env::temp_dir().join(format!("ord-cli-alias-global-flags-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("preferences"), "alias.st = status\n").unwrap();

    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", tmp.as_os_str());

    let cases: &[(&[&str], &[&str])] = &[
        (
            &["ord", "--no-pager", "st"],
            &["ord", "--no-pager", "status"],
        ),
        (
            &["ord", "--color", "never", "st"],
            &["ord", "--color", "never", "status"],
        ),
        (
            &["ord", "--color=always", "st"],
            &["ord", "--color=always", "status"],
        ),
        (
            &["ord", "--time", "utc", "st"],
            &["ord", "--time", "utc", "status"],
        ),
        (
            &["ord", "--time=relative", "st"],
            &["ord", "--time=relative", "status"],
        ),
        (
            &[
                "ord",
                "-C",
                ".",
                "--no-pager",
                "--color=never",
                "--time",
                "utc",
                "st",
                "--json",
            ],
            &[
                "ord",
                "-C",
                ".",
                "--no-pager",
                "--color=never",
                "--time",
                "utc",
                "status",
                "--json",
            ],
        ),
        (
            &["ord", "-R", ".", "--no-pager", "st"],
            &["ord", "-R", ".", "--no-pager", "status"],
        ),
        (
            &["ord", "--repository=.", "--color", "auto", "st"],
            &["ord", "--repository=.", "--color", "auto", "status"],
        ),
    ];

    for (input, expected) in cases {
        let actual = expand_cli_aliases_from(None, os_args(input)).unwrap();
        assert_eq!(actual, os_args(expected), "input={input:?}");
    }

    // Missing/flag-like value after --color or --time must not swallow the flag.
    let raw = os_args(&["ord", "--color", "--help"]);
    assert_eq!(expand_cli_aliases_from(None, raw.clone()).unwrap(), raw);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn clap_typo_suggestions_and_color_suppression() {
    use pqvcs_cli_core::env::EnvGuard;

    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR_FORCE");

    let err = parse_cli_from(&os_args(&["ord", "stauts"])).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    let plain = err.render().to_string();
    assert!(
        plain.contains("status"),
        "expected `status` suggestion in clap error:\n{plain}"
    );

    let flag_err = parse_cli_from(&os_args(&["ord", "diff", "--stat-only"])).unwrap_err();
    assert_eq!(flag_err.exit_code(), 2);
    let flag_plain = flag_err.render().to_string();
    assert!(
        flag_plain.contains("--stat"),
        "expected `--stat` suggestion in clap error:\n{flag_plain}"
    );

    let colored = parse_cli_from(&os_args(&["ord", "--color=always", "stauts"])).unwrap_err();
    assert!(
        colored
            .render()
            .ansi()
            .to_string()
            .as_bytes()
            .contains(&0x1b),
        "expected ANSI escape codes with --color=always"
    );

    let never = parse_cli_from(&os_args(&["ord", "--color", "never", "stauts"])).unwrap_err();
    assert!(
        !never.render().ansi().to_string().as_bytes().contains(&0x1b),
        "expected zero ANSI bytes with --color never"
    );

    env.set("NO_COLOR", "1");
    let no_color = parse_cli_from(&os_args(&["ord", "stauts"])).unwrap_err();
    assert!(
        !no_color
            .render()
            .ansi()
            .to_string()
            .as_bytes()
            .contains(&0x1b),
        "expected zero ANSI bytes with NO_COLOR=1"
    );

    env.remove("NO_COLOR");
    env.set("TERM", "dumb");
    let dumb = parse_cli_from(&os_args(&["ord", "stauts"])).unwrap_err();
    assert!(
        !dumb.render().ansi().to_string().as_bytes().contains(&0x1b),
        "expected zero ANSI bytes with TERM=dumb"
    );

    // Scoped stage-one command errors and help also honor lazy clap color resolution.
    let scoped_dumb = parse_cli_from(&os_args(&["ord", "diff", "--stat-only"])).unwrap_err();
    assert!(
        !scoped_dumb
            .render()
            .ansi()
            .to_string()
            .as_bytes()
            .contains(&0x1b),
        "expected zero ANSI bytes on scoped error with TERM=dumb"
    );

    env.remove("TERM");
    let scoped_never =
        parse_cli_from(&os_args(&["ord", "--color=never", "diff", "--stat-only"])).unwrap_err();
    assert!(
        !scoped_never
            .render()
            .ansi()
            .to_string()
            .as_bytes()
            .contains(&0x1b),
        "expected zero ANSI bytes on scoped error with --color=never"
    );

    let scoped_always =
        parse_cli_from(&os_args(&["ord", "--color=always", "diff", "--stat-only"])).unwrap_err();
    assert!(
        scoped_always
            .render()
            .ansi()
            .to_string()
            .as_bytes()
            .contains(&0x1b),
        "expected ANSI bytes on scoped error with --color=always"
    );

    let scoped_help_never =
        parse_cli_from(&os_args(&["ord", "--color=never", "status", "--help"])).unwrap_err();
    assert!(
        !scoped_help_never
            .render()
            .ansi()
            .to_string()
            .as_bytes()
            .contains(&0x1b),
        "expected zero ANSI bytes on scoped help with --color=never"
    );
}

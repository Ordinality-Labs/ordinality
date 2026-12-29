use std::ffi::OsString;

use pqvcs_cli_core::env::EnvGuard;

use super::help::{format_help_topic, HelpTopic};
use super::help_topic_text;
use crate::term::{strip_ansi, Style};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn help_topics_cover_all_revset_functions_and_template_placeholders() {
    let revsets = help_topic_text(&os_args(&["help", "revsets"])).unwrap();
    for func in crate::revset::REVSET_FUNCTIONS {
        assert!(
            revsets.contains(&format!("{func}(")),
            "ord help revsets missing {func}(...)"
        );
    }
    for op in ["A..B", "..B", "A..", "A & B", "A ~ B", "A | B"] {
        assert!(revsets.contains(op), "ord help revsets missing {op}");
    }
    assert!(
        revsets.contains("crates/pqvcs-cli-engine/src/revset.rs"),
        "ord help revsets should reference current revset path"
    );
    assert!(
        !revsets.contains("crates/pqvcs-cli/src/revset.rs"),
        "ord help revsets must not reference stale revset path"
    );

    let templates = help_topic_text(&os_args(&["help", "templates"])).unwrap();
    for name in crate::prefs::ALL_LOG_PLACEHOLDER_NAMES {
        assert!(
            templates.contains(&format!("{{{name}}}")),
            "ord help templates missing {{{name}}}"
        );
    }

    let git_migration = help_topic_text(&os_args(&["help", "git-migration"])).unwrap();
    for required in [
        "Ordinality Git Migration Guide",
        "MENTAL-MODEL SHIFTS",
        "ord save -m",
        "ord fetch",
        "ord push",
        "ord git remote",
        "ord file search",
        "ord undo",
        "ord workspace",
        "ord op log",
    ] {
        assert!(
            git_migration.contains(required),
            "ord help git-migration missing {required:?}"
        );
    }

    assert_eq!(help_topic_text(&os_args(&["help"])), None);
    assert_eq!(help_topic_text(&os_args(&["help", "log"])), None);
    assert_eq!(help_topic_text(&os_args(&["help", "unknown"])), None);
}

#[test]
fn help_topics_honor_presentation_flags_env_and_invalid_flag_fallback() {
    // Plain formatter emits zero ANSI bytes; colored formatter strips back to exact plain text.
    for topic in [
        HelpTopic::Revsets,
        HelpTopic::Templates,
        HelpTopic::GitMigration,
    ] {
        let plain = format_help_topic(topic, Style::plain());
        assert_eq!(plain, topic.raw_text());
        assert!(!plain.contains('\x1b'));

        let colored = format_help_topic(topic, Style::colored());
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), topic.raw_text());
    }

    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR");
    env.remove("CLICOLOR_FORCE");

    let cwd = std::env::temp_dir();

    // Non-TTY default emits plain text with zero ANSI bytes.
    let plain_out = super::run_in_process(&cwd, ["help", "revsets"]);
    assert_eq!(plain_out.exit_code, 0);
    assert!(plain_out.stderr.is_empty());
    let plain_stdout = String::from_utf8(plain_out.stdout).unwrap();
    assert!(!plain_stdout.contains('\x1b'));
    assert!(plain_stdout.contains("crates/pqvcs-cli-engine/src/revset.rs"));

    // Trailing --color=always and --no-pager emit styled output.
    let always_out =
        super::run_in_process(&cwd, ["help", "revsets", "--color=always", "--no-pager"]);
    assert_eq!(always_out.exit_code, 0);
    assert!(always_out.stderr.is_empty());
    let always_stdout = String::from_utf8(always_out.stdout).unwrap();
    assert!(always_stdout.contains("\x1b[1mSYMBOLS\x1b[0m"));
    assert!(always_stdout.contains("\x1b[1mord\x1b[0m \x1b[1mlog\x1b[0m"));
    assert_eq!(strip_ansi(&always_stdout), plain_stdout);

    // Trailing --color=never and --json force zero ANSI bytes.
    let never_out = super::run_in_process(&cwd, ["help", "templates", "--color=never"]);
    assert_eq!(never_out.exit_code, 0);
    let never_stdout = String::from_utf8(never_out.stdout).unwrap();
    assert!(!never_stdout.contains('\x1b'));
    assert!(never_stdout.contains("Ordinality Log Template Syntax Guide"));

    let json_out = super::run_in_process(&cwd, ["--color=always", "help", "templates", "--json"]);
    assert_eq!(json_out.exit_code, 0);
    assert!(!String::from_utf8(json_out.stdout).unwrap().contains('\x1b'));

    // NO_COLOR suppresses color when --color is auto/omitted.
    env.set("NO_COLOR", "1");
    let no_color_out = super::run_in_process(&cwd, ["help", "revsets", "--no-pager"]);
    assert_eq!(no_color_out.exit_code, 0);
    assert!(!String::from_utf8(no_color_out.stdout)
        .unwrap()
        .contains('\x1b'));
    env.remove("NO_COLOR");

    // -q / --quiet suppresses topic output on stdout.
    let quiet_out = super::run_in_process(&cwd, ["help", "revsets", "-q"]);
    assert_eq!(quiet_out.exit_code, 0);
    assert!(quiet_out.stdout.is_empty());

    // Invalid, duplicate, or conflicting flags fall back to clap with exit code 2.
    for invalid in [
        &["help", "revsets", "--unknown"][..],
        &["help", "revsets", "--color=invalid"],
        &["-q", "help", "revsets", "-v"],
        &["help", "templates", "--no-pager", "--no-pager"],
    ] {
        let out = super::run_in_process(&cwd, invalid.iter().copied());
        assert_eq!(out.exit_code, 2, "expected clap error for {invalid:?}");
        assert!(
            out.stdout.is_empty(),
            "expected empty stdout for {invalid:?}"
        );
        assert!(
            !out.stderr.is_empty(),
            "expected stderr error for {invalid:?}"
        );
    }
}

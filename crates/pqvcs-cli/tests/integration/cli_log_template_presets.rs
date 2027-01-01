//! CLI integration tests for built-in `ord log` template presets and layered
//! `template-alias.<name>` resolution, validation, and help documentation.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn run_ok(ord: &OrdHarness, args: &[&str]) -> String {
    let out = ord.run_in_process(args);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    stdout(&out)
}

#[test]
fn log_builtin_presets_render_revisions_with_expected_fields() {
    let ord = OrdHarness::shared("log-template-presets");
    run_ok(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("root.txt"), b"root\n").unwrap();
    run_ok(&ord, &["save", "-m", "root commit"]);
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    run_ok(&ord, &["save", "-m", "first line\nsecond body line"]);
    run_ok(&ord, &["branch", "create", "feat-preset", "-r", "@-"]);

    let oneline = run_ok(&ord, &["log", "--no-graph", "-r", "@-", "-T", "oneline"]);
    assert!(oneline.contains("feat-preset"), "{oneline}");
    assert!(oneline.contains("first line"), "{oneline}");
    assert!(
        !oneline.contains("second body line"),
        "oneline should show only first line: {oneline}"
    );

    let compact = run_ok(&ord, &["log", "--no-graph", "-r", "@-", "-T", "compact"]);
    assert!(compact.contains("feat-preset"), "{compact}");
    assert!(compact.contains("first line"), "{compact}");
    assert!(!compact.contains("second body line"), "{compact}");

    let detailed = run_ok(&ord, &["log", "--no-graph", "-r", "@-", "-T", "detailed"]);
    assert!(detailed.contains("feat-preset"), "{detailed}");
    assert!(detailed.contains("first line"), "{detailed}");
    assert!(detailed.contains("second body line"), "{detailed}");

    let full = run_ok(&ord, &["log", "--no-graph", "-r", "@-", "-T", "full"]);
    assert!(full.contains("feat-preset"), "{full}");
    assert!(full.contains("parents:"), "{full}");
    assert!(full.contains("second body line"), "{full}");

    // Unknown bare word preserves literal text fallback.
    let literal = run_ok(
        &ord,
        &[
            "log",
            "--no-graph",
            "-n",
            "1",
            "-r",
            "@-",
            "-T",
            "literal_word",
        ],
    );
    assert_eq!(literal.trim(), "literal_word");
}

#[test]
fn template_aliases_layer_local_over_global_chain_and_detect_cycles() {
    let ord = OrdHarness::shared("log-template-aliases");
    run_ok(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("f.txt"), b"v1\n").unwrap();
    run_ok(&ord, &["save", "-m", "alias subject"]);

    // Global alias and chained alias -> preset.
    run_ok(
        &ord,
        &[
            "config",
            "set",
            "--global",
            "template-alias.short",
            "GLOBAL:{description_first_line}",
        ],
    );
    run_ok(
        &ord,
        &[
            "config",
            "set",
            "--global",
            "template-alias.chain",
            "oneline",
        ],
    );
    run_ok(
        &ord,
        &[
            "config",
            "set",
            "--global",
            "template-alias.chain2",
            "chain",
        ],
    );

    let global_out = run_ok(&ord, &["log", "--no-graph", "-r", "@-", "-T", "short"]);
    assert_eq!(global_out.trim(), "GLOBAL:alias subject");

    // Local alias overrides global alias.
    run_ok(
        &ord,
        &[
            "config",
            "set",
            "--local",
            "template-alias.short",
            "LOCAL:{description_first_line}",
        ],
    );
    let local_out = run_ok(&ord, &["log", "--no-graph", "-r", "@-", "-T", "short"]);
    assert_eq!(local_out.trim(), "LOCAL:alias subject");

    // Chained alias expands through to built-in preset.
    let chained = run_ok(&ord, &["log", "--no-graph", "-r", "@-", "-T", "chain2"]);
    let direct = run_ok(&ord, &["log", "--no-graph", "-r", "@-", "-T", "oneline"]);
    assert_eq!(chained, direct);

    // `log.template` config key resolves aliases and presets too.
    run_ok(&ord, &["config", "set", "--local", "log.template", "short"]);
    let from_cfg = run_ok(&ord, &["log", "--no-graph", "-r", "@-"]);
    assert_eq!(from_cfg.trim(), "LOCAL:alias subject");

    // Built-in preset shadowing and invalid template syntax are rejected by `ord config set`.
    let shadow = ord.run_in_process([
        "config",
        "set",
        "--local",
        "template-alias.oneline",
        "{desc}",
    ]);
    assert_eq!(shadow.status.code(), Some(1));
    assert!(
        stderr(&shadow).contains("built-in log template preset"),
        "{}",
        stderr(&shadow)
    );

    let bad_syntax = ord.run_in_process([
        "config",
        "set",
        "--local",
        "template-alias.broken",
        "{unknown_field}",
    ]);
    assert_eq!(bad_syntax.status.code(), Some(1));
    assert!(
        stderr(&bad_syntax).contains("template-alias.broken"),
        "{}",
        stderr(&bad_syntax)
    );

    // Cyclic template aliases fail cleanly for both `-T` and `log.template`.
    run_ok(
        &ord,
        &["config", "set", "--local", "template-alias.loopa", "loopb"],
    );
    run_ok(
        &ord,
        &["config", "set", "--local", "template-alias.loopb", "loopa"],
    );
    let cli_cycle = ord.run_in_process(["log", "--no-graph", "-T", "loopa"]);
    assert_eq!(cli_cycle.status.code(), Some(1));
    assert!(
        stderr(&cli_cycle).contains("recursive template alias"),
        "{}",
        stderr(&cli_cycle)
    );

    run_ok(&ord, &["config", "set", "--local", "log.template", "loopa"]);
    let cfg_cycle = ord.run_in_process(["log", "--no-graph"]);
    assert_eq!(cfg_cycle.status.code(), Some(1));
    assert!(
        stderr(&cfg_cycle).contains("recursive template alias"),
        "{}",
        stderr(&cfg_cycle)
    );
}

#[test]
fn help_documents_template_presets_and_aliases() {
    let ord = OrdHarness::shared("log-template-help");
    let topic = run_ok(&ord, &["help", "templates"]);
    assert!(topic.contains("BUILT-IN PRESETS"), "{topic}");
    assert!(topic.contains("oneline"), "{topic}");
    assert!(topic.contains("compact"), "{topic}");
    assert!(topic.contains("detailed"), "{topic}");
    assert!(topic.contains("full"), "{topic}");
    assert!(topic.contains("template-alias.<name>"), "{topic}");

    let log_help = run_ok(&ord, &["log", "--help"]);
    assert!(log_help.contains("oneline"), "{log_help}");
    assert!(log_help.contains("template-alias.<name>"), "{log_help}");
}

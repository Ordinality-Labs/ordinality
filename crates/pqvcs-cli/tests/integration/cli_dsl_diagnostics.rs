//! Integration tests for caret diagnostics, styled `ord log -T` templates,
//! and built-in DSL help (`ord log --help`, `ord help revsets`, `ord help templates`).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;

use pqvcs_cli::term::strip_ansi;
use pqvcs_cli_test_support::{ok_output as ok, stdout as text, OrdHarness};

#[test]
fn caret_diagnostics_styled_templates_and_dsl_help() {
    let ord = OrdHarness::shared("caret-styled-help");
    ok(ord.run_in_process(["init", "--no-git"]));
    std::fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "initial work"]));
    std::fs::write(ord.work().join("a.txt"), b"world\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "follow up"]));

    // 1. Mistyped revset function produces caret underline and typo hint.
    let bad_revset = ord.run_in_process(["log", "-r", "ancestrs(@) | mian"]);
    assert_eq!(bad_revset.status.code(), Some(1));
    let bad_revset_err = String::from_utf8_lossy(&bad_revset.stderr);
    assert!(
        bad_revset_err.contains("ancestrs(@) | mian"),
        "{bad_revset_err}"
    );
    assert!(bad_revset_err.contains("^~~~~~~~"), "{bad_revset_err}");
    assert!(
        bad_revset_err.contains("did you mean 'ancestors'?"),
        "{bad_revset_err}"
    );

    // 2. Mistyped branch symbol suggests `main`.
    let bad_branch = ord.run_in_process(["log", "-r", "mian"]);
    assert_eq!(bad_branch.status.code(), Some(1));
    let bad_branch_err = String::from_utf8_lossy(&bad_branch.stderr);
    assert!(
        bad_branch_err.contains("did you mean 'main'?"),
        "{bad_branch_err}"
    );

    // 3. Mistyped CLI `-T` template prints caret, typo hint, and all 14 placeholders untruncated.
    let bad_tpl = ord.run_in_process(["log", "-T", "{chng} {desc}"]);
    assert_eq!(bad_tpl.status.code(), Some(1));
    let bad_tpl_err = String::from_utf8_lossy(&bad_tpl.stderr);
    assert!(
        bad_tpl_err.contains("invalid log template:"),
        "{bad_tpl_err}"
    );
    assert!(
        !bad_tpl_err.contains("invalid config entry"),
        "{bad_tpl_err}"
    );
    assert!(bad_tpl_err.contains("^~~~~~"), "{bad_tpl_err}");
    assert!(
        bad_tpl_err.contains("did you mean 'change'?"),
        "{bad_tpl_err}"
    );
    assert!(bad_tpl_err.contains("working_copy"), "{bad_tpl_err}");

    // 4. JSON error envelopes remain plain, single-line, and keep stable kinds.
    let json_cfg = ord.run_in_process([
        "config",
        "set",
        "--local",
        "log.template",
        "{chng}",
        "--json",
    ]);
    assert_eq!(json_cfg.status.code(), Some(1));
    let json_cfg_err = String::from_utf8_lossy(&json_cfg.stderr);
    assert_eq!(json_cfg_err.lines().count(), 1, "{json_cfg_err}");
    assert!(!json_cfg_err.contains('\x1b'), "{json_cfg_err}");
    assert!(
        json_cfg_err.contains("\"kind\":\"invalid_config\""),
        "{json_cfg_err}"
    );

    let json_revset = ord.run_in_process(["provenance", "ancestrs(@)", "--format=json"]);
    assert_eq!(json_revset.status.code(), Some(1));
    let json_revset_err = String::from_utf8_lossy(&json_revset.stderr);
    assert_eq!(json_revset_err.lines().count(), 1, "{json_revset_err}");
    assert!(!json_revset_err.contains('\x1b'), "{json_revset_err}");
    assert!(
        json_revset_err.contains("\"kind\":\"invalid_revset\""),
        "{json_revset_err}"
    );

    let json_unknown = ord.run_in_process(["diff", "-r", "mian", "--json"]);
    assert_eq!(json_unknown.status.code(), Some(1));
    let json_unknown_err = String::from_utf8_lossy(&json_unknown.stderr);
    assert_eq!(json_unknown_err.lines().count(), 1, "{json_unknown_err}");
    assert!(!json_unknown_err.contains('\x1b'), "{json_unknown_err}");
    assert!(
        json_unknown_err.contains("\"kind\":\"unknown_revision\""),
        "{json_unknown_err}"
    );

    // 5. Styled `-T` output satisfies strip_ansi(colored) == plain in flat and graph modes.
    let tpl = "{working_copy} {change_id_short} {revision_short} {time} {signer} {branches} {description}";
    for extra in [&["--no-graph"][..], &[][..]] {
        let mut plain_args = vec!["log", "--color=never", "-T", tpl];
        plain_args.extend_from_slice(extra);
        let plain = text(&ok(ord.run_in_process(plain_args)));
        assert!(!plain.contains('\x1b'), "{plain}");

        let mut color_args = vec!["log", "--color=always", "-T", tpl];
        color_args.extend_from_slice(extra);
        let colored = text(&ok(ord.run_in_process(color_args)));
        assert!(colored.contains("\x1b["), "{colored}");
        assert_eq!(strip_ansi(&colored), plain);

        let mut no_color_args = vec!["log", "-T", tpl];
        no_color_args.extend_from_slice(extra);
        let no_color = text(&ok(ord.run_in_process_with_env(
            &ord.work(),
            no_color_args,
            &[("NO_COLOR", Some(OsStr::new("1")))],
        )));
        assert!(!no_color.contains('\x1b'), "{no_color}");
        assert_eq!(no_color, plain);
    }

    // 6. Relative timestamps work in `-T "{time}"` when `--time=relative` is selected.
    let rel = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "--time=relative",
        "-T",
        "{time}",
    ])));
    assert!(
        rel.contains("just now") || rel.contains("ago"),
        "expected relative time in template output, got: {rel}"
    );

    // 7. `ord log --help`, `ord help revsets`, and `ord help templates` expose complete DSL docs.
    let log_help = text(&ok(ord.run_in_process(["log", "--help"])));
    for needle in [
        "ancestors(x)",
        "diff_contains(pat[, path])",
        "{change_id_short}",
        "{working_copy}",
        "ord help revsets",
        "ord help templates",
    ] {
        assert!(
            log_help.contains(needle),
            "missing {needle} in:\n{log_help}"
        );
    }

    let revsets_help = text(&ok(ord.run_in_process(["help", "revsets"])));
    for func in [
        "all(",
        "heads(",
        "roots(",
        "ancestors(",
        "descendants(",
        "children(",
        "parents(",
        "fork_point(",
        "working_copies(",
        "trunk(",
        "mutable(",
        "immutable(",
        "bookmarks(",
        "conflicts(",
        "files(",
        "diff_contains(",
        "empty(",
        "merges(",
        "description(",
        "author(",
        "agent(",
        "mine(",
        "after(",
        "before(",
        "A::B",
        "<workspace>@",
    ] {
        assert!(
            revsets_help.contains(func),
            "missing {func} in ord help revsets"
        );
    }

    let templates_help = text(&ok(ord.run_in_process(["help", "templates"])));
    for placeholder in [
        "{change_id}",
        "{change_id_short}",
        "{change}",
        "{revision}",
        "{commit_id}",
        "{revision_short}",
        "{rev}",
        "{time}",
        "{signer}",
        "{description}",
        "{desc}",
        "{description_first_line}",
        "{branches}",
        "{tags}",
        "{git}",
        "{git_author}",
        "{git_committer}",
        "{op_tag}",
        "{working_copy}",
        "{conflict}",
        "{empty}",
        "{immutable}",
        "{parents}",
        "{workspaces}",
        "if(cond, then[, else])",
        "separate(sep, a, b, ...)",
        "label(style, expr)",
        "truncate_end(width, expr)",
    ] {
        assert!(
            templates_help.contains(placeholder),
            "missing {placeholder} in ord help templates"
        );
    }
}

#[test]
fn revset_parity_and_hybrid_templates_end_to_end() {
    let ord = OrdHarness::shared("revset-parity-templates");
    ok(ord.run_in_process(["init", "--no-git"]));
    std::fs::write(ord.work().join("f.txt"), b"base\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "base commit"]));

    // Create a feature branch above main (trunk).
    ok(ord.run_in_process(["branch", "create", "feat"]));
    ok(ord.run_in_process(["switch", "feat"]));
    std::fs::write(ord.work().join("f.txt"), b"feature\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "first line\nsecond line"]));
    // `@` is now a fresh empty working-copy change on top of `first line`.

    // 1. Revset parity queries succeed with accurate sets.
    let trunk_to_wc = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "trunk()..@",
        "-T",
        "{description_first_line}",
    ])));
    assert!(trunk_to_wc.contains("first line"), "{trunk_to_wc}");
    assert!(!trunk_to_wc.contains("base commit"), "{trunk_to_wc}");
    assert!(!trunk_to_wc.contains("second line"), "{trunk_to_wc}");

    let wc_only = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "working_copies()",
        "-T",
        "{workspaces} {empty}",
    ])));
    assert!(wc_only.contains("default@ empty"), "{wc_only}");

    let imm = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "immutable()",
        "-T",
        "{immutable} {description_first_line}",
    ])));
    assert!(imm.contains("immutable base commit"), "{imm}");
    assert!(!imm.contains("first line"), "{imm}");

    let mut_only = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "mutable()",
        "-T",
        "{description_first_line}",
    ])));
    assert!(mut_only.contains("first line"), "{mut_only}");
    assert!(!mut_only.contains("base commit"), "{mut_only}");

    let dag_anc = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "::default@",
        "-T",
        "{description_first_line}",
    ])));
    assert!(dag_anc.contains("base commit"), "{dag_anc}");
    assert!(dag_anc.contains("first line"), "{dag_anc}");

    let dag_range = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "main::default@",
        "-T",
        "{description_first_line}",
    ])));
    assert!(dag_range.contains("base commit"), "{dag_range}");
    assert!(dag_range.contains("first line"), "{dag_range}");

    let bms = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "bookmarks()",
        "-T",
        "{branches}",
    ])));
    assert!(bms.contains("main"), "{bms}");
    assert!(bms.contains("feat"), "{bms}");

    let rts = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "roots(mutable())",
        "-T",
        "{description_first_line}",
    ])));
    assert_eq!(rts.trim(), "first line");

    let fp = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-r",
        "fork_point(main | @)",
        "-T",
        "{description_first_line}",
    ])));
    assert_eq!(fp.trim(), "base commit");

    // 2. Hybrid expression combinators render accurately with ANSI parity.
    let expr_tpl = r#"separate(" ", if(empty, label("warning", "(empty)"), truncate_end(5, description_first_line)), workspaces)"#;
    let plain = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "--color=never",
        "-r",
        "mutable()",
        "-T",
        expr_tpl,
    ])));
    assert!(plain.contains("(empty) default@"), "{plain}");
    assert!(plain.contains("first"), "{plain}");
    assert!(!plain.contains("first line"), "{plain}");
    assert!(!plain.contains('\x1b'), "{plain}");

    let colored = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "--color=always",
        "-r",
        "mutable()",
        "-T",
        expr_tpl,
    ])));
    assert!(colored.contains("\x1b["), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);

    // 3. {parents} renders parent hex prefix on child commits.
    let parents_out = text(&ok(ord.run_in_process([
        "log",
        "--no-graph",
        "-n",
        "1",
        "-r",
        "default@",
        "-T",
        "{parents}",
    ])));
    assert_eq!(parents_out.trim().len(), 12, "{parents_out}");
}

//! Integration tests for caret diagnostics, styled `ord log -T` templates,
//! and built-in DSL help (`ord log --help`, `ord help revsets`, `ord help templates`).

use pqvcs_cli_test_support::common::{ok_output as ok, stdout as text, OrdHarness};

fn strip_ansi_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn caret_diagnostics_styled_templates_and_dsl_help() {
    let ord = OrdHarness::new("caret-styled-help");
    ok(ord.run(["init", "--no-git"]));
    std::fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok(ord.run(["save", "-m", "initial work"]));
    std::fs::write(ord.work().join("a.txt"), b"world\n").unwrap();
    ok(ord.run(["save", "-m", "follow up"]));

    // 1. Mistyped revset function produces caret underline and typo hint.
    let bad_revset = ord.run(["log", "-r", "ancestrs(@) | mian"]);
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
    let bad_branch = ord.run(["log", "-r", "mian"]);
    assert_eq!(bad_branch.status.code(), Some(1));
    let bad_branch_err = String::from_utf8_lossy(&bad_branch.stderr);
    assert!(
        bad_branch_err.contains("did you mean 'main'?"),
        "{bad_branch_err}"
    );

    // 3. Mistyped CLI `-T` template prints caret, typo hint, and all 14 placeholders untruncated.
    let bad_tpl = ord.run(["log", "-T", "{chng} {desc}"]);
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
    let json_cfg = ord.run([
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

    let json_revset = ord.run(["provenance", "ancestrs(@)", "--format=json"]);
    assert_eq!(json_revset.status.code(), Some(1));
    let json_revset_err = String::from_utf8_lossy(&json_revset.stderr);
    assert_eq!(json_revset_err.lines().count(), 1, "{json_revset_err}");
    assert!(!json_revset_err.contains('\x1b'), "{json_revset_err}");
    assert!(
        json_revset_err.contains("\"kind\":\"invalid_revset\""),
        "{json_revset_err}"
    );

    let json_unknown = ord.run(["diff", "-r", "mian", "--json"]);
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
        let plain = text(&ok(ord.run(plain_args)));
        assert!(!plain.contains('\x1b'), "{plain}");

        let mut color_args = vec!["log", "--color=always", "-T", tpl];
        color_args.extend_from_slice(extra);
        let colored = text(&ok(ord.run(color_args)));
        assert!(colored.contains("\x1b["), "{colored}");
        assert_eq!(strip_ansi_escapes(&colored), plain);

        let mut no_color_cmd = ord.command(["log", "-T", tpl]);
        no_color_cmd.args(extra).env("NO_COLOR", "1");
        let no_color = text(&ok(no_color_cmd.output().unwrap()));
        assert!(!no_color.contains('\x1b'), "{no_color}");
        assert_eq!(no_color, plain);
    }

    // 6. Relative timestamps work in `-T "{time}"` when `--time=relative` is selected.
    let rel = text(&ok(ord.run([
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
    let log_help = text(&ok(ord.run(["log", "--help"])));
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

    let revsets_help = text(&ok(ord.run(["help", "revsets"])));
    for func in [
        "all(",
        "heads(",
        "ancestors(",
        "descendants(",
        "children(",
        "parents(",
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
    ] {
        assert!(
            revsets_help.contains(func),
            "missing {func} in ord help revsets"
        );
    }

    let templates_help = text(&ok(ord.run(["help", "templates"])));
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
        "{branches}",
        "{tags}",
        "{git}",
        "{git_author}",
        "{git_committer}",
        "{op_tag}",
        "{working_copy}",
    ] {
        assert!(
            templates_help.contains(placeholder),
            "missing {placeholder} in ord help templates"
        );
    }
}

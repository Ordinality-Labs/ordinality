//! Integration tests for `ord diff --side-by-side` (`-y`) and `--width`.

use std::fs;

use pqvcs_cli::term::strip_ansi;
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[test]
fn diff_side_by_side_layout_color_fallback_tool_skip_conflicts_and_json() {
    let ord = OrdHarness::shared("diff-side-by-side");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(
        ord.work().join("demo.rs"),
        "fn main() {\n\tlet value = 10;\n\tprintln!(\"日本語\");\n}\n",
    )
    .unwrap();
    let save = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(
        ord.work().join("demo.rs"),
        "fn main() {\n\tlet value = 42;\n\tprintln!(\"日本語😀\");\n\tprintln!(\"extra\");\n}\n",
    )
    .unwrap();

    // Configure an invalid external diff.tool; `-y` must bypass external tool dispatch.
    let set_tool = ord.run_in_process(["config", "set", "--local", "diff.tool", "vimdiff"]);
    assert_eq!(set_tool.status.code(), Some(0), "{}", stderr(&set_tool));

    // Plain side-by-side via `-y --width 90`.
    let plain = ord.run_in_process(["diff", "-y", "--width", "90"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    let plain_text = stdout(&plain);
    assert!(
        !plain.stdout.contains(&0x1b),
        "piped diff -y must have no ANSI"
    );
    assert!(
        plain_text.contains("diff --ord a/demo.rs b/demo.rs"),
        "{plain_text}"
    );
    assert!(
        plain_text.contains("  2 -    let value = 10;"),
        "{plain_text}"
    );
    assert!(
        plain_text.contains("|   2 +    let value = 42;"),
        "{plain_text}"
    );
    assert!(
        plain_text.contains("|   4 +    println!(\"extra\");"),
        "{plain_text}"
    );
    assert!(
        !plain_text.contains('\t'),
        "tabs must be expanded: {plain_text:?}"
    );

    // Colored side-by-side strips cleanly to plain and includes intraline emphasis.
    let colored = ord.run_in_process(["--color=always", "diff", "--side-by-side", "--width", "90"]);
    assert_eq!(colored.status.code(), Some(0), "{}", stderr(&colored));
    let colored_text = stdout(&colored);
    assert!(
        colored_text.contains("\x1b[1;7;31m10\x1b[0m"),
        "{colored_text}"
    );
    assert!(
        colored_text.contains("\x1b[1;7;32m42\x1b[0m"),
        "{colored_text}"
    );
    assert_eq!(strip_ansi(&colored_text), plain_text);

    // Narrow width (< 60) falls back cleanly to single-column unified output.
    let narrow = ord.run_in_process(["diff", "-y", "--width", "50"]);
    assert_eq!(narrow.status.code(), Some(0), "{}", stderr(&narrow));
    let narrow_text = stdout(&narrow);
    assert!(
        narrow_text.contains("-\tlet value = 10;\n"),
        "{narrow_text}"
    );
    assert!(
        narrow_text.contains("+\tlet value = 42;\n"),
        "{narrow_text}"
    );
    assert!(!narrow_text.contains(" | "), "{narrow_text}");

    // `--json` output is untouched even when `-y` is passed.
    let json_plain = ord.run_in_process(["--json", "diff", "-r", "@-"]);
    let json_sbs = ord.run_in_process(["--json", "diff", "-r", "@-", "-y", "--width", "90"]);
    assert_eq!(json_plain.status.code(), Some(0), "{}", stderr(&json_plain));
    assert_eq!(json_sbs.status.code(), Some(0), "{}", stderr(&json_sbs));
    assert_eq!(stdout(&json_sbs), stdout(&json_plain));

    // Mutually exclusive flag conflicts and `--width` requiring `--side-by-side`.
    for bad_args in [
        vec!["diff", "-y", "--stat"],
        vec!["diff", "-y", "--name-only"],
        vec!["diff", "-y", "--name-status"],
        vec!["diff", "-y", "--word-diff"],
        vec!["diff", "-y", "--tool", "vimdiff"],
        vec!["diff", "--width", "100"],
    ] {
        let out = ord.run_in_process(bad_args.iter().copied());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected clap conflict for {bad_args:?}"
        );
    }
}

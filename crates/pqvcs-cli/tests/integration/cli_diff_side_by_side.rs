//! Integration tests for `ord diff --side-by-side` (`-y`) and `--width`.

use crate::in_process_runner::OrdHarnessInProcessExt;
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

    // Mutually exclusive flag conflicts and `--width`/`--overflow` requiring side-by-side.
    for bad_args in [
        vec!["diff", "-y", "--stat"],
        vec!["diff", "-y", "--name-only"],
        vec!["diff", "-y", "--name-status"],
        vec!["diff", "-y", "--word-diff"],
        vec!["diff", "-y", "--tool", "vimdiff"],
        vec!["diff", "-y", "--unified"],
        vec!["diff", "--width", "100"],
        vec!["diff", "--overflow", "truncate"],
    ] {
        let out = ord.run_in_process(bad_args.iter().copied());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected clap or runtime conflict for {bad_args:?}"
        );
    }
}

#[test]
fn diff_layout_preference_wrap_truncate_override_and_pipe_safety() {
    let ord = OrdHarness::shared("diff-layout-pref");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let long_prefix = "let value = compute_long_pipeline_stage(first_arg, second_arg, ";
    fs::write(
        ord.work().join("long.rs"),
        format!("fn main() {{\n    {long_prefix}old_tail);\n}}\n"),
    )
    .unwrap();
    let save = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(
        ord.work().join("long.rs"),
        format!("fn main() {{\n    {long_prefix}new_tail);\n}}\n"),
    )
    .unwrap();

    // Invalid config values for diff.layout and diff.side_by_side_overflow are rejected.
    let bad_layout = ord.run_in_process(["config", "set", "--local", "diff.layout", "split"]);
    assert_ne!(bad_layout.status.code(), Some(0));
    let bad_overflow = ord.run_in_process([
        "config",
        "set",
        "--local",
        "diff.side_by_side_overflow",
        "clip",
    ]);
    assert_ne!(bad_overflow.status.code(), Some(0));

    // Configure diff.layout = side-by-side.
    let set_layout =
        ord.run_in_process(["config", "set", "--local", "diff.layout", "side-by-side"]);
    assert_eq!(set_layout.status.code(), Some(0), "{}", stderr(&set_layout));

    // Piped stdout (PatchRenderMode::Raw) without `-y` stays raw unified even when diff.layout=side-by-side.
    let piped = ord.run_in_process(["diff"]);
    assert_eq!(piped.status.code(), Some(0), "{}", stderr(&piped));
    let piped_text = stdout(&piped);
    assert!(
        piped_text.contains(&format!("-    {long_prefix}old_tail);\n")),
        "{piped_text}"
    );
    assert!(
        piped_text.contains(&format!("+    {long_prefix}new_tail);\n")),
        "{piped_text}"
    );
    assert!(!piped_text.contains(" | "), "{piped_text}");

    // Interactive / TerminalSanitized (`--color=always`) uses diff.layout=side-by-side and allows `--width` without `-y`.
    let sbs_colored = ord.run_in_process(["--color=always", "diff", "--width", "120"]);
    assert_eq!(
        sbs_colored.status.code(),
        Some(0),
        "{}",
        stderr(&sbs_colored)
    );
    let sbs_colored_text = stdout(&sbs_colored);
    let sbs_plain = ord.run_in_process(["diff", "-y", "--width", "120"]);
    assert_eq!(sbs_plain.status.code(), Some(0), "{}", stderr(&sbs_plain));
    let sbs_plain_text = stdout(&sbs_plain);
    assert_eq!(strip_ansi(&sbs_colored_text), sbs_plain_text);
    // Default wrap mode displays the trailing edit past column 53 with intraline emphasis.
    assert!(sbs_plain_text.contains("old_tail);"), "{sbs_plain_text}");
    assert!(sbs_plain_text.contains("new_tail);"), "{sbs_plain_text}");
    assert!(
        sbs_colored_text.contains("\x1b[1;7;31mold_tail\x1b[0m"),
        "{sbs_colored_text}"
    );
    assert!(
        sbs_colored_text.contains("\x1b[1;7;32mnew_tail\x1b[0m"),
        "{sbs_colored_text}"
    );

    // `--unified` overrides `diff.layout=side-by-side`.
    let unified = ord.run_in_process(["--color=always", "diff", "--unified"]);
    assert_eq!(unified.status.code(), Some(0), "{}", stderr(&unified));
    let unified_plain = strip_ansi(&stdout(&unified));
    assert!(!unified_plain.contains(" | "), "{unified_plain}");
    assert!(
        unified_plain.contains("-    let value ="),
        "{unified_plain}"
    );

    // `--overflow truncate` clips long lines with a visible overflow marker.
    let trunc_flag_plain =
        ord.run_in_process(["diff", "-y", "--width", "120", "--overflow", "truncate"]);
    assert_eq!(
        trunc_flag_plain.status.code(),
        Some(0),
        "{}",
        stderr(&trunc_flag_plain)
    );
    let trunc_flag_colored = ord.run_in_process([
        "--color=always",
        "diff",
        "--width",
        "120",
        "--overflow",
        "truncate",
    ]);
    assert_eq!(
        trunc_flag_colored.status.code(),
        Some(0),
        "{}",
        stderr(&trunc_flag_colored)
    );
    let trunc_plain_text = stdout(&trunc_flag_plain);
    assert!(trunc_plain_text.contains('…'), "{trunc_plain_text}");
    assert!(!trunc_plain_text.contains("old_tail"), "{trunc_plain_text}");
    assert_eq!(strip_ansi(&stdout(&trunc_flag_colored)), trunc_plain_text);

    // `diff.side_by_side_overflow=truncate` config works without `--overflow`.
    let set_overflow = ord.run_in_process([
        "config",
        "set",
        "--local",
        "diff.side_by_side_overflow",
        "truncate",
    ]);
    assert_eq!(
        set_overflow.status.code(),
        Some(0),
        "{}",
        stderr(&set_overflow)
    );
    let trunc_cfg = ord.run_in_process(["--color=always", "diff", "--width", "120"]);
    assert_eq!(trunc_cfg.status.code(), Some(0), "{}", stderr(&trunc_cfg));
    assert_eq!(strip_ansi(&stdout(&trunc_cfg)), trunc_plain_text);
}

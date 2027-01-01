//! Integration tests for whitespace-ignore flags (`-w`, `-b`, `--ignore-blank-lines`)
//! across `ord diff`, `ord show`, `ord log`, and `ord range-diff`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[test]
fn diff_whitespace_modes_patch_stat_json_and_name_views() {
    let ord = OrdHarness::shared("diff-ws-modes");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("ws_only.txt"), b"alpha beta\ngamma\n").unwrap();
    fs::write(ord.work().join("space_insert.txt"), b"foobar\n").unwrap();
    fs::write(ord.work().join("blank_only.txt"), b"first\nsecond\n").unwrap();
    fs::write(ord.work().join("mixed.txt"), b"    keep_ws()\nold_value\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );

    // Pure space-run + trailing-space change.
    fs::write(
        ord.work().join("ws_only.txt"),
        b"alpha   \tbeta  \ngamma \n",
    )
    .unwrap();
    // Space inserted where none existed: ignored by -w, flagged by -b.
    fs::write(ord.work().join("space_insert.txt"), b"foo bar\n").unwrap();
    // Pure blank line insertions: ignored by --ignore-blank-lines alone.
    fs::write(ord.work().join("blank_only.txt"), b"first\n\nsecond\n\n").unwrap();
    // Indentation change + real semantic change.
    fs::write(ord.work().join("mixed.txt"), b"  keep_ws()\nnew_value\n").unwrap();

    // Default exact diff shows all four files.
    let exact = ord.run_in_process(["diff", "--name-only"]);
    assert_eq!(exact.status.code(), Some(0), "{}", stderr(&exact));
    let exact_names = stdout(&exact);
    assert!(exact_names.contains("ws_only.txt"), "{exact_names}");
    assert!(exact_names.contains("space_insert.txt"), "{exact_names}");
    assert!(exact_names.contains("blank_only.txt"), "{exact_names}");
    assert!(exact_names.contains("mixed.txt"), "{exact_names}");

    // `-b` ignores ws_only.txt, keeps space_insert.txt, blank_only.txt, mixed.txt.
    let diff_b = ord.run_in_process(["diff", "-b"]);
    assert_eq!(diff_b.status.code(), Some(0), "{}", stderr(&diff_b));
    let text_b = stdout(&diff_b);
    assert!(
        !text_b.contains("ws_only.txt"),
        "ws_only should be omitted:\n{text_b}"
    );
    assert!(
        text_b.contains("space_insert.txt"),
        "space_insert should be kept:\n{text_b}"
    );
    assert!(text_b.contains("+foo bar"), "{text_b}");
    assert!(text_b.contains("mixed.txt"), "{text_b}");
    assert!(text_b.contains("-old_value"), "{text_b}");
    assert!(text_b.contains("+new_value"), "{text_b}");

    // `-w` ignores ws_only.txt and space_insert.txt, preserves original context in mixed.txt.
    let diff_w = ord.run_in_process(["diff", "-w"]);
    assert_eq!(diff_w.status.code(), Some(0), "{}", stderr(&diff_w));
    let text_w = stdout(&diff_w);
    assert!(!text_w.contains("ws_only.txt"), "{text_w}");
    assert!(!text_w.contains("space_insert.txt"), "{text_w}");
    assert!(text_w.contains("mixed.txt"), "{text_w}");
    assert!(
        text_w.contains("     keep_ws()"),
        "context should preserve original line:\n{text_w}"
    );
    assert!(text_w.contains("-old_value"), "{text_w}");
    assert!(text_w.contains("+new_value"), "{text_w}");

    // `-w -b` combined: `-w` takes precedence over `-b` so space_insert.txt is ignored.
    let diff_wb = ord.run_in_process(["diff", "-b", "-w", "--name-only"]);
    assert_eq!(diff_wb.status.code(), Some(0), "{}", stderr(&diff_wb));
    let names_wb = stdout(&diff_wb);
    assert!(!names_wb.contains("space_insert.txt"), "{names_wb}");
    assert!(!names_wb.contains("ws_only.txt"), "{names_wb}");
    assert!(names_wb.contains("mixed.txt"), "{names_wb}");

    // `--ignore-blank-lines` ignores blank_only.txt.
    let diff_blank = ord.run_in_process(["diff", "--ignore-blank-lines", "--name-only"]);
    assert_eq!(diff_blank.status.code(), Some(0), "{}", stderr(&diff_blank));
    let names_blank = stdout(&diff_blank);
    assert!(!names_blank.contains("blank_only.txt"), "{names_blank}");
    assert!(names_blank.contains("mixed.txt"), "{names_blank}");

    // `-w --ignore-blank-lines` leaves only mixed.txt across patch, --stat, --json, --name-status.
    let stat = ord.run_in_process(["diff", "-w", "--ignore-blank-lines", "--stat"]);
    assert_eq!(stat.status.code(), Some(0), "{}", stderr(&stat));
    let stat_text = stdout(&stat);
    assert!(stat_text.contains("M mixed.txt"), "{stat_text}");
    assert!(
        stat_text.contains("1 file changed, 1 insertion(+), 1 deletion(-)"),
        "{stat_text}"
    );
    assert!(!stat_text.contains("ws_only.txt"), "{stat_text}");
    assert!(!stat_text.contains("space_insert.txt"), "{stat_text}");
    assert!(!stat_text.contains("blank_only.txt"), "{stat_text}");

    let name_status = ord.run_in_process(["diff", "-w", "--ignore-blank-lines", "--name-status"]);
    assert_eq!(
        name_status.status.code(),
        Some(0),
        "{}",
        stderr(&name_status)
    );
    assert_eq!(stdout(&name_status).trim(), "M mixed.txt");

    let json_out = ord.run_in_process(["--json", "diff", "-w", "--ignore-blank-lines"]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    let json_text = stdout(&json_out);
    assert!(json_text.contains("\"path\":\"mixed.txt\""), "{json_text}");
    assert!(!json_text.contains("ws_only.txt"), "{json_text}");
    assert!(!json_text.contains("space_insert.txt"), "{json_text}");
    assert!(!json_text.contains("blank_only.txt"), "{json_text}");
    assert!(json_text.contains("\"files\":1"), "{json_text}");
    assert!(json_text.contains("\"insertions\":1"), "{json_text}");
    assert!(json_text.contains("\"deletions\":1"), "{json_text}");

    // `--word-diff` and `--side-by-side` respect `-w`.
    let word = ord.run_in_process(["diff", "-w", "--ignore-blank-lines", "--word-diff"]);
    assert_eq!(word.status.code(), Some(0), "{}", stderr(&word));
    let word_text = stdout(&word);
    assert!(!word_text.contains("ws_only.txt"), "{word_text}");
    assert!(word_text.contains("mixed.txt"), "{word_text}");

    let sbs = ord.run_in_process(["diff", "-w", "--ignore-blank-lines", "--side-by-side"]);
    assert_eq!(sbs.status.code(), Some(0), "{}", stderr(&sbs));
    let sbs_text = stdout(&sbs);
    assert!(!sbs_text.contains("ws_only.txt"), "{sbs_text}");
    assert!(sbs_text.contains("mixed.txt"), "{sbs_text}");
}

#[test]
fn show_and_log_support_whitespace_ignore_flags_and_reject_ops_conflict() {
    let ord = OrdHarness::shared("show-log-ws");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("only_ws.txt"), b"hello world\n").unwrap();
    fs::write(ord.work().join("real.txt"), b"  stay\nold\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "initial"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("only_ws.txt"), b"hello    world   \n").unwrap();
    fs::write(ord.work().join("real.txt"), b"    stay\nnew\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "ws and real edit"])
            .status
            .code(),
        Some(0)
    );

    // `ord show @- -w` omits only_ws.txt and keeps real.txt.
    let show_w = ord.run_in_process(["show", "@-", "-w"]);
    assert_eq!(show_w.status.code(), Some(0), "{}", stderr(&show_w));
    let show_text = stdout(&show_w);
    assert!(!show_text.contains("only_ws.txt"), "{show_text}");
    assert!(show_text.contains("real.txt"), "{show_text}");
    assert!(show_text.contains("-old"), "{show_text}");
    assert!(show_text.contains("+new"), "{show_text}");

    let show_stat = ord.run_in_process(["show", "@-", "-w", "--stat"]);
    assert_eq!(show_stat.status.code(), Some(0), "{}", stderr(&show_stat));
    let show_stat_text = stdout(&show_stat);
    assert!(!show_stat_text.contains("only_ws.txt"), "{show_stat_text}");
    assert!(show_stat_text.contains("M real.txt"), "{show_stat_text}");
    assert!(
        show_stat_text.contains("1 file changed, 1 insertion(+), 1 deletion(-)"),
        "{show_stat_text}"
    );

    let show_json = ord.run_in_process(["--json", "show", "@-", "-w"]);
    assert_eq!(show_json.status.code(), Some(0), "{}", stderr(&show_json));
    let show_json_text = stdout(&show_json);
    assert!(
        show_json_text.contains("\"path\":\"real.txt\""),
        "{show_json_text}"
    );
    assert!(!show_json_text.contains("only_ws.txt"), "{show_json_text}");
    assert!(show_json_text.contains("\"files\":1"), "{show_json_text}");

    // `ord log -p -w` omits only_ws.txt from the second revision's patch.
    let log_p = ord.run_in_process(["log", "-n", "1", "-r", "@-", "-p", "-w"]);
    assert_eq!(log_p.status.code(), Some(0), "{}", stderr(&log_p));
    let log_p_text = stdout(&log_p);
    assert!(!log_p_text.contains("only_ws.txt"), "{log_p_text}");
    assert!(log_p_text.contains("real.txt"), "{log_p_text}");
    assert!(log_p_text.contains("+new"), "{log_p_text}");

    // `ord log --stat -w` omits only_ws.txt from stat summary.
    let log_stat = ord.run_in_process(["log", "-n", "1", "-r", "@-", "--stat", "-w"]);
    assert_eq!(log_stat.status.code(), Some(0), "{}", stderr(&log_stat));
    let log_stat_text = stdout(&log_stat);
    assert!(!log_stat_text.contains("only_ws.txt"), "{log_stat_text}");
    assert!(log_stat_text.contains("real.txt"), "{log_stat_text}");

    // `ord log --ops` conflicts with `-w`, `-b`, and `--ignore-blank-lines`.
    for flag in ["-w", "-b", "--ignore-blank-lines"] {
        let conflict = ord.run_in_process(["log", "--ops", flag]);
        assert_ne!(
            conflict.status.code(),
            Some(0),
            "`ord log --ops {flag}` must be rejected"
        );
    }
}

#[test]
fn range_diff_ignore_all_space_suppresses_whitespace_only_interdiff() {
    let ord = OrdHarness::shared("range-diff-ws");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(
        ord.work().join("code.txt"),
        b"fn main() {\n    call();\n}\n",
    )
    .unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "-r", "@-", "base"])
            .status
            .code(),
        Some(0)
    );

    // Left series: add a line with 4 spaces indentation.
    fs::write(
        ord.work().join("code.txt"),
        b"fn main() {\n    call();\n    extra();\n}\n",
    )
    .unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "add extra"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "-r", "@-", "v1"])
            .status
            .code(),
        Some(0)
    );

    // Right series from base: same semantic edit with different whitespace.
    assert_eq!(
        ord.run_in_process(["branch", "create", "v2-branch", "-r", "base"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["switch", "v2-branch"]).status.code(),
        Some(0)
    );
    fs::write(
        ord.work().join("code.txt"),
        b"fn main() {\n    call();\n        extra();  \n}\n",
    )
    .unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "add extra"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "-r", "@-", "v2"])
            .status
            .code(),
        Some(0)
    );

    // Without -w, the indentation change produces a modified (`!`) inter-diff.
    let exact = ord.run_in_process(["--json", "range-diff", "base..v1", "base..v2"]);
    assert_eq!(exact.status.code(), Some(0), "{}", stderr(&exact));
    let exact_json = stdout(&exact);
    assert!(
        exact_json.contains("\"status\":\"modified\""),
        "{exact_json}"
    );

    // With -w, the whitespace-only inter-diff collapses to `equal`.
    let ignored = ord.run_in_process(["--json", "range-diff", "-w", "base..v1", "base..v2"]);
    assert_eq!(ignored.status.code(), Some(0), "{}", stderr(&ignored));
    let ignored_json = stdout(&ignored);
    assert!(
        ignored_json.contains("\"status\":\"equal\""),
        "{ignored_json}"
    );
}

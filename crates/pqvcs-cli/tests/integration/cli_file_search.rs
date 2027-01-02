//! Integration tests for `ord file search` highlights, context, summary modes,
//! and styled `ord file list` output.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::term::strip_ansi;
use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{stderr, stdout};

#[test]
fn search_highlights_match_spans_and_escapes_control_bytes_with_ansi_parity() {
    let mut b = Built::new_default("file-search-highlights");
    let content =
        b"alpha foo12 mid bar34 end\nCAF\xc3\x89 and caf\xc3\xa9\nctrl \x1b[32mMATCH\x07 ok\n";
    let blob = b.blob(content);
    let tree = b.tree(&[(b"notes.txt", EntryKind::File, &blob)]);
    let r1 = b.change_with_parents(ChangeId([60; 16]), &[], &tree, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let r1_prefix = hex::encode(r1.digest())[..12].to_owned();
    let ord = b.finish();

    // Regex highlight with multiple non-overlapping matches on one line.
    let colored_re = ord.run_in_process([
        "--color=always",
        "file",
        "search",
        "-r",
        &r1_prefix,
        r"(foo|bar)\d+",
    ]);
    let plain_re = ord.run_in_process([
        "--color=never",
        "file",
        "search",
        "-r",
        &r1_prefix,
        r"(foo|bar)\d+",
    ]);
    assert_eq!(colored_re.status.code(), Some(0), "{}", stderr(&colored_re));
    assert_eq!(plain_re.status.code(), Some(0), "{}", stderr(&plain_re));
    let colored_re_str = stdout(&colored_re);
    let plain_re_str = stdout(&plain_re);
    assert!(
        colored_re_str.contains("\x1b[1;31mfoo12\x1b[0m"),
        "{colored_re_str:?}"
    );
    assert!(
        colored_re_str.contains("\x1b[1;31mbar34\x1b[0m"),
        "{colored_re_str:?}"
    );
    assert_eq!(strip_ansi(&colored_re_str), plain_re_str);

    // Fixed-string case-insensitive highlight with multi-byte UTF-8.
    let colored_utf8 = ord.run_in_process([
        "--color=always",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-F",
        "-i",
        "café",
    ]);
    let plain_utf8 = ord.run_in_process([
        "--color=never",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-F",
        "-i",
        "café",
    ]);
    assert_eq!(
        colored_utf8.status.code(),
        Some(0),
        "{}",
        stderr(&colored_utf8)
    );
    let colored_utf8_str = stdout(&colored_utf8);
    assert!(
        colored_utf8_str.contains("\x1b[1;31mCAFÉ\x1b[0m"),
        "{colored_utf8_str:?}"
    );
    assert!(
        colored_utf8_str.contains("\x1b[1;31mcafé\x1b[0m"),
        "{colored_utf8_str:?}"
    );
    assert_eq!(strip_ansi(&colored_utf8_str), stdout(&plain_utf8));

    // Control characters are escaped before ANSI wrapping.
    let colored_ctrl = ord.run_in_process([
        "--color=always",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-F",
        "MATCH",
    ]);
    let plain_ctrl = ord.run_in_process([
        "--color=never",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-F",
        "MATCH",
    ]);
    assert_eq!(
        colored_ctrl.status.code(),
        Some(0),
        "{}",
        stderr(&colored_ctrl)
    );
    let colored_ctrl_str = stdout(&colored_ctrl);
    assert!(
        colored_ctrl_str.contains("ctrl \\x1b[32m\x1b[1;31mMATCH\x1b[0m\\x07 ok"),
        "{colored_ctrl_str:?}"
    );
    assert_eq!(strip_ansi(&colored_ctrl_str), stdout(&plain_ctrl));

    // Zero-length regex (`^` and `a*`) terminates without empty ANSI wrappers.
    let zero_anchor =
        ord.run_in_process(["--color=always", "file", "search", "-r", &r1_prefix, "^"]);
    let zero_plain = ord.run_in_process(["--color=never", "file", "search", "-r", &r1_prefix, "^"]);
    assert_eq!(
        zero_anchor.status.code(),
        Some(0),
        "{}",
        stderr(&zero_anchor)
    );
    assert!(!stdout(&zero_anchor).contains("\x1b[1;31m\x1b[0m"));
    assert_eq!(strip_ansi(&stdout(&zero_anchor)), stdout(&zero_plain));

    let star = ord.run_in_process(["--color=always", "file", "search", "-r", &r1_prefix, "a*"]);
    let star_plain =
        ord.run_in_process(["--color=never", "file", "search", "-r", &r1_prefix, "a*"]);
    assert_eq!(star.status.code(), Some(0), "{}", stderr(&star));
    assert!(!stdout(&star).contains("\x1b[1;31m\x1b[0m"));
    assert_eq!(strip_ansi(&stdout(&star)), stdout(&star_plain));
}

#[test]
fn search_context_flags_summary_modes_and_conflicts() {
    let mut b = Built::new_default("file-search-context-summary");
    let a_blob = b.blob(
        b"line 1\nline 2\nhit alpha\nline 4\nline 5\nline 6\nline 7\nhit beta\nline 9\nline 10\n",
    );
    let b_blob = b.blob(b"other 1\nhit gamma\nother 3\nhit delta\nother 5\n");
    let sub_tree = b.tree(&[(b"b.txt", EntryKind::File, &b_blob)]);
    let root = b.tree(&[
        (b"a.txt", EntryKind::File, &a_blob),
        (b"sub", EntryKind::Directory, &sub_tree),
    ]);
    let r1 = b.change_with_parents(ChangeId([61; 16]), &[], &root, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let r1_prefix = hex::encode(r1.digest())[..12].to_owned();
    let ord = b.finish();
    fs::create_dir_all(ord.work().join("sub")).unwrap();

    // `-C 1` emits `-` context separators and `--` between non-contiguous groups and across files.
    let ctx_plain = ord.run_in_process([
        "--color=never",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-C",
        "1",
        "hit",
    ]);
    assert_eq!(ctx_plain.status.code(), Some(0), "{}", stderr(&ctx_plain));
    assert_eq!(
        stdout(&ctx_plain),
        concat!(
            "a.txt-2-line 2\n",
            "a.txt:3:hit alpha\n",
            "a.txt-4-line 4\n",
            "--\n",
            "a.txt-7-line 7\n",
            "a.txt:8:hit beta\n",
            "a.txt-9-line 9\n",
            "--\n",
            "sub/b.txt-1-other 1\n",
            "sub/b.txt:2:hit gamma\n",
            "sub/b.txt-3-other 3\n",
            "sub/b.txt:4:hit delta\n",
            "sub/b.txt-5-other 5\n",
        )
    );
    let ctx_colored = ord.run_in_process([
        "--color=always",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-C",
        "1",
        "hit",
    ]);
    assert_eq!(
        ctx_colored.status.code(),
        Some(0),
        "{}",
        stderr(&ctx_colored)
    );
    assert_eq!(strip_ansi(&stdout(&ctx_colored)), stdout(&ctx_plain));

    // `-A` and `-B` override `-C` when combined.
    let override_ab = ord.run_in_process([
        "--color=never",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-C",
        "2",
        "-A",
        "0",
        "-B",
        "1",
        "hit",
        "a.txt",
    ]);
    assert_eq!(
        override_ab.status.code(),
        Some(0),
        "{}",
        stderr(&override_ab)
    );
    assert_eq!(
        stdout(&override_ab),
        concat!(
            "a.txt-2-line 2\n",
            "a.txt:3:hit alpha\n",
            "--\n",
            "a.txt-7-line 7\n",
            "a.txt:8:hit beta\n",
        )
    );

    // Global `-C <dir>` before `file search` composes with subcommand `-C <N>` after `file search`.
    let sub_dir = ord.work().join("sub");
    let both_c = ord.run_in_process([
        "-C",
        sub_dir.to_str().unwrap(),
        "--color=never",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-C",
        "1",
        "gamma",
        "b.txt",
    ]);
    assert_eq!(both_c.status.code(), Some(0), "{}", stderr(&both_c));
    assert_eq!(
        stdout(&both_c),
        "sub/b.txt-1-other 1\nsub/b.txt:2:hit gamma\nsub/b.txt-3-other 3\n"
    );

    // `-l` lists each matching file once.
    let files_plain = ord.run_in_process([
        "--color=never",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-l",
        "hit",
    ]);
    let files_colored = ord.run_in_process([
        "--color=always",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-l",
        "hit",
    ]);
    assert_eq!(
        files_plain.status.code(),
        Some(0),
        "{}",
        stderr(&files_plain)
    );
    assert_eq!(stdout(&files_plain), "a.txt\nsub/b.txt\n");
    assert_eq!(strip_ansi(&stdout(&files_colored)), stdout(&files_plain));

    // `-c` prints matching line counts per matching file.
    let count_plain = ord.run_in_process([
        "--color=never",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-c",
        "hit",
    ]);
    let count_colored = ord.run_in_process([
        "--color=always",
        "file",
        "search",
        "-r",
        &r1_prefix,
        "-c",
        "hit",
    ]);
    assert_eq!(
        count_plain.status.code(),
        Some(0),
        "{}",
        stderr(&count_plain)
    );
    assert_eq!(stdout(&count_plain), "a.txt:2\nsub/b.txt:2\n");
    assert_eq!(strip_ansi(&stdout(&count_colored)), stdout(&count_plain));

    // Conflicting mode combinations are rejected cleanly.
    for bad_args in [
        &["file", "search", "-l", "-c", "hit"][..],
        &["file", "search", "-l", "-C", "1", "hit"][..],
        &["file", "search", "-c", "-A", "1", "hit"][..],
        &["file", "search", "--json", "-C", "1", "hit"][..],
        &["file", "search", "--json", "-l", "hit"][..],
        &["file", "search", "--json", "-c", "hit"][..],
    ] {
        let out = ord.run_in_process(bad_args.iter().copied());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected failure for args={bad_args:?}"
        );
    }
}

#[test]
fn file_list_styles_regular_executable_symlink_and_conflicted_entries_with_ansi_parity() {
    let mut b = Built::new_default("file-list-styled");
    let reg = b.blob(b"hello\n");
    let exe = b.blob(b"#!/bin/sh\n");
    let sym = b.blob(b"plain.txt");
    let base_blob = b.blob(b"b\n");
    let left_blob = b.blob(b"l\n");
    let right_blob = b.blob(b"r\n");
    let conflict = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob),
        current: ConflictSide::entry(EntryKind::File, left_blob),
        other: ConflictSide::entry(EntryKind::File, right_blob),
    });
    let root = b.tree(&[
        (b"broken.txt", EntryKind::Conflict, &conflict),
        (b"link.txt", EntryKind::Symlink, &sym),
        (b"plain.txt", EntryKind::File, &reg),
        (b"run.sh", EntryKind::Executable, &exe),
    ]);
    let r1 = b.change_with_parents(ChangeId([62; 16]), &[], &root, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let r1_prefix = hex::encode(r1.digest())[..12].to_owned();
    let ord = b.finish();

    let plain = ord.run_in_process(["--color=never", "file", "list", "-r", &r1_prefix]);
    let colored = ord.run_in_process(["--color=always", "file", "list", "-r", &r1_prefix]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    assert_eq!(colored.status.code(), Some(0), "{}", stderr(&colored));

    let plain_str = stdout(&plain);
    let colored_str = stdout(&colored);
    assert_eq!(
        plain_str,
        "broken.txt (conflicted)\nlink.txt\nplain.txt\nrun.sh\n"
    );
    assert!(
        colored_str.contains("\x1b[1;31mbroken.txt\x1b[0m \x1b[1;31m(conflicted)\x1b[0m"),
        "{colored_str:?}"
    );
    assert!(
        colored_str.contains("\x1b[1;36mlink.txt\x1b[0m"),
        "{colored_str:?}"
    );
    assert!(
        colored_str.contains("\x1b[35mplain.txt\x1b[0m"),
        "{colored_str:?}"
    );
    assert!(
        colored_str.contains("\x1b[32mrun.sh\x1b[0m"),
        "{colored_str:?}"
    );
    assert_eq!(strip_ansi(&colored_str), plain_str);

    // `--json` output remains uncolored and schema-compatible.
    let json_out =
        ord.run_in_process(["--color=always", "file", "list", "-r", &r1_prefix, "--json"]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    let json_str = stdout(&json_out);
    assert!(!json_str.as_bytes().contains(&0x1b), "{json_str:?}");
    assert!(
        json_str.contains("\"files\":[\"broken.txt\",\"link.txt\",\"plain.txt\",\"run.sh\"]"),
        "{json_str}"
    );
    assert!(
        json_str.contains("\"conflicted\":[\"broken.txt\"]"),
        "{json_str}"
    );
}

#[test]
fn search_parallel_workers_match_single_worker_byte_for_byte_end_to_end() {
    let mut b = Built::new_default("file-search-parallel-determinism");
    let mut root_entries = Vec::new();
    let mut blob_ids = Vec::new();
    let mut file_names = Vec::new();
    for i in 0..72usize {
        let name = format!("f_{i:03}.txt");
        let content = if i % 2 == 0 {
            format!("pre-{i}\nneedle-hit-{i}\nmid-{i}\nneedle-hit2-{i}\npost-{i}\n")
        } else {
            format!("no match line {i}\n")
        };
        let blob = b.blob(content.as_bytes());
        file_names.push((name, content));
        blob_ids.push(blob);
    }
    for ((name, _), blob) in file_names.iter().zip(blob_ids.iter()) {
        root_entries.push((name.as_bytes(), EntryKind::File, blob));
    }
    let root = b.tree(&root_entries);
    let r1 = b.change_with_parents(ChangeId([63; 16]), &[], &root, b"init", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);
    let ord = b.finish();

    for (name, content) in &file_names {
        fs::write(ord.work().join(name), content.as_bytes()).unwrap();
    }
    // Add an unsaved working-copy edit.
    fs::write(
        ord.work().join("f_001.txt"),
        b"unsaved\nneedle-hit-dirty\nafter\n",
    )
    .unwrap();

    for args in [
        &["--json", "file", "search", "needle-hit"][..],
        &["--color=never", "file", "search", "-C", "1", "needle-hit"][..],
        &["--color=always", "file", "search", "needle-hit"][..],
        &["--color=never", "file", "search", "-l", "needle-hit"][..],
        &["--color=never", "file", "search", "-c", "needle-hit"][..],
    ] {
        let single = ord
            .command_in(&ord.work(), args.iter().copied())
            .env("ORD_TEST_WORKERS", "1")
            .output()
            .unwrap();
        let parallel = ord
            .command_in(&ord.work(), args.iter().copied())
            .env("ORD_TEST_WORKERS", "4")
            .output()
            .unwrap();
        assert_eq!(single.status.code(), Some(0), "{}", stderr(&single));
        assert_eq!(parallel.status.code(), Some(0), "{}", stderr(&parallel));
        assert_eq!(
            single.stdout, parallel.stdout,
            "stdout mismatch for args={args:?}"
        );
        assert_eq!(
            single.stderr, parallel.stderr,
            "stderr mismatch for args={args:?}"
        );
        assert!(
            stdout(&parallel).contains("f_001.txt"),
            "dirty working-copy edit should be found for args={args:?}"
        );
    }
}

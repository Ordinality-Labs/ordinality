//! Integration tests for `ord file annotate` and `ord blame` Unicode width alignment.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli::display::display_width;
use pqvcs_kernel::history::{ChangeId, EntryKind};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{stderr, stdout};

#[test]
fn annotate_and_blame_align_non_ascii_and_wide_signers_by_display_width() {
    let mut b = Built::new_default("file-annotate-unicode-width");
    let accented = b.agent([0x11; 16], "café".as_bytes());
    let wide_cjk = b.agent([0x22; 16], "日本語".as_bytes());
    let combining = b.agent([0x33; 16], "e\u{0301}".as_bytes());

    let b1 = b.blob(b"line 1\n");
    let t1 = b.tree(&[(b"align.txt", EntryKind::File, &b1)]);
    let r1 = b.change_with_parents(ChangeId([51; 16]), &[], &t1, b"you", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let b2 = b.blob(b"line 1\nline 2\n");
    let t2 = b.tree(&[(b"align.txt", EntryKind::File, &b2)]);
    let r2 = b.change_with_parents(
        ChangeId([52; 16]),
        &[&r1],
        &t2,
        b"accented",
        1_700_000_010_000,
    );
    b.record_wc(accented, op_type::SNAPSHOT, &r2);

    let b3 = b.blob(b"line 1\nline 2\nline 3\n");
    let t3 = b.tree(&[(b"align.txt", EntryKind::File, &b3)]);
    let r3 = b.change_with_parents(ChangeId([53; 16]), &[&r2], &t3, b"cjk", 1_700_000_020_000);
    b.record_wc(wide_cjk, op_type::SNAPSHOT, &r3);

    let b4 = b.blob(b"line 1\nline 2\nline 3\nline 4\n");
    let t4 = b.tree(&[(b"align.txt", EntryKind::File, &b4)]);
    let r4 = b.change_with_parents(
        ChangeId([54; 16]),
        &[&r3],
        &t4,
        b"combining",
        1_700_000_030_000,
    );
    b.record_wc(combining, op_type::SNAPSHOT, &r4);

    let r4_prefix = hex::encode(r4.digest())[..12].to_owned();
    let ord = b.finish();
    let annotate = ord.run_in_process([
        "--color=never",
        "file",
        "annotate",
        "-r",
        &r4_prefix,
        "align.txt",
    ]);
    assert_eq!(annotate.status.code(), Some(0), "{}", stderr(&annotate));
    let blame = ord.run_in_process(["--color=never", "blame", "-r", &r4_prefix, "align.txt"]);
    assert_eq!(blame.status.code(), Some(0), "{}", stderr(&blame));
    assert_eq!(annotate.stdout, blame.stdout);

    let text = stdout(&annotate);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[1].contains("agent 11111111 café"), "{}", lines[1]);
    assert!(lines[2].contains("agent 22222222 日本語"), "{}", lines[2]);
    assert!(
        lines[3].contains("agent 33333333 e\u{0301}"),
        "{}",
        lines[3]
    );

    // Every line's `N: content` separator must begin at the exact same terminal column.
    let colon_columns: Vec<usize> = lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            let marker = format!(" {}: ", idx + 1);
            let pos = line
                .find(&marker)
                .unwrap_or_else(|| panic!("missing marker `{marker}` in `{line}`"));
            display_width(&line[..pos])
        })
        .collect();
    assert!(
        colon_columns.windows(2).all(|w| w[0] == w[1]),
        "signer column widths misaligned: {colon_columns:?}\n{text}"
    );
}

#[test]
fn blame_follows_renames_and_emits_original_path_in_json_only_when_changed() {
    let mut b = Built::new_default("file-blame-renames-json");
    let bob = b.agent([0x22; 16], b"bob");

    // r1: old.txt created by device key (You)
    let b1 = b.blob(b"alpha\nbeta\ngamma\ndelta\n");
    let t1 = b.tree(&[(b"old.txt", EntryKind::File, &b1)]);
    let r1 = b.change_with_parents(
        ChangeId([61; 16]),
        &[],
        &t1,
        b"create old",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r1);

    // r2: exact rename old.txt -> mid.txt by bob
    let t2 = b.tree(&[(b"mid.txt", EntryKind::File, &b1)]);
    let r2 = b.change_with_parents(
        ChangeId([62; 16]),
        &[&r1],
        &t2,
        b"exact rename",
        1_700_000_010_000,
    );
    b.record_wc(bob, op_type::SNAPSHOT, &r2);

    // r3: fuzzy rename mid.txt -> new.txt with line 2 edited by bob (75% similarity)
    let b3 = b.blob(b"alpha\nBETA-EDITED\ngamma\ndelta\n");
    let t3 = b.tree(&[(b"new.txt", EntryKind::File, &b3)]);
    let r3 = b.change_with_parents(
        ChangeId([63; 16]),
        &[&r2],
        &t3,
        b"fuzzy rename",
        1_700_000_020_000,
    );
    b.record_wc(bob, op_type::SNAPSHOT, &r3);

    let r3_prefix = hex::encode(r3.digest())[..12].to_owned();
    let ord = b.finish();

    // Default blame follows exact + fuzzy renames (50% threshold).
    let json = ord.run_in_process(["blame", "-r", &r3_prefix, "--json", "new.txt"]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let out = stdout(&json);
    assert!(out.contains("\"line_number\":1,"), "missing line 1: {out}");
    assert!(
        out.contains("\"origin_path\":\"old.txt\",\"content\":\"alpha\""),
        "pre-rename lines must carry origin_path: {out}"
    );
    // Line 2 was edited at new.txt, so its object must NOT include origin_path.
    let line2_pos = out.find("\"line_number\":2,").expect("missing line 2");
    let line3_pos = out.find("\"line_number\":3,").expect("missing line 3");
    let line2_obj = &out[line2_pos..line3_pos];
    assert!(
        !line2_obj.contains("origin_path"),
        "line edited at current path must omit origin_path: {line2_obj}"
    );

    // High threshold (--find-renames=95) stops at r3 and omits origin_path everywhere.
    let strict = ord.run_in_process([
        "blame",
        "-r",
        &r3_prefix,
        "--json",
        "--find-renames=95",
        "new.txt",
    ]);
    assert_eq!(strict.status.code(), Some(0), "{}", stderr(&strict));
    let strict_out = stdout(&strict);
    assert!(
        !strict_out.contains("origin_path"),
        "strict threshold should not follow 75% fuzzy rename: {strict_out}"
    );
}

#[test]
fn blame_supports_ignore_all_space_ignore_rev_ignore_revs_file_and_config() {
    let mut b = Built::new_default("file-blame-options");
    let alice = b.agent([0x11; 16], b"alice");
    let bob = b.agent([0x22; 16], b"bob");

    // r0: empty init by device key
    let empty_t = b.tree(&[]);
    let r0 = b.change_with_parents(
        ChangeId([70; 16]),
        &[],
        &empty_t,
        b"init",
        1_699_999_990_000,
    );
    b.record_wc(By::You, op_type::INIT, &r0);

    // r1: alice writes initial code
    let b1 = b.blob(b"fn run() {\n    let x = 1;\n    let y = 2;\n}\n");
    let t1 = b.tree(&[(b"code.rs", EntryKind::File, &b1)]);
    let r1 = b.change_with_parents(
        ChangeId([71; 16]),
        &[&r0],
        &t1,
        b"initial",
        1_700_000_000_000,
    );
    b.record_wc(alice, op_type::SNAPSHOT, &r1);

    // r2: bob reformats line 2 (whitespace only) and rewrites line 3 (content change)
    let b2 = b.blob(b"fn run() {\n\t\tlet   x=1;\n    let y = 200;\n}\n");
    let t2 = b.tree(&[(b"code.rs", EntryKind::File, &b2)]);
    let r2 = b.change_with_parents(
        ChangeId([72; 16]),
        &[&r1],
        &t2,
        b"format and edit",
        1_700_000_010_000,
    );
    b.record_wc(bob, op_type::SNAPSHOT, &r2);

    let r2_prefix = hex::encode(r2.digest())[..12].to_owned();
    let ord = b.finish();

    // Without -w, lines 2 and 3 belong to bob (grouped under line 2).
    let plain = ord.run_in_process(["--color=never", "blame", "-r", &r2_prefix, "code.rs"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    let plain_text = stdout(&plain);
    let plain_lines: Vec<&str> = plain_text.lines().collect();
    assert!(plain_lines[1].contains("bob"), "{}", plain_lines[1]);
    let pos3 = plain_lines[2].find(" 3: ").expect("missing line 3");
    assert!(
        plain_lines[2][..pos3].chars().all(|c| c == ' '),
        "line 3 should be a grouped continuation of bob's run: {}",
        plain_lines[2]
    );

    // With -w, line 2 (whitespace-only) attributes back to alice (grouped with line 1), line 3 stays bob.
    let ws = ord.run_in_process(["--color=never", "blame", "-r", &r2_prefix, "-w", "code.rs"]);
    assert_eq!(ws.status.code(), Some(0), "{}", stderr(&ws));
    let ws_text = stdout(&ws);
    let ws_lines: Vec<&str> = ws_text.lines().collect();
    assert!(ws_lines[0].contains("alice"), "{}", ws_lines[0]);
    let ws_pos2 = ws_lines[1].find(" 2: ").expect("missing line 2");
    assert!(
        ws_lines[1][..ws_pos2].chars().all(|c| c == ' '),
        "line 2 should be grouped under alice's run: {}",
        ws_lines[1]
    );
    assert!(ws_lines[2].contains("bob"), "{}", ws_lines[2]);

    // With --ignore-rev <r2 rev id>, all lines belong to alice in a single grouped run.
    let r2_hex = hex::encode(r2.digest());
    let ign_rev = ord.run_in_process([
        "--color=never",
        "blame",
        "-r",
        &r2_prefix,
        "--ignore-rev",
        &r2_hex,
        "code.rs",
    ]);
    assert_eq!(ign_rev.status.code(), Some(0), "{}", stderr(&ign_rev));
    let assert_single_alice_run = |text: &str, label: &str| {
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{label}:\n{text}");
        assert!(lines[0].contains("alice"), "{label}: {}", lines[0]);
        for (idx, line) in lines.iter().enumerate().skip(1) {
            let marker = format!(" {}: ", idx + 1);
            let pos = line.find(&marker).expect("missing line marker");
            assert!(
                line[..pos].chars().all(|c| c == ' '),
                "{label}: expected grouped continuation on line {}: {line}",
                idx + 1
            );
        }
    };
    assert_single_alice_run(&stdout(&ign_rev), "--ignore-rev");

    // Also works with change ID!
    let plain_json = ord.run_in_process(["blame", "-r", &r2_prefix, "--json", "code.rs"]);
    assert_eq!(plain_json.status.code(), Some(0), "{}", stderr(&plain_json));
    let pj_text = stdout(&plain_json);
    let line3_pos = pj_text.find("\"line_number\":3,").expect("missing line 3");
    let cid_marker = "\"change_id\":\"";
    let cid_start = pj_text[line3_pos..]
        .find(cid_marker)
        .expect("missing change_id")
        + line3_pos
        + cid_marker.len();
    let cid_end = pj_text[cid_start..].find('"').expect("unterminated") + cid_start;
    let r2_change_id = &pj_text[cid_start..cid_end];
    let ign_cid = ord.run_in_process([
        "--color=never",
        "blame",
        "-r",
        &r2_prefix,
        "--ignore-rev",
        r2_change_id,
        "code.rs",
    ]);
    assert_eq!(ign_cid.status.code(), Some(0), "{}", stderr(&ign_cid));
    assert_single_alice_run(&stdout(&ign_cid), "--ignore-rev change id");

    // Write a `#`-commented ignore-revs file and pass via --ignore-revs-file.
    let ignore_file = ord.work().join(".git-blame-ignore-revs");
    std::fs::write(
        &ignore_file,
        format!("# formatting commit\n\n{r2_hex} # inline comment\n"),
    )
    .unwrap();
    let ign_file = ord.run_in_process([
        "--color=never",
        "blame",
        "-r",
        &r2_prefix,
        "--ignore-revs-file",
        ".git-blame-ignore-revs",
        "code.rs",
    ]);
    assert_eq!(ign_file.status.code(), Some(0), "{}", stderr(&ign_file));
    assert_single_alice_run(&stdout(&ign_file), "--ignore-revs-file");

    // Configure blame.ignoreRevsFile; default blame should now auto-load it.
    let cfg = ord.run_in_process([
        "config",
        "set",
        "blame.ignoreRevsFile",
        ".git-blame-ignore-revs",
    ]);
    assert_eq!(cfg.status.code(), Some(0), "{}", stderr(&cfg));

    let auto = ord.run_in_process(["--color=never", "blame", "-r", &r2_prefix, "code.rs"]);
    assert_eq!(auto.status.code(), Some(0), "{}", stderr(&auto));
    assert_single_alice_run(&stdout(&auto), "blame.ignoreRevsFile");

    // Passing --ignore-revs-file "" disables the configured file for this run.
    let disabled = ord.run_in_process([
        "--color=never",
        "blame",
        "-r",
        &r2_prefix,
        "--ignore-revs-file",
        "",
        "code.rs",
    ]);
    assert_eq!(disabled.status.code(), Some(0), "{}", stderr(&disabled));
    let dis_text = stdout(&disabled);
    let dis_lines: Vec<&str> = dis_text.lines().collect();
    assert!(
        dis_lines[1].contains("bob"),
        "expected bob when disabled: {}",
        dis_lines[1]
    );
    let dis_pos3 = dis_lines[2].find(" 3: ").expect("missing line 3");
    assert!(
        dis_lines[2][..dis_pos3].chars().all(|c| c == ' '),
        "expected grouped continuation on line 3 when disabled: {}",
        dis_lines[2]
    );
}

#[test]
fn log_follow_tracks_exact_and_fuzzy_renames_across_modes_and_validates_paths() {
    let mut b = Built::new_default("log-follow-renames");

    // r1: create old.txt
    let b1 = b.blob(b"line1\nline2\nline3\nline4\n");
    let t1 = b.tree(&[(b"old.txt", EntryKind::File, &b1)]);
    let r1 = b.change_with_parents(
        ChangeId([81; 16]),
        &[],
        &t1,
        b"create old.txt",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &r1);

    // r2: unrelated commit touching other.txt (should be skipped by --follow)
    let other_blob = b.blob(b"unrelated\n");
    let t2 = b.tree(&[
        (b"old.txt", EntryKind::File, &b1),
        (b"other.txt", EntryKind::File, &other_blob),
    ]);
    let r2 = b.change_with_parents(
        ChangeId([82; 16]),
        &[&r1],
        &t2,
        b"unrelated change",
        1_700_000_010_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r2);

    // r3: exact rename old.txt -> mid.txt
    let t3 = b.tree(&[
        (b"mid.txt", EntryKind::File, &b1),
        (b"other.txt", EntryKind::File, &other_blob),
    ]);
    let r3 = b.change_with_parents(
        ChangeId([83; 16]),
        &[&r2],
        &t3,
        b"exact rename to mid",
        1_700_000_020_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r3);

    // r4: fuzzy rename mid.txt -> final.txt with one line edited
    let b4 = b.blob(b"line1\nline2-edited\nline3\nline4\n");
    let t4 = b.tree(&[
        (b"final.txt", EntryKind::File, &b4),
        (b"other.txt", EntryKind::File, &other_blob),
    ]);
    let r4 = b.change_with_parents(
        ChangeId([84; 16]),
        &[&r3],
        &t4,
        b"fuzzy rename to final",
        1_700_000_030_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &r4);

    let ord = b.finish();

    // Reject 0 paths and 2 paths with usage error.
    let no_path = ord.run_in_process(["log", "--follow"]);
    assert_ne!(no_path.status.code(), Some(0));
    assert!(
        stderr(&no_path).contains("--follow requires exactly one PATH"),
        "{}",
        stderr(&no_path)
    );
    let two_paths = ord.run_in_process(["log", "--follow", "final.txt", "other.txt"]);
    assert_ne!(two_paths.status.code(), Some(0));
    assert!(
        stderr(&two_paths).contains("--follow requires exactly one PATH"),
        "{}",
        stderr(&two_paths)
    );

    // Without --follow, only r4 appears for final.txt.
    let no_follow = ord.run_in_process(["--color=never", "log", "final.txt"]);
    assert_eq!(no_follow.status.code(), Some(0), "{}", stderr(&no_follow));
    let nf_text = stdout(&no_follow);
    assert!(nf_text.contains("fuzzy rename to final"), "{nf_text}");
    assert!(!nf_text.contains("create old.txt"), "{nf_text}");

    // Streaming mode with --follow shows r4, r3, r1 and skips r2.
    let stream = ord.run_in_process(["--color=never", "log", "--follow", "final.txt"]);
    assert_eq!(stream.status.code(), Some(0), "{}", stderr(&stream));
    let s_text = stdout(&stream);
    assert!(s_text.contains("fuzzy rename to final"), "{s_text}");
    assert!(s_text.contains("exact rename to mid"), "{s_text}");
    assert!(s_text.contains("create old.txt"), "{s_text}");
    assert!(!s_text.contains("unrelated change"), "{s_text}");

    // Eager/batch mode (--reverse) shows r1 before r3 before r4.
    let rev = ord.run_in_process(["--color=never", "log", "--reverse", "--follow", "final.txt"]);
    assert_eq!(rev.status.code(), Some(0), "{}", stderr(&rev));
    let rev_text = stdout(&rev);
    let pos_r1 = rev_text.find("create old.txt").expect("missing r1");
    let pos_r3 = rev_text.find("exact rename to mid").expect("missing r3");
    let pos_r4 = rev_text.find("fuzzy rename to final").expect("missing r4");
    assert!(pos_r1 < pos_r3 && pos_r3 < pos_r4, "{rev_text}");

    // JSON mode with --follow includes all 3 commits and excludes unrelated.
    let json = ord.run_in_process(["log", "--json", "--follow", "final.txt"]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let j_text = stdout(&json);
    assert!(j_text.contains("fuzzy rename to final"), "{j_text}");
    assert!(j_text.contains("exact rename to mid"), "{j_text}");
    assert!(j_text.contains("create old.txt"), "{j_text}");
    assert!(!j_text.contains("unrelated change"), "{j_text}");

    // --name-status and --patch with --follow show active path at each revision (not other.txt).
    let ns = ord.run_in_process([
        "--color=never",
        "log",
        "--follow",
        "--name-status",
        "final.txt",
    ]);
    assert_eq!(ns.status.code(), Some(0), "{}", stderr(&ns));
    let ns_text = stdout(&ns);
    assert!(ns_text.contains("old.txt"), "{ns_text}");
    assert!(ns_text.contains("final.txt"), "{ns_text}");
    assert!(!ns_text.contains("other.txt"), "{ns_text}");

    let patch = ord.run_in_process(["--color=never", "log", "--follow", "-p", "final.txt"]);
    assert_eq!(patch.status.code(), Some(0), "{}", stderr(&patch));
    let p_text = stdout(&patch);
    assert!(p_text.contains("+line2-edited"), "{p_text}");
    assert!(p_text.contains("+line1"), "{p_text}");
    assert!(!p_text.contains("other.txt"), "{p_text}");
}

#[test]
fn blame_highlights_supported_languages_and_honors_syntax_flags_and_env() {
    use std::ffi::OsStr;
    use std::fs;

    use pqvcs_cli::term::{strip_ansi, Style};
    use pqvcs_cli_test_support::{OrdHarness, TestDir};

    let ord = OrdHarness::shared("blame-syntax-highlight");
    let config_home = TestDir::new("blame-syntax-config-home");
    let config_home_str = config_home.path().to_str().unwrap();

    let run_with = |args: &[&str], extra_env: &[(&str, Option<&OsStr>)]| {
        let mut env = vec![
            ("ORD_CONFIG_HOME", Some(OsStr::new(config_home_str))),
            ("NO_COLOR", None),
            ("TERM", Some(OsStr::new("xterm-256color"))),
            ("ORD_PAGER", None),
            ("PAGER", None),
        ];
        env.extend_from_slice(extra_env);
        ord.run_in_process_with_env(&ord.work(), args, &env)
    };

    assert_eq!(run_with(&["init", "--no-git"], &[]).status.code(), Some(0));

    let long_rs = format!("let oversized = \"{}\";\n", "x".repeat(1100));
    let rs_body = format!(
        "pub fn greet() -> usize {{\n    let msg = \"hi\"; // \x1b[31mraw\n    42\n}}\n{long_rs}"
    );
    fs::create_dir_all(ord.work().join("src")).unwrap();
    fs::write(ord.work().join("src/lib.rs"), &rs_body).unwrap();
    fs::write(
        ord.work().join("app.py"),
        "def run(n: int) -> str:\n    return \"ok\"\n",
    )
    .unwrap();
    fs::write(
        ord.work().join("mod.ts"),
        "export const count: number = 7;\n",
    )
    .unwrap();
    fs::write(
        ord.work().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .unwrap();
    fs::write(
        ord.work().join("notes.unknownext"),
        "pub fn plain_only() {}\n",
    )
    .unwrap();

    let save = run_with(&["save", "-m", "seed syntax fixtures"], &[]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    let style = Style::colored();

    // 1. Supported languages highlight code tokens and satisfy strip_ansi(colored) == plain.
    for (path, expected_token) in [
        ("src/lib.rs", style.syntax_keyword("pub")),
        ("app.py", style.syntax_keyword("def")),
        ("mod.ts", style.syntax_keyword("export")),
        ("Cargo.toml", style.syntax_type("[package]")),
    ] {
        let plain_out = run_with(&["--color=never", "blame", path], &[]);
        assert_eq!(plain_out.status.code(), Some(0), "{}", stderr(&plain_out));
        let plain = stdout(&plain_out);
        assert!(
            !plain.contains('\x1b'),
            "plain must not contain ANSI: {plain}"
        );

        let colored_out = run_with(&["--color=always", "blame", path], &[]);
        assert_eq!(
            colored_out.status.code(),
            Some(0),
            "{}",
            stderr(&colored_out)
        );
        let colored = stdout(&colored_out);
        assert!(
            colored.contains(&expected_token),
            "path={path} missing syntax token {expected_token:?} in:\n{colored}"
        );
        assert_eq!(strip_ansi(&colored), plain, "path={path}");
    }

    // Check Rust-specific escaping, oversized line cap, and --syntax never.
    let rs_plain = stdout(&run_with(&["--color=never", "blame", "src/lib.rs"], &[]));
    let rs_colored = stdout(&run_with(&["--color=always", "blame", "src/lib.rs"], &[]));
    assert!(
        rs_colored.contains(&style.syntax_number("42")),
        "{rs_colored}"
    );
    assert!(!rs_colored.contains("\x1b[31mraw"), "{rs_colored}");
    assert!(rs_colored.contains("\\x1b[31mraw"), "{rs_colored}");
    assert!(
        rs_colored.contains(&format!(": {long_rs}")),
        "oversized line must skip syntax highlighting"
    );

    // 2. `--syntax never` suppresses code syntax SGR while keeping blame gutter styling.
    let rs_syntax_never = stdout(&run_with(
        &["--color=always", "blame", "--syntax", "never", "src/lib.rs"],
        &[],
    ));
    assert_eq!(strip_ansi(&rs_syntax_never), rs_plain);
    assert!(!rs_syntax_never.contains(&style.syntax_keyword("pub")));
    assert!(
        rs_syntax_never.contains(&style.line_number("1")),
        "gutter styling must remain active with --syntax never:\n{rs_syntax_never}"
    );

    // 3. Unknown extension falls back to plain code while keeping gutter styling.
    let unknown_plain = stdout(&run_with(
        &["--color=never", "blame", "notes.unknownext"],
        &[],
    ));
    let unknown_colored = stdout(&run_with(
        &["--color=always", "blame", "notes.unknownext"],
        &[],
    ));
    assert_eq!(strip_ansi(&unknown_colored), unknown_plain);
    assert!(!unknown_colored.contains(&style.syntax_keyword("pub")));
    assert!(unknown_colored.contains(&style.line_number("1")));

    // 4. `--json`, non-TTY default, `NO_COLOR=1` (overriding `ui.color=always`), and `TERM=dumb` emit zero 0x1b bytes.
    let json_out = run_with(&["blame", "--json", "src/lib.rs"], &[]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    assert!(!stdout(&json_out).contains('\x1b'));

    let non_tty = run_with(&["blame", "src/lib.rs"], &[]);
    assert_eq!(non_tty.status.code(), Some(0), "{}", stderr(&non_tty));
    assert!(!stdout(&non_tty).contains('\x1b'));

    assert_eq!(
        run_with(&["config", "set", "--local", "ui.color", "always"], &[])
            .status
            .code(),
        Some(0)
    );
    let ui_color_always = run_with(&["blame", "src/lib.rs"], &[]);
    assert_eq!(
        ui_color_always.status.code(),
        Some(0),
        "{}",
        stderr(&ui_color_always)
    );
    assert!(stdout(&ui_color_always).contains(&style.syntax_keyword("pub")));

    let no_color = run_with(
        &["blame", "src/lib.rs"],
        &[("NO_COLOR", Some(OsStr::new("1")))],
    );
    assert_eq!(no_color.status.code(), Some(0), "{}", stderr(&no_color));
    assert!(!stdout(&no_color).contains('\x1b'));

    let term_dumb = run_with(
        &["blame", "src/lib.rs"],
        &[("TERM", Some(OsStr::new("dumb")))],
    );
    assert_eq!(term_dumb.status.code(), Some(0), "{}", stderr(&term_dumb));
    assert!(!stdout(&term_dumb).contains('\x1b'));

    assert_eq!(
        run_with(&["config", "unset", "--local", "ui.color"], &[])
            .status
            .code(),
        Some(0)
    );

    // 5. `diff.syntax = never` disables code syntax while `--syntax always` overrides it.
    assert_eq!(
        run_with(&["config", "set", "--local", "diff.syntax", "never"], &[])
            .status
            .code(),
        Some(0)
    );
    let cfg_never = stdout(&run_with(
        &["--color=always", "file", "annotate", "src/lib.rs"],
        &[],
    ));
    assert_eq!(strip_ansi(&cfg_never), rs_plain);
    assert!(!cfg_never.contains(&style.syntax_keyword("pub")));
    assert!(cfg_never.contains(&style.line_number("1")));

    let cli_override = stdout(&run_with(
        &[
            "--color=always",
            "file",
            "annotate",
            "--syntax",
            "always",
            "src/lib.rs",
        ],
        &[],
    ));
    assert_eq!(strip_ansi(&cli_override), rs_plain);
    assert!(cli_override.contains(&style.syntax_keyword("pub")));
}

//! End-to-end CLI integration tests for `ord save --fixup`/`--squash`,
//! `rebase.auto_squash` preference, interactive `ord rebase -i --autosquash`,
//! and non-interactive `ord rebase --autosquash`.

use crate::in_process_runner::OrdHarnessInProcessExt;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[cfg(unix)]
use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
#[cfg(unix)]
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::fixture::Hist;
use pqvcs_cli_test_support::{
    current_view, inspect_read_only, load_change as load_change_from_repo, ok_output, read_work,
    text, write_work, OrdHarness, TestDir,
};

fn ok(out: std::process::Output) -> String {
    text(&ok_output(out).stdout)
}

fn init_repo(ord: &OrdHarness) {
    let mut hist = Hist::for_ord(ord);
    hist.init_wc();
    hist.close();
}

fn save_repo(ord: &OrdHarness, message: &str) {
    let mut hist = Hist::open_ord(ord);
    hist.save_worktree(message);
    hist.close();
}

fn load_view(ord: &OrdHarness) -> View {
    inspect_read_only(ord, current_view)
}

fn load_change(ord: &OrdHarness, id: &ObjectId) -> Change {
    inspect_read_only(ord, |repo, _| load_change_from_repo(repo, id))
}

fn rev_hex12(id: &ObjectId) -> String {
    hex::encode(id.digest()).chars().take(12).collect()
}

fn op_count(ord: &OrdHarness) -> usize {
    inspect_read_only(ord, |_, idx| idx.ops().len())
}

fn verify_ok(ord: &OrdHarness) {
    let out = ord.run_in_process(["verify"]);
    assert!(
        out.status.success(),
        "ord verify failed:\nstdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

/// Collects descriptions from `base` (exclusive) up to the parent of the active
/// working copy (inclusive) in oldest-first order.
fn linear_stack_descriptions(ord: &OrdHarness, base: &ObjectId) -> Vec<String> {
    let view = load_view(ord);
    let wc = load_change(ord, &view.working_copy);
    let mut cur = wc.parents[0].clone();
    let mut out = Vec::new();
    while cur != *base {
        let ch = load_change(ord, &cur);
        out.push(String::from_utf8_lossy(&ch.description).into_owned());
        cur = ch.parents[0].clone();
    }
    out.reverse();
    out
}

#[test]
fn save_fixup_creates_fixup_subject_without_editor_and_supports_dry_run_and_json() {
    let ord = OrdHarness::shared_executable("save-fixup-basic");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"v1\n");
    save_repo(&ord, "add parser\n\ninitial body");
    let view_a = load_view(&ord);
    let rev_a = load_change(&ord, &view_a.working_copy).parents[0].clone();
    let rev_a_hex = rev_hex12(&rev_a);

    write_work(&ord, "b.txt", b"v1\n");
    save_repo(&ord, "add tests");

    // Edit a.txt to prepare a fixup targeting rev_a.
    write_work(&ord, "a.txt", b"v2\n");

    let mut env = EnvGuard::new();
    env.set("EDITOR", "false");
    env.remove("VISUAL");

    // 1. Dry-run human and JSON preview `fixup! add parser` without writing ops or launching editor.
    let ops_before = op_count(&ord);
    let dry_human = ok(ord.run_in_process(["save", "--fixup", &rev_a_hex, "--dry-run"]));
    assert!(
        dry_human.contains("fixup! add parser"),
        "expected fixup subject in dry-run output: {dry_human}"
    );
    let dry_json = ok(ord.run_in_process(["save", "--fixup", &rev_a_hex, "--dry-run", "--json"]));
    assert!(
        dry_json.contains("\"dry_run\":true")
            && dry_json.contains("\"description\":\"fixup! add parser\""),
        "unexpected dry-run JSON: {dry_json}"
    );
    assert_eq!(op_count(&ord), ops_before);

    // 2. Real `ord save --fixup <REV> --json` succeeds without editor.
    let saved_json = ok(ord.run_in_process(["save", "--fixup", &rev_a_hex, "--json"]));
    assert!(
        saved_json.contains("\"schema\":\"pqvcs/save/v1\"")
            && saved_json.contains("\"description\":\"fixup! add parser\""),
        "unexpected save JSON: {saved_json}"
    );
    let view_fix = load_view(&ord);
    let fix_rev = load_change(&ord, &view_fix.working_copy).parents[0].clone();
    let fix_change = load_change(&ord, &fix_rev);
    assert_eq!(
        String::from_utf8_lossy(&fix_change.description),
        "fixup! add parser"
    );

    // 3. `ord save --fixup <REV> -m "extra details"` appends body text below header.
    write_work(&ord, "a.txt", b"v3\n");
    ok(ord.run_in_process(["save", "--fixup", &rev_a_hex, "-m", "extra details"]));
    let view_fix2 = load_view(&ord);
    let fix2_rev = load_change(&ord, &view_fix2.working_copy).parents[0].clone();
    let fix2_change = load_change(&ord, &fix2_rev);
    assert_eq!(
        String::from_utf8_lossy(&fix2_change.description),
        "fixup! add parser\n\nextra details"
    );

    // 4. Reject combining --fixup with --squash or --amend.
    write_work(&ord, "a.txt", b"v4\n");
    let conflict1 = ord.run_in_process(["save", "--fixup", &rev_a_hex, "--squash", &rev_a_hex]);
    assert!(!conflict1.status.success());
    let conflict2 = ord.run_in_process(["save", "--fixup", &rev_a_hex, "--amend"]);
    assert!(!conflict2.status.success());

    // 5. Reject targeting a revision with an empty subject line.
    let empty_target = ord.run_in_process(["save", "--fixup", "@"]);
    assert!(!empty_target.status.success());
    assert!(
        text(&empty_target.stderr).contains("empty subject line"),
        "expected empty subject error, got: {}",
        text(&empty_target.stderr)
    );

    verify_ok(&ord);
}

#[test]
fn save_squash_supports_non_interactive_message_file_dry_run_and_json() {
    let ord = OrdHarness::shared_executable("save-squash-non-interactive");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"v1\n");
    save_repo(&ord, "add parser");
    let view_a = load_view(&ord);
    let rev_a = load_change(&ord, &view_a.working_copy).parents[0].clone();
    let rev_a_hex = rev_hex12(&rev_a);

    let mut env = EnvGuard::new();
    env.set("EDITOR", "false");
    env.remove("VISUAL");

    // 1. Dry-run JSON preview.
    write_work(&ord, "a.txt", b"v2\n");
    let dry_json = ok(ord.run_in_process(["save", "--squash", &rev_a_hex, "--dry-run", "--json"]));
    assert!(
        dry_json.contains("\"description\":\"squash! add parser\""),
        "unexpected dry-run JSON: {dry_json}"
    );

    // 2. Non-interactive `--json` without `-m` succeeds without editor.
    let saved_json = ok(ord.run_in_process(["save", "--squash", &rev_a_hex, "--json"]));
    assert!(
        saved_json.contains("\"description\":\"squash! add parser\""),
        "unexpected save JSON: {saved_json}"
    );

    // 3. `-m` appends notes below `squash! <subject>`.
    write_work(&ord, "a.txt", b"v3\n");
    ok(ord.run_in_process(["save", "--squash", &rev_a_hex, "-m", "explain why"]));
    let view_sq = load_view(&ord);
    let sq_rev = load_change(&ord, &view_sq.working_copy).parents[0].clone();
    assert_eq!(
        String::from_utf8_lossy(&load_change(&ord, &sq_rev).description),
        "squash! add parser\n\nexplain why"
    );

    // 4. `-F <file>` appends notes below `squash! <subject>`.
    let msg_dir = TestDir::new("save-squash-file");
    let msg_file = msg_dir.path().join("note.txt");
    std::fs::write(&msg_file, "from file note\n").unwrap();
    write_work(&ord, "a.txt", b"v4\n");
    ok(ord.run_in_process([
        "save",
        "--squash",
        &rev_a_hex,
        "-F",
        msg_file.to_str().unwrap(),
    ]));
    let view_sq2 = load_view(&ord);
    let sq2_rev = load_change(&ord, &view_sq2.working_copy).parents[0].clone();
    assert_eq!(
        String::from_utf8_lossy(&load_change(&ord, &sq2_rev).description),
        "squash! add parser\n\nfrom file note"
    );

    verify_ok(&ord);
}

#[cfg(unix)]
#[test]
fn save_squash_interactive_prepopulates_editor_and_fixup_skips_editor() {
    let ord = OrdHarness::shared_executable("save-squash-tty");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"v1\n");
    save_repo(&ord, "add parser");
    let view_a = load_view(&ord);
    let rev_a = load_change(&ord, &view_a.working_copy).parents[0].clone();
    let rev_a_hex = rev_hex12(&rev_a);

    let helper_dir = TestDir::new("save-squash-editor");
    let seen_path = helper_dir.path().join("seen.txt");
    let editor = helper_dir.path().join("append-note.sh");
    fs::write(
        &editor,
        format!(
            "#!/bin/sh\ncp \"$1\" \"{}\"\nprintf 'squash! add parser\\n\\nadded in editor\\n' > \"$1\"\n",
            seen_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();

    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());

    // Interactive `--squash` opens editor pre-populated with `squash! add parser`.
    write_work(&ord, "a.txt", b"v2\n");
    let squash_args = SaveArgs {
        message: Default::default(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: None,
        squash: Some(rev_a_hex.clone()),
        no_rebase: false,
        verbose: false,
        patch: false,
        dry_run: false,
        paths: Vec::new(),
    };
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", editor.as_os_str());
        save_with_terminal_for_test(&squash_args, &ctx, &key_store, true).unwrap();
    }
    let seen = fs::read_to_string(&seen_path).unwrap();
    assert!(
        seen.starts_with("squash! add parser\n"),
        "expected editor template to start with squash! header, got:\n{seen}"
    );
    let view_sq = load_view(&ord);
    let sq_rev = load_change(&ord, &view_sq.working_copy).parents[0].clone();
    assert_eq!(
        String::from_utf8_lossy(&load_change(&ord, &sq_rev).description),
        "squash! add parser\n\nadded in editor"
    );

    // Interactive `--fixup` skips the editor completely even when TTY=true.
    write_work(&ord, "a.txt", b"v3\n");
    let fixup_args = SaveArgs {
        message: Default::default(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: Some(rev_a_hex),
        squash: None,
        no_rebase: false,
        verbose: false,
        patch: false,
        dry_run: false,
        paths: Vec::new(),
    };
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", "false");
        save_with_terminal_for_test(&fixup_args, &ctx, &key_store, true).unwrap();
    }
    let view_fix = load_view(&ord);
    let fix_rev = load_change(&ord, &view_fix.working_copy).parents[0].clone();
    assert_eq!(
        String::from_utf8_lossy(&load_change(&ord, &fix_rev).description),
        "fixup! add parser"
    );

    verify_ok(&ord);
}

#[cfg(unix)]
#[test]
fn rebase_interactive_autosquash_flag_pref_and_no_autosquash_override() {
    let ord = OrdHarness::shared_executable("rebase-i-autosquash-pref");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_rev = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let base_hex = rev_hex12(&base_rev);

    write_work(&ord, "a.txt", b"a1\n");
    save_repo(&ord, "add parser");
    let rev_a = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let rev_a_hex = rev_hex12(&rev_a);

    write_work(&ord, "b.txt", b"b1\n");
    save_repo(&ord, "add tests");
    let rev_b = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let rev_b_hex = rev_hex12(&rev_b);

    write_work(&ord, "a.txt", b"a2\n");
    ok(ord.run_in_process(["save", "--fixup", &rev_a_hex]));
    let rev_c = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let rev_c_hex = rev_hex12(&rev_c);

    write_work(&ord, "b.txt", b"b2\n");
    ok(ord.run_in_process(["save", "--squash", &rev_b_hex, "-m", "more cases"]));
    let rev_d = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let rev_d_hex = rev_hex12(&rev_d);

    write_work(&ord, "e.txt", b"e1\n");
    save_repo(&ord, "fixup! nonexistent");
    let rev_e = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let rev_e_hex = rev_hex12(&rev_e);

    // Editor script that captures the todo file and aborts (exit 1) so we can
    // inspect the generated todo template cleanly across all 3 modes without
    // mutating history yet.
    let helper_dir = TestDir::new("rebase-todo-capture");
    let capture_path = helper_dir.path().join("todo.txt");
    let capture_editor = helper_dir.path().join("capture-abort.sh");
    fs::write(
        &capture_editor,
        format!(
            "#!/bin/sh\ncp \"$1\" \"{}\"\nexit 1\n",
            capture_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&capture_editor, fs::Permissions::from_mode(0o755)).unwrap();

    let extract_todo_lines = |path: &std::path::Path| -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect()
    };

    let expected_autosquashed = vec![
        format!("pick {rev_a_hex} add parser"),
        format!("fixup {rev_c_hex} fixup! add parser"),
        format!("pick {rev_b_hex} add tests"),
        format!("squash {rev_d_hex} squash! add tests"),
        format!("pick {rev_e_hex} fixup! nonexistent"),
    ];
    let expected_chronological = vec![
        format!("pick {rev_a_hex} add parser"),
        format!("pick {rev_b_hex} add tests"),
        format!("pick {rev_c_hex} fixup! add parser"),
        format!("pick {rev_d_hex} squash! add tests"),
        format!("pick {rev_e_hex} fixup! nonexistent"),
    ];

    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", capture_editor.as_os_str());
        let cfg_home = helper_dir.path().join("cfg-home");
        fs::create_dir_all(&cfg_home).unwrap();
        env.set("ORD_CONFIG_HOME", cfg_home.as_os_str());

        // 1. Default (`rebase.auto_squash` = false): chronological picks.
        let _ = ord.run_in_process(["rebase", "-i", &base_hex]);
        assert_eq!(extract_todo_lines(&capture_path), expected_chronological);

        // 2. Explicit `--autosquash`: reordered with `fixup`/`squash` verbs.
        let _ = ord.run_in_process(["rebase", "-i", "--autosquash", &base_hex]);
        assert_eq!(extract_todo_lines(&capture_path), expected_autosquashed);

        // 3. `ord config set rebase.auto_squash true` enables autosquash by default.
        ok(ord.run_in_process(["config", "set", "rebase.auto_squash", "true"]));
        let pref_val = ok(ord.run_in_process(["config", "get", "rebase.auto_squash"]));
        assert_eq!(pref_val.trim(), "true");
        // Stored in `.ord/preferences`, never in `.ord/config`.
        let ord_config = fs::read_to_string(ord.work().join(".ord/config")).unwrap();
        assert!(!ord_config.contains("auto_squash"));
        let ord_prefs = fs::read_to_string(ord.work().join(".ord/preferences")).unwrap();
        assert!(ord_prefs.contains("rebase.auto_squash = true"));

        let _ = ord.run_in_process(["rebase", "-i", &base_hex]);
        assert_eq!(extract_todo_lines(&capture_path), expected_autosquashed);

        // 4. `--no-autosquash` overrides `rebase.auto_squash = true`.
        let _ = ord.run_in_process(["rebase", "-i", "--no-autosquash", &base_hex]);
        assert_eq!(extract_todo_lines(&capture_path), expected_chronological);

        // 5. Reject combining `--autosquash` and `--no-autosquash`.
        let both =
            ord.run_in_process(["rebase", "-i", "--autosquash", "--no-autosquash", &base_hex]);
        assert!(!both.status.success());
    }
}

#[test]
fn rebase_autosquash_non_interactive_fast_path_folds_atomically_and_handles_noop() {
    let ord = OrdHarness::shared_executable("rebase-autosquash-fast-path");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_rev = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let base_hex = rev_hex12(&base_rev);

    write_work(&ord, "a.txt", b"a1\n");
    save_repo(&ord, "add parser");
    let rev_a = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let rev_a_hex = rev_hex12(&rev_a);

    write_work(&ord, "b.txt", b"b1\n");
    save_repo(&ord, "add tests");
    let rev_b = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let rev_b_hex = rev_hex12(&rev_b);

    // Fixup targeting A (message should be discarded).
    write_work(&ord, "a.txt", b"a2\n");
    ok(ord.run_in_process(["save", "--fixup", &rev_a_hex, "-m", "discard this note"]));

    // Squash targeting B (header stripped, body concatenated below B's description).
    write_work(&ord, "b.txt", b"b2\n");
    ok(ord.run_in_process(["save", "--squash", &rev_b_hex, "-m", "cover edge case"]));

    // Unmatched fixup stays in place.
    write_work(&ord, "e.txt", b"e1\n");
    save_repo(&ord, "fixup! missing target");

    let mut env = EnvGuard::new();
    env.set("EDITOR", "false");
    env.remove("VISUAL");

    let ops_before = op_count(&ord);
    let out = ok(ord.run_in_process([
        "--non-interactive",
        "rebase",
        "--autosquash",
        &base_hex,
        "--json",
    ]));
    assert!(
        out.contains("\"schema\":\"pqvcs/rebase/v1\"") && out.contains("\"noop\":false"),
        "unexpected rebase JSON: {out}"
    );
    // Exactly one atomic REBASE op recorded.
    assert_eq!(op_count(&ord), ops_before + 1);

    let descs = linear_stack_descriptions(&ord, &base_rev);
    assert_eq!(
        descs,
        vec![
            "add parser".to_owned(),
            "add tests\n\ncover edge case".to_owned(),
            "fixup! missing target".to_owned(),
        ]
    );
    assert_eq!(read_work(&ord, "a.txt"), b"a2\n");
    assert_eq!(read_work(&ord, "b.txt"), b"b2\n");
    assert_eq!(read_work(&ord, "e.txt"), b"e1\n");

    // Re-running `--autosquash` when nothing reorders or folds emits a noop.
    let ops_after = op_count(&ord);
    let noop_out = ok(ord.run_in_process([
        "--non-interactive",
        "rebase",
        "--autosquash",
        &base_hex,
        "--json",
    ]));
    assert!(
        noop_out.contains("\"schema\":\"pqvcs/rebase/v1\"") && noop_out.contains("\"noop\":true"),
        "expected noop JSON: {noop_out}"
    );
    assert_eq!(op_count(&ord), ops_after);

    verify_ok(&ord);
}

#[test]
fn rebase_autosquash_non_interactive_supports_source_and_destination_flags() {
    let ord = OrdHarness::shared_executable("rebase-autosquash-src-dest");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_rev = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();

    write_work(&ord, "a.txt", b"v1\n");
    save_repo(&ord, "implement feature");
    let rev_a = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let rev_a_hex = rev_hex12(&rev_a);

    write_work(&ord, "a.txt", b"v2\n");
    ok(ord.run_in_process(["save", "--fixup", &rev_a_hex]));

    let mut env = EnvGuard::new();
    env.set("EDITOR", "false");
    env.remove("VISUAL");

    // Fold using `-s <REV>`.
    let out = ok(ord.run_in_process(["rebase", "--autosquash", "-s", &rev_a_hex, "--json"]));
    assert!(out.contains("\"noop\":false"), "unexpected output: {out}");
    assert_eq!(
        linear_stack_descriptions(&ord, &base_rev),
        vec!["implement feature".to_owned()]
    );
    assert_eq!(read_work(&ord, "a.txt"), b"v2\n");

    // Add another fixup and fold using `-d <DEST>`.
    let new_a = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    write_work(&ord, "a.txt", b"v3\n");
    ok(ord.run_in_process(["save", "--fixup", &rev_hex12(&new_a)]));

    let out_dest = ok(ord.run_in_process([
        "rebase",
        "--autosquash",
        "-d",
        &rev_hex12(&base_rev),
        "--json",
    ]));
    assert!(
        out_dest.contains("\"noop\":false"),
        "unexpected output: {out_dest}"
    );
    assert_eq!(
        linear_stack_descriptions(&ord, &base_rev),
        vec!["implement feature".to_owned()]
    );
    assert_eq!(read_work(&ord, "a.txt"), b"v3\n");

    verify_ok(&ord);
}

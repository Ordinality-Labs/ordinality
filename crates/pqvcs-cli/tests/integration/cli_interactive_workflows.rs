//! Integration tests for interactive rebase (`ord rebase -i`, `--exec`,
//! `--continue`, `--abort`), enhanced hunk selection (`ord restore -p`,
//! `ord stash push -p`, back-navigation, manual hunk editing, ANSI color),
//! and shell completions + `clap_mangen` man pages.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use pqvcs_cli::commands::restore::{restore_with_terminal_and_input_for_test, RestoreArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli_mutate::commands::stash::{
    stash_push_with_terminal_and_input_for_test, StashPushArgs,
};
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, stdout, write_work as write, OrdHarness,
};
#[cfg(unix)]
use pqvcs_cli_test_support::{read_work as read, stderr};

#[cfg(unix)]
fn write_executable_script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn ten_lines() -> String {
    (1..=10).map(|i| format!("line {i}\n")).collect()
}

#[cfg(unix)]
#[test]
fn interactive_rebase_reorder_reword_fixup_drop_and_undo() {
    let ord = OrdHarness::new("interactive-rebase-todo");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run(["save", "-m", "base"]));

    write(&ord, "a.txt", b"a-v1\n");
    ok(ord.run(["save", "-m", "commit A"]));

    write(&ord, "b.txt", b"b-v1\n");
    ok(ord.run(["save", "-m", "commit B"]));

    write(&ord, "b.txt", b"b-v2\n");
    ok(ord.run(["save", "-m", "commit B fixup"]));

    write(&ord, "dropme.txt", b"drop\n");
    ok(ord.run(["save", "-m", "commit DROP"]));

    // Editor script:
    // 1st call: rewrite todo list to reorder B before A, fixup "commit B fixup" into B,
    //           reword A, and drop "commit DROP".
    // 2nd call: supply the new message for reworded commit A.
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let counter_file = scratch.join("editor_count");
    let script = write_executable_script(
        &scratch,
        "rebase-editor.sh",
        &format!(
            r#"#!/bin/sh
set -eu
COUNTER="{}"
FILE="$1"
if [ ! -f "$COUNTER" ]; then
    echo 1 > "$COUNTER"
    LINE_A=$(grep "commit A" "$FILE" | head -n 1)
    LINE_B=$(grep "commit B$" "$FILE" | head -n 1)
    LINE_BF=$(grep "commit B fixup" "$FILE" | head -n 1)
    LINE_D=$(grep "commit DROP" "$FILE" | head -n 1)
    {{
        echo "$LINE_B"
        echo "$LINE_BF" | sed 's/^pick /fixup /'
        echo "$LINE_A" | sed 's/^pick /reword /'
        echo "$LINE_D" | sed 's/^pick /drop /'
    }} > "$FILE"
else
    echo "commit A reworded" > "$FILE"
fi
"#,
            counter_file.display()
        ),
    );

    let out = ord
        .command(["rebase", "-i", "-s", "@----", "-d", "@-----"])
        .env("EDITOR", &script)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "interactive rebase failed: stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );

    // Verify resulting files: dropme.txt is gone, b.txt has b-v2, a.txt has a-v1.
    assert!(!ord.work().join("dropme.txt").exists());
    assert_eq!(read(&ord, "b.txt"), b"b-v2\n");
    assert_eq!(read(&ord, "a.txt"), b"a-v1\n");

    // Verify commit log contains reworded message and not the dropped or fixup messages.
    let log_out = ok(ord.run(["log", "-n", "10"]));
    let log_text = stdout(&log_out);
    assert!(log_text.contains("commit A reworded"), "{log_text}");
    assert!(log_text.contains("commit B"), "{log_text}");
    assert!(!log_text.contains("commit DROP"), "{log_text}");
    assert!(!log_text.contains("commit B fixup"), "{log_text}");
    ok(ord.run(["verify"]));

    // `ord undo` reverses the entire interactive rebase cleanly.
    ok(ord.run(["undo"]));
    assert!(ord.work().join("dropme.txt").is_file());
    assert_eq!(read(&ord, "dropme.txt"), b"drop\n");
    let log_after_undo = stdout(&ok(ord.run(["log", "-n", "10"])));
    assert!(log_after_undo.contains("commit DROP"), "{log_after_undo}");
    ok(ord.run(["verify"]));
}

#[cfg(unix)]
#[test]
fn interactive_rebase_exec_pause_continue_and_abort() {
    let ord = OrdHarness::new("interactive-rebase-exec");
    init_repo(&ord);

    write(&ord, "check.txt", b"ok\n");
    ok(ord.run(["save", "-m", "base"]));

    write(&ord, "step1.txt", b"one\n");
    ok(ord.run(["save", "-m", "step 1"]));

    write(&ord, "step2.txt", b"two\n");
    ok(ord.run(["save", "-m", "step 2"]));

    // `--exec` fails when `gate.ok` does not exist -> pauses rebase.
    let paused = ord.run([
        "rebase",
        "-s",
        "@--",
        "-d",
        "@---",
        "--exec",
        "test -f gate.ok",
    ]);
    assert!(
        !paused.status.success(),
        "expected --exec to pause when gate.ok is missing"
    );

    // Abort restores repository cleanly and removes rebase state.
    ok(ord.run(["rebase", "--abort"]));
    ok(ord.run(["verify"]));
    assert_eq!(read(&ord, "step2.txt"), b"two\n");

    // Start again, pause on missing gate.ok, create gate.ok, and `--continue`.
    let paused2 = ord.run([
        "rebase",
        "-s",
        "@--",
        "-d",
        "@---",
        "--exec",
        "test -f gate.ok",
    ]);
    assert!(!paused2.status.success());

    // Satisfy the exec command and continue.
    fs::write(ord.work().join("gate.ok"), b"pass\n").unwrap();
    let cont = ok(ord.run(["rebase", "--continue"]));
    assert!(
        stdout(&cont).contains("rebased") || stdout(&cont).contains("rebase"),
        "stdout={}",
        stdout(&cont)
    );
    ok(ord.run(["verify"]));
}

#[test]
fn interactive_rebase_exec_preserves_double_quoted_paths_with_spaces() {
    let ord = OrdHarness::new("interactive-rebase-exec-quoted");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run(["save", "-m", "base"]));

    write(&ord, "step1.txt", b"one\n");
    ok(ord.run(["save", "-m", "step 1"]));

    let spaced_dir = ord.work().join("dir with spaces");
    fs::create_dir_all(&spaced_dir).unwrap();
    let marker = spaced_dir.join("exec marker.txt");
    let exec_cmd = format!(r#"echo "quoted value" > "{}""#, marker.display());

    ok(ord.run(["rebase", "-s", "@-", "-d", "@--", "--exec", &exec_cmd]));
    let contents = fs::read_to_string(&marker).unwrap();
    assert!(
        contents.contains("quoted value"),
        "expected quoted output in spaced path, got: {contents:?}"
    );
    ok(ord.run(["verify"]));
}

#[test]
fn restore_patch_and_stash_patch_with_back_navigation() {
    let ord = OrdHarness::new("restore-and-stash-patch");
    init_repo(&ord);

    let base = ten_lines();
    write(&ord, "multi.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    // Modify line 1 and line 10 (two separate hunks).
    let edited = base
        .replacen("line 1\n", "ONE\n", 1)
        .replacen("line 10\n", "TEN\n", 1);
    write(&ord, "multi.txt", edited.as_bytes());

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();

    // `ord restore -p`: skip hunk 1 (`n`), go back (`k`), accept hunk 1 (`y`), skip hunk 2 (`n`).
    let restore_args = RestoreArgs {
        from: None,
        patch: true,
        force: false,
        dry_run: false,
        paths: vec![PathBuf::from("multi.txt")],
    };
    let mut restore_in = Cursor::new(b"n\nk\ny\nn\n".to_vec());
    restore_with_terminal_and_input_for_test(&restore_args, &ctx, true, &mut restore_in).unwrap();

    let after_restore = fs::read_to_string(ord.work().join("multi.txt")).unwrap();
    assert!(
        after_restore.contains("line 1\n"),
        "hunk 1 should be restored:\n{after_restore}"
    );
    assert!(
        after_restore.contains("TEN\n"),
        "hunk 2 should remain edited:\n{after_restore}"
    );

    // Re-apply both edits and test `ord stash push -p` with `g 1` jump navigation.
    write(&ord, "multi.txt", edited.as_bytes());
    let stash_args = StashPushArgs {
        name: Some("partial-hunk".to_owned()),
        message: Some("only hunk 1".to_owned()),
        patch: true,
        force: false,
        dry_run: false,
        paths: vec![PathBuf::from("multi.txt")],
    };
    let mut stash_in = Cursor::new(b"n\ng 1\ny\nn\n".to_vec());
    stash_push_with_terminal_and_input_for_test(&stash_args, &ctx, true, &mut stash_in).unwrap();

    // Hunk 1 was stashed (and reverted in working copy); hunk 2 stays dirty.
    let after_stash = fs::read_to_string(ord.work().join("multi.txt")).unwrap();
    assert!(after_stash.contains("line 1\n"), "{after_stash}");
    assert!(after_stash.contains("TEN\n"), "{after_stash}");

    // `ord stash show partial-hunk` shows only hunk 1.
    let show_text = stdout(&ok(ord.run(["stash", "show", "partial-hunk"])));
    assert!(show_text.contains("+ONE"), "{show_text}");
    assert!(!show_text.contains("+TEN"), "{show_text}");

    // `ord stash pop partial-hunk` merges hunk 1 back alongside dirty hunk 2.
    ok(ord.run(["stash", "pop", "partial-hunk"]));
    let after_pop = fs::read_to_string(ord.work().join("multi.txt")).unwrap();
    assert_eq!(after_pop, edited);
    ok(ord.run(["verify"]));
}

#[test]
fn completions_command_name_dynamic_protocol_and_man_pages() {
    let ord = OrdHarness::new("completions-and-manpages");
    init_repo(&ord);
    write(&ord, "a.txt", b"v1\n");
    ok(ord.run(["save", "-m", "initial"]));
    ok(ord.run(["branch", "create", "feature-alpha"]));
    write(&ord, "a.txt", b"v2\n");
    ok(ord.run(["stash", "push", "--name", "wip-alpha", "-m", "wip"]));

    // 1. Static completions with explicit --command-name.
    let comp_ord = stdout(&ok(ord.run([
        "completions",
        "bash",
        "--command-name",
        "ord",
    ])));
    assert!(comp_ord.contains("ord"), "{comp_ord}");
    let comp_full = stdout(&ok(ord.run([
        "completions",
        "bash",
        "--command-name",
        "ordinality",
    ])));
    assert!(comp_full.contains("ordinality"), "{comp_full}");

    // 2. Dynamic completion registration script (`--dynamic`).
    let dyn_script = stdout(&ok(ord.run([
        "completions",
        "bash",
        "--dynamic",
        "--command-name",
        "ord",
    ])));
    assert!(
        dyn_script.contains("COMPLETE=\"bash\"") || dyn_script.contains("COMPLETE=bash"),
        "{dyn_script}"
    );

    // 3. Dynamic completion invocation for branches (`ord switch <TAB>`).
    let branch_comp = ord
        .command(["--", "ord", "switch", "feat"])
        .env("COMPLETE", "bash")
        .env("_CLAP_COMPLETE_INDEX", "2")
        .env("_CLAP_COMPLETE_COMP_TYPE", "9")
        .output()
        .unwrap();
    assert!(branch_comp.status.success());
    let branch_out = String::from_utf8_lossy(&branch_comp.stdout);
    assert!(
        branch_out.contains("feature-alpha"),
        "expected dynamic branch completion 'feature-alpha', got: {branch_out:?}"
    );

    // 4. Dynamic completion invocation for stashes (`ord stash show <TAB>`).
    let stash_comp = ord
        .command(["--", "ord", "stash", "show", "wip"])
        .env("COMPLETE", "bash")
        .env("_CLAP_COMPLETE_INDEX", "3")
        .env("_CLAP_COMPLETE_COMP_TYPE", "9")
        .output()
        .unwrap();
    assert!(stash_comp.status.success());
    let stash_out = String::from_utf8_lossy(&stash_comp.stdout);
    assert!(
        stash_out.contains("wip-alpha"),
        "expected dynamic stash completion 'wip-alpha', got: {stash_out:?}"
    );

    // 5. Man-page generation (`--man-dir`) for both `ord` and `ordinality`.
    let man_dir = ord.work().parent().unwrap().join("man1");
    ok(ord.run([
        "completions",
        "--man-dir",
        man_dir.to_str().unwrap(),
        "--command-name",
        "ord",
    ]));
    assert!(man_dir.join("ord.1").is_file());
    assert!(man_dir.join("ord-rebase.1").is_file());
    assert!(man_dir.join("ord-sparse.1").is_file());
    assert!(man_dir.join("ord-stash.1").is_file());
    let ord_man = fs::read_to_string(man_dir.join("ord.1")).unwrap();
    assert!(ord_man.contains(".TH ORD 1"), "{ord_man}");

    ok(ord.run([
        "completions",
        "--man-dir",
        man_dir.to_str().unwrap(),
        "--command-name",
        "ordinality",
    ]));
    assert!(man_dir.join("ordinality.1").is_file());
    assert!(man_dir.join("ordinality-rebase.1").is_file());
    let full_man = fs::read_to_string(man_dir.join("ordinality.1")).unwrap();
    assert!(full_man.contains(".TH ORDINALITY 1"), "{full_man}");
}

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
    let ord = OrdHarness::shared("interactive-rebase-todo");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "a.txt", b"a-v1\n");
    ok(ord.run_in_process(["save", "-m", "commit A"]));

    write(&ord, "b.txt", b"b-v1\n");
    ok(ord.run_in_process(["save", "-m", "commit B"]));

    write(&ord, "b.txt", b"b-v2\n");
    ok(ord.run_in_process(["save", "-m", "commit B fixup"]));

    write(&ord, "dropme.txt", b"drop\n");
    ok(ord.run_in_process(["save", "-m", "commit DROP"]));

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

    let out = ord.run_in_process_with_env(
        &ord.work(),
        ["rebase", "-i", "-s", "@----", "-d", "@-----"],
        &[("EDITOR", Some(script.as_os_str()))],
    );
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
    let log_out = ok(ord.run_in_process(["log", "-n", "10"]));
    let log_text = stdout(&log_out);
    assert!(log_text.contains("commit A reworded"), "{log_text}");
    assert!(log_text.contains("commit B"), "{log_text}");
    assert!(!log_text.contains("commit DROP"), "{log_text}");
    assert!(!log_text.contains("commit B fixup"), "{log_text}");
    ok(ord.run_in_process(["verify"]));

    // `ord undo` reverses the entire interactive rebase cleanly.
    ok(ord.run_in_process(["undo"]));
    assert!(ord.work().join("dropme.txt").is_file());
    assert_eq!(read(&ord, "dropme.txt"), b"drop\n");
    let log_after_undo = stdout(&ok(ord.run_in_process(["log", "-n", "10"])));
    assert!(log_after_undo.contains("commit DROP"), "{log_after_undo}");
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn interactive_rebase_exec_pause_continue_and_abort() {
    let ord = OrdHarness::shared("interactive-rebase-exec");
    init_repo(&ord);

    write(&ord, "check.txt", b"ok\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "step1.txt", b"one\n");
    ok(ord.run_in_process(["save", "-m", "step 1"]));

    write(&ord, "step2.txt", b"two\n");
    ok(ord.run_in_process(["save", "-m", "step 2"]));

    // `--exec` fails when `gate.ok` does not exist -> pauses rebase.
    let paused = ord.run_in_process([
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
    ok(ord.run_in_process(["rebase", "--abort"]));
    ok(ord.run_in_process(["verify"]));
    assert_eq!(read(&ord, "step2.txt"), b"two\n");

    // Start again, pause on missing gate.ok, create gate.ok, and `--continue`.
    let paused2 = ord.run_in_process([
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
    let cont = ok(ord.run_in_process(["rebase", "--continue"]));
    assert!(
        stdout(&cont).contains("rebased") || stdout(&cont).contains("rebase"),
        "stdout={}",
        stdout(&cont)
    );
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn interactive_rebase_batched_non_interactive_with_mixed_transitions() {
    let ord = OrdHarness::shared("interactive-rebase-batched-mixed");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "f1.txt", b"1\n");
    ok(ord.run_in_process(["save", "-m", "commit 1"]));

    write(&ord, "f1.txt", b"1-fixed\n");
    ok(ord.run_in_process(["save", "-m", "commit 1 fixup"]));

    write(&ord, "drop.txt", b"gone\n");
    ok(ord.run_in_process(["save", "-m", "commit 2 drop"]));

    write(&ord, "f3.txt", b"3\n");
    ok(ord.run_in_process(["save", "-m", "commit 3"]));

    write(&ord, "f4.txt", b"4\n");
    ok(ord.run_in_process(["save", "-m", "commit 4"]));

    write(&ord, "f5.txt", b"5\n");
    ok(ord.run_in_process(["save", "-m", "commit 5"]));

    write(&ord, "f6.txt", b"6\n");
    ok(ord.run_in_process(["save", "-m", "commit 6"]));

    write(&ord, "f6.txt", b"6-fixed\n");
    ok(ord.run_in_process(["save", "-m", "commit 7 fixup"]));

    // Editor script:
    // 1st call: emit batched (pick, fixup, drop), then interactive transitions
    //           (reword, squash, exec, edit), then a second batch (pick, fixup).
    // 2nd call: reword message for commit 3.
    // 3rd call: squash message combining commit 3 and commit 4.
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let counter_file = scratch.join("mixed_editor_count");
    let script = write_executable_script(
        &scratch,
        "mixed-rebase-editor.sh",
        &format!(
            r#"#!/bin/sh
set -eu
COUNTER="{}"
FILE="$1"
COUNT=0
if [ -f "$COUNTER" ]; then
    COUNT=$(cat "$COUNTER")
fi
COUNT=$((COUNT + 1))
echo "$COUNT" > "$COUNTER"
if [ "$COUNT" -eq 1 ]; then
    L1=$(grep "commit 1$" "$FILE" | head -n 1)
    L1F=$(grep "commit 1 fixup$" "$FILE" | head -n 1)
    L2D=$(grep "commit 2 drop$" "$FILE" | head -n 1)
    L3=$(grep "commit 3$" "$FILE" | head -n 1)
    L4=$(grep "commit 4$" "$FILE" | head -n 1)
    L5=$(grep "commit 5$" "$FILE" | head -n 1)
    L6=$(grep "commit 6$" "$FILE" | head -n 1)
    L7F=$(grep "commit 7 fixup$" "$FILE" | head -n 1)
    {{
        echo "$L1"
        echo "$L1F" | sed 's/^pick /fixup /'
        echo "$L2D" | sed 's/^pick /drop /'
        echo "$L3" | sed 's/^pick /reword /'
        echo "$L4" | sed 's/^pick /squash /'
        echo "$L5" | sed 's/^pick /edit /'
        echo "$L6"
        echo "$L7F" | sed 's/^pick /fixup /'
        echo "exec test -f f1.txt && test -f f3.txt && test -f f4.txt && test -f f5.txt && test -f f6.txt && test ! -f drop.txt"
    }} > "$FILE"
elif [ "$COUNT" -eq 2 ]; then
    echo "commit 3 reworded" > "$FILE"
else
    echo "commit 3+4 squashed" > "$FILE"
fi
"#,
            counter_file.display()
        ),
    );

    let paused = ord.run_in_process_with_env(
        &ord.work(),
        ["rebase", "-i", "-s", "@--------", "-d", "@---------"],
        &[("EDITOR", Some(script.as_os_str()))],
    );
    assert!(
        paused.status.success(),
        "expected pause at edit step: stdout={} stderr={}",
        stdout(&paused),
        stderr(&paused)
    );
    assert!(
        stdout(&paused).contains("stopped at") && stdout(&paused).contains("for editing"),
        "stdout={}",
        stdout(&paused)
    );
    assert_eq!(read(&ord, "f1.txt"), b"1-fixed\n");
    assert!(!ord.work().join("drop.txt").exists());
    assert_eq!(read(&ord, "f5.txt"), b"5\n");

    // Amend working copy during edit pause, then continue through the second batch.
    write(&ord, "f5.txt", b"5-edited\n");
    let cont = ok(ord.run_in_process(["rebase", "--continue"]));
    assert!(
        stdout(&cont).contains("rebased"),
        "stdout={}",
        stdout(&cont)
    );

    assert_eq!(read(&ord, "f1.txt"), b"1-fixed\n");
    assert!(!ord.work().join("drop.txt").exists());
    assert_eq!(read(&ord, "f3.txt"), b"3\n");
    assert_eq!(read(&ord, "f4.txt"), b"4\n");
    assert_eq!(read(&ord, "f5.txt"), b"5-edited\n");
    assert_eq!(read(&ord, "f6.txt"), b"6-fixed\n");

    let log_text = stdout(&ok(ord.run_in_process(["log", "-n", "12"])));
    assert!(log_text.contains("commit 1"), "{log_text}");
    assert!(log_text.contains("commit 3+4 squashed"), "{log_text}");
    assert!(log_text.contains("commit 5"), "{log_text}");
    assert!(log_text.contains("commit 6"), "{log_text}");
    assert!(!log_text.contains("commit 1 fixup"), "{log_text}");
    assert!(!log_text.contains("commit 2 drop"), "{log_text}");
    assert!(!log_text.contains("commit 7 fixup"), "{log_text}");
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn interactive_rebase_batched_conflict_pause_continue_and_abort() {
    let ord = OrdHarness::shared("interactive-rebase-batched-conflict");
    init_repo(&ord);

    write(&ord, "shared.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "shared.txt", b"version-1\n");
    ok(ord.run_in_process(["save", "-m", "c1"]));

    write(&ord, "shared.txt", b"version-2\n");
    ok(ord.run_in_process(["save", "-m", "c2-conflict"]));

    write(&ord, "ok.txt", b"ok\n");
    ok(ord.run_in_process(["save", "-m", "c3-ok"]));

    write(&ord, "after.txt", b"after\n");
    ok(ord.run_in_process(["save", "-m", "c4-after"]));

    // Reorder todo to `pick c3-ok`, `pick c2-conflict`, `pick c4-after` onto `base`:
    // `c3-ok` succeeds in the batch, then `c2-conflict` conflicts in the same batch.
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let script = write_executable_script(
        &scratch,
        "conflict-rebase-editor.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
L2=$(grep "c2-conflict$" "$FILE" | head -n 1)
L3=$(grep "c3-ok$" "$FILE" | head -n 1)
L4=$(grep "c4-after$" "$FILE" | head -n 1)
{
    echo "$L3"
    echo "$L2"
    echo "$L4"
    echo "exec true"
} > "$FILE"
"#,
    );

    // 1. Trigger mid-batch conflict, then `--abort`.
    let paused_abort = ord.run_in_process_with_env(
        &ord.work(),
        ["rebase", "-i", "-s", "@----", "-d", "@-----"],
        &[("EDITOR", Some(script.as_os_str()))],
    );
    assert!(
        !paused_abort.status.success(),
        "expected conflict pause during batched pick"
    );
    assert!(
        stderr(&paused_abort).contains("conflict while rebasing"),
        "stderr={}",
        stderr(&paused_abort)
    );
    assert_eq!(read(&ord, "ok.txt"), b"ok\n");

    ok(ord.run_in_process(["rebase", "--abort"]));
    assert_eq!(read(&ord, "shared.txt"), b"version-2\n");
    assert_eq!(read(&ord, "ok.txt"), b"ok\n");
    assert_eq!(read(&ord, "after.txt"), b"after\n");
    ok(ord.run_in_process(["verify"]));

    // 2. Trigger mid-batch fixup conflict, then `--abort`.
    let fixup_script = write_executable_script(
        &scratch,
        "fixup-conflict-rebase-editor.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
L2=$(grep "c2-conflict$" "$FILE" | head -n 1)
L3=$(grep "c3-ok$" "$FILE" | head -n 1)
L4=$(grep "c4-after$" "$FILE" | head -n 1)
{
    echo "$L3"
    echo "$L2" | sed 's/^pick /fixup /'
    echo "$L4"
    echo "exec true"
} > "$FILE"
"#,
    );
    let paused_fixup = ord.run_in_process_with_env(
        &ord.work(),
        ["rebase", "-i", "-s", "@----", "-d", "@-----"],
        &[("EDITOR", Some(fixup_script.as_os_str()))],
    );
    assert!(
        !paused_fixup.status.success(),
        "expected conflict pause during batched fixup"
    );
    assert!(
        stderr(&paused_fixup).contains("conflict while squashing into"),
        "stderr={}",
        stderr(&paused_fixup)
    );
    ok(ord.run_in_process(["rebase", "--abort"]));
    ok(ord.run_in_process(["verify"]));

    // 3. Trigger mid-batch pick conflict again, resolve, and `--continue`.
    let paused_cont = ord.run_in_process_with_env(
        &ord.work(),
        ["rebase", "-i", "-s", "@----", "-d", "@-----"],
        &[("EDITOR", Some(script.as_os_str()))],
    );
    assert!(!paused_cont.status.success());
    assert!(
        stderr(&paused_cont).contains("conflict while rebasing"),
        "stderr={}",
        stderr(&paused_cont)
    );

    write(&ord, "shared.txt", b"resolved\n");
    let cont = ok(ord.run_in_process(["rebase", "--continue"]));
    assert!(
        stdout(&cont).contains("rebased"),
        "stdout={}",
        stdout(&cont)
    );

    assert_eq!(read(&ord, "shared.txt"), b"resolved\n");
    assert_eq!(read(&ord, "ok.txt"), b"ok\n");
    assert_eq!(read(&ord, "after.txt"), b"after\n");
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn interactive_rebase_fixup_without_prior_commit_errors_cleanly() {
    let ord = OrdHarness::shared("interactive-rebase-fixup-no-prior");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "a.txt", b"a\n");
    ok(ord.run_in_process(["save", "-m", "commit A"]));

    write(&ord, "b.txt", b"b\n");
    ok(ord.run_in_process(["save", "-m", "commit B"]));

    let scratch = ord.work().parent().unwrap().to_path_buf();
    let script = write_executable_script(
        &scratch,
        "bad-fixup-editor.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
LA=$(grep "commit A$" "$FILE" | head -n 1)
LB=$(grep "commit B$" "$FILE" | head -n 1)
{
    echo "$LA" | sed 's/^pick /drop /'
    echo "$LB" | sed 's/^pick /fixup /'
} > "$FILE"
"#,
    );

    let failed = ord.run_in_process_with_env(
        &ord.work(),
        ["rebase", "-i", "-s", "@--", "-d", "@---"],
        &[("EDITOR", Some(script.as_os_str()))],
    );
    assert!(
        !failed.status.success(),
        "expected fixup without prior commit to fail"
    );
    assert!(
        stderr(&failed)
            .contains("cannot squash or fixup without a previous commit in the todo list"),
        "stderr={}",
        stderr(&failed)
    );
    assert!(!ord.work().join(".ord/rebase-state").exists());
    assert_eq!(read(&ord, "a.txt"), b"a\n");
    assert_eq!(read(&ord, "b.txt"), b"b\n");
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn interactive_rebase_exec_preserves_double_quoted_paths_with_spaces() {
    let ord = OrdHarness::shared("interactive-rebase-exec-quoted");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "step1.txt", b"one\n");
    ok(ord.run_in_process(["save", "-m", "step 1"]));

    let spaced_dir = ord.work().join("dir with spaces");
    fs::create_dir_all(&spaced_dir).unwrap();
    let marker = spaced_dir.join("exec marker.txt");
    let exec_cmd = format!(r#"echo "quoted value" > "{}""#, marker.display());

    ok(ord.run_in_process(["rebase", "-s", "@-", "-d", "@--", "--exec", &exec_cmd]));
    let contents = fs::read_to_string(&marker).unwrap();
    assert!(
        contents.contains("quoted value"),
        "expected quoted output in spaced path, got: {contents:?}"
    );
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn restore_patch_and_stash_patch_with_back_navigation() {
    let ord = OrdHarness::shared("restore-and-stash-patch");
    init_repo(&ord);

    let base = ten_lines();
    write(&ord, "multi.txt", base.as_bytes());
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Modify line 1 and line 10 (two separate hunks).
    let edited = base
        .replacen("line 1\n", "ONE\n", 1)
        .replacen("line 10\n", "TEN\n", 1);
    write(&ord, "multi.txt", edited.as_bytes());

    let temp_home = pqvcs_cli_test_support::TestDir::new("restore-and-stash-home");
    let mut env = pqvcs_cli::test_env::EnvGuard::new();
    env.set("HOME", temp_home.path());
    env.set("LOCALAPPDATA", temp_home.path());
    env.remove("XDG_DATA_HOME");
    env.remove("ORD_KEY_DIR");
    env.remove("PQVCS_KEY_DIR");

    let ctx = ord.run_context();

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
    let show_text = stdout(&ok(ord.run_in_process(["stash", "show", "partial-hunk"])));
    assert!(show_text.contains("+ONE"), "{show_text}");
    assert!(!show_text.contains("+TEN"), "{show_text}");

    // `ord stash pop partial-hunk` merges hunk 1 back alongside dirty hunk 2.
    ok(ord.run_in_process(["stash", "pop", "partial-hunk"]));
    let after_pop = fs::read_to_string(ord.work().join("multi.txt")).unwrap();
    assert_eq!(after_pop, edited);
    ok(ord.run_in_process(["verify"]));
    assert!(
        !temp_home.path().join(".local/share/pqvcs").exists()
            && !temp_home.path().join("pqvcs").exists(),
        "in-process interactive workflow must not write keys under the platform default key dir"
    );
}

#[test]
fn unisolated_in_process_run_context_cannot_write_device_keys_to_home() {
    let ord = OrdHarness::shared("unisolated-context-guardrail");
    init_repo(&ord);

    let temp_home = pqvcs_cli_test_support::TestDir::new("unisolated-context-home");
    let mut env = pqvcs_cli::test_env::EnvGuard::new();
    env.set("HOME", temp_home.path());
    env.set("LOCALAPPDATA", temp_home.path());
    env.remove("XDG_DATA_HOME");
    env.remove("ORD_KEY_DIR");
    env.remove("PQVCS_KEY_DIR");

    let unisolated_ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let err = unisolated_ctx
        .key_store()
        .expect_err("unisolated RunContext must fail fast instead of using $HOME / %LOCALAPPDATA%");
    assert!(
        err.to_string()
            .contains("platform default device key directory"),
        "{err}"
    );
    assert!(
        !temp_home.path().join(".local/share/pqvcs").exists()
            && !temp_home.path().join("pqvcs").exists(),
        "guardrail must prevent creating the platform default key dir"
    );
}

#[test]
fn completions_command_name_dynamic_protocol_and_man_pages() {
    let ord = OrdHarness::shared("completions-and-manpages");
    init_repo(&ord);
    write(&ord, "a.txt", b"v1\n");
    ok(ord.run_in_process(["save", "-m", "initial"]));
    ok(ord.run_in_process(["branch", "create", "feature-alpha"]));
    write(&ord, "a.txt", b"v2\n");
    ok(ord.run_in_process(["stash", "push", "--name", "wip-alpha", "-m", "wip"]));

    // 1. Static completions with explicit --command-name.
    let comp_ord = stdout(&ok(ord.run_in_process([
        "completions",
        "bash",
        "--command-name",
        "ord",
    ])));
    assert!(comp_ord.contains("ord"), "{comp_ord}");
    let comp_full = stdout(&ok(ord.run_in_process([
        "completions",
        "bash",
        "--command-name",
        "ordinality",
    ])));
    assert!(comp_full.contains("ordinality"), "{comp_full}");

    // 2. Dynamic completion registration script (`--dynamic`).
    let dyn_script = stdout(&ok(ord.run_in_process([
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
    ok(ord.run_in_process([
        "completions",
        "--man-dir",
        man_dir.to_str().unwrap(),
        "--command-name",
        "ord",
    ]));
    assert!(man_dir.join("ord.1").is_file());
    assert!(man_dir.join("ord-git.1").is_file());
    assert!(man_dir.join("ord-rebase.1").is_file());
    assert!(!man_dir.join("ord-sparse.1").exists());
    assert!(man_dir.join("ord-stash.1").is_file());
    assert!(man_dir.join("ord-git-push.1").is_file());
    assert!(man_dir.join("ord-proof-create.1").is_file());
    assert!(!man_dir.join("ord-help.1").exists());
    assert!(!man_dir.join("ord-git-help.1").exists());
    let ord_man = fs::read_to_string(man_dir.join("ord.1")).unwrap();
    assert!(ord_man.contains(".TH ORD 1"), "{ord_man}");
    let ord_git_man = fs::read_to_string(man_dir.join("ord-git.1")).unwrap();
    assert!(ord_git_man.contains("sparse"), "{ord_git_man}");
    let git_push_man = fs::read_to_string(man_dir.join("ord-git-push.1")).unwrap();
    assert!(
        git_push_man.contains(".TH ORD-GIT-PUSH 1"),
        "{git_push_man}"
    );
    assert!(git_push_man.contains("ord git push"), "{git_push_man}");

    ok(ord.run_in_process([
        "completions",
        "--man-dir",
        man_dir.to_str().unwrap(),
        "--command-name",
        "ordinality",
    ]));
    assert!(man_dir.join("ordinality.1").is_file());
    assert!(man_dir.join("ordinality-rebase.1").is_file());
    assert!(man_dir.join("ordinality-git-push.1").is_file());
    assert!(man_dir.join("ordinality-proof-create.1").is_file());
    let full_man = fs::read_to_string(man_dir.join("ordinality.1")).unwrap();
    assert!(full_man.contains(".TH ORDINALITY 1"), "{full_man}");
}

#[cfg(unix)]
#[test]
fn interactive_rebase_unified_base_exec_edit_guard_and_status() {
    let ord = OrdHarness::shared("interactive-rebase-unified-status");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "step1.txt", b"one\n");
    ok(ord.run_in_process(["save", "-m", "step 1"]));

    write(&ord, "step2.txt", b"two\n");
    ok(ord.run_in_process(["save", "-m", "step 2"]));

    let scratch = ord.work().parent().unwrap().to_path_buf();
    let noop_editor = write_executable_script(&scratch, "noop-editor.sh", "#!/bin/sh\nexit 0\n");

    // 1. `ord rebase -i <BASE> --exec "true"` works without `-d/--destination`.
    let out = ord
        .command(["rebase", "-i", "@---", "--exec", "true"])
        .env("EDITOR", &noop_editor)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rebase -i <BASE> --exec failed: stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(read(&ord, "step2.txt"), b"two\n");
    ok(ord.run_in_process(["verify"]));

    // 2. `ord rebase -i <BASE>` supports `edit` and `exec` verbs in the todo list.
    let edit_and_exec_editor = write_executable_script(
        &scratch,
        "edit-exec-editor.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
LINE_1=$(grep "step 1" "$FILE" | head -n 1 | sed 's/^pick /edit /')
LINE_2=$(grep "step 2" "$FILE" | head -n 1)
{
    echo "$LINE_1"
    echo "exec test -f step1.txt"
    echo "$LINE_2"
} > "$FILE"
"#,
    );
    let paused = ord
        .command(["rebase", "-i", "@---"])
        .env("EDITOR", &edit_and_exec_editor)
        .output()
        .unwrap();
    assert!(
        paused.status.success(),
        "expected edit pause to succeed cleanly: stdout={} stderr={}",
        stdout(&paused),
        stderr(&paused)
    );
    assert!(ord.work().join(".ord/rebase-state").is_file());

    // 3. Starting another rebase while paused fails BEFORE invoking $EDITOR.
    let sentinel = scratch.join("editor_was_invoked");
    let sentinel_editor = write_executable_script(
        &scratch,
        "sentinel-editor.sh",
        &format!("#!/bin/sh\necho invoked > \"{}\"\n", sentinel.display()),
    );
    let refused_interactive = ord
        .command(["rebase", "-i", "@---"])
        .env("EDITOR", &sentinel_editor)
        .output()
        .unwrap();
    assert!(!refused_interactive.status.success());
    assert!(
        !sentinel.exists(),
        "refuse_rebase_in_progress must fire before launching $EDITOR"
    );
    let refused_dry_run = ord.run_in_process(["rebase", "--dry-run", "-d", "@---"]);
    assert!(!refused_dry_run.status.success());

    // 4. `ord status`, `ord status --no-snapshot`, and `ord status --json` report paused rebase.
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let no_snap_out = stdout(&ok(ord.run_in_process(["status", "--no-snapshot"])));
    assert!(no_snap_out.contains("rebase: paused"), "{no_snap_out}");
    assert!(
        no_snap_out.contains("ord rebase --continue") && no_snap_out.contains("ord rebase --abort"),
        "{no_snap_out}"
    );
    let oplog_after = fs::read(ord.work().join(".ord/oplog")).unwrap();
    assert_eq!(
        oplog_before, oplog_after,
        "ord status --no-snapshot must not mutate .ord/oplog"
    );

    let status_out = stdout(&ok(ord.run_in_process(["status"])));
    assert!(status_out.contains("rebase: paused"), "{status_out}");

    let status_json = stdout(&ok(ord.run_in_process([
        "status",
        "--no-snapshot",
        "--json",
    ])));
    assert!(
        status_json.contains("\"rebase\":{\"state\":\"paused\""),
        "{status_json}"
    );
    assert!(status_json.contains("\"current_head\":"), "{status_json}");
    assert!(status_json.contains("\"original_view\":"), "{status_json}");
    assert!(
        status_json.contains("\"remaining_steps\":2"),
        "{status_json}"
    );
    assert!(
        status_json.contains("\"continue_command\":\"ord rebase --continue\""),
        "{status_json}"
    );
    assert!(
        status_json.contains("\"abort_command\":\"ord rebase --abort\""),
        "{status_json}"
    );

    // 5. Continue finishes the edit + exec + pick plan cleanly.
    ok(ord.run_in_process(["rebase", "--continue"]));
    assert!(!ord.work().join(".ord/rebase-state").exists());
    assert_eq!(read(&ord, "step2.txt"), b"two\n");

    let done_json = stdout(&ok(ord.run_in_process([
        "status",
        "--no-snapshot",
        "--json",
    ])));
    assert!(
        done_json.contains("\"rebase\":null"),
        "expected rebase to be null after completion, got: {done_json}"
    );
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn interactive_rebase_exec_failure_diagnostic_has_separate_hint_and_no_escaped_newlines() {
    let ord = OrdHarness::shared("interactive-rebase-exec-diag");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "step1.txt", b"one\n");
    ok(ord.run_in_process(["save", "-m", "step 1"]));

    let scratch = ord.work().parent().unwrap().to_path_buf();
    let noop_editor = write_executable_script(&scratch, "noop-editor.sh", "#!/bin/sh\nexit 0\n");

    let failed = ord
        .command(["rebase", "-i", "@--", "--exec", "false"])
        .env("EDITOR", &noop_editor)
        .output()
        .unwrap();
    assert!(!failed.status.success());

    let err = stderr(&failed);
    assert!(
        err.contains("ord: exec command failed"),
        "expected single-line ord: summary, got:\n{err}"
    );
    assert!(
        err.contains("hint:")
            && err.contains("ord rebase --continue")
            && err.contains("ord rebase --abort"),
        "expected separate hint: line with continue/abort, got:\n{err}"
    );
    assert!(
        !err.contains("\\x0a"),
        "diagnostic must not contain escaped newline \\x0a:\n{err}"
    );

    ok(ord.run(["rebase", "--abort"]));
    ok(ord.run(["verify"]));
}

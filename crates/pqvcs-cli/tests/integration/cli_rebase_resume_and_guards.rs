//! Integration tests for hardened interactive rebase resume, `pqvcs/rebase/v1`
//! JSON output across pause/abort/completion, and centralized active-rebase
//! guards.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::PathBuf;

use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, read_work as read, stderr, stdout,
    write_work as write, OrdHarness,
};
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};

const JSON_OPTS: ParseOptions = ParseOptions {
    max_depth: 16,
    duplicate_keys: DuplicateKeyPolicy::Overwrite,
    surrogates: SurrogatePolicy::Reject,
    leading_zeros: LeadingZeroPolicy::Allow,
    numbers: NumberMode::I64Only,
};

fn write_executable_script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn parse_rebase_json(raw: &str) -> JsonValue {
    let parsed =
        parse_with_options(raw, JSON_OPTS).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{raw}"));
    let obj = parsed.as_object().expect("top-level JSON object");
    assert_eq!(
        obj.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "expected ok=true in:\n{raw}"
    );
    assert_eq!(
        obj.get("command").and_then(JsonValue::as_str),
        Some("rebase"),
        "expected command=rebase in:\n{raw}"
    );
    let data = obj.get("data").expect("missing data field");
    assert_eq!(
        data.as_object()
            .and_then(|d| d.get("schema"))
            .and_then(JsonValue::as_str),
        Some("pqvcs/rebase/v1"),
        "expected schema=pqvcs/rebase/v1 in:\n{raw}"
    );
    data.clone()
}

#[test]
fn continue_blocks_unresolved_conflicts_and_resumes_after_resolve() {
    let ord = OrdHarness::shared("rebase-continue-conflict-guard");
    init_repo(&ord);

    write(&ord, "shared.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "shared.txt", b"from-a\n");
    ok(ord.run_in_process(["save", "-m", "commit A"]));

    write(&ord, "shared.txt", b"from-b\n");
    ok(ord.run_in_process(["save", "-m", "commit B"]));

    write(&ord, "after.txt", b"after\n");
    ok(ord.run_in_process(["save", "-m", "commit C"]));

    let scratch = ord.work().parent().unwrap().to_path_buf();
    // Drop commit A so picking commit B onto base conflicts on shared.txt,
    // and append `exec true` to force the stateful interactive rebase engine.
    let editor = write_executable_script(
        &scratch,
        "conflict-plan.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
LINE_A=$(grep "commit A" "$FILE" | head -n 1 | sed 's/^pick /drop /')
LINE_B=$(grep "commit B" "$FILE" | head -n 1)
LINE_C=$(grep "commit C" "$FILE" | head -n 1)
{
    echo "$LINE_A"
    echo "$LINE_B"
    echo "$LINE_C"
    echo "exec true"
} > "$FILE"
"#,
    );

    let paused = ord
        .command(["rebase", "-i", "@----"])
        .env("EDITOR", &editor)
        .output()
        .unwrap();
    assert!(
        !paused.status.success(),
        "expected rebase -i to pause with conflict: stdout={} stderr={}",
        stdout(&paused),
        stderr(&paused)
    );
    let state_path = ord.work().join(".ord/rebase-state");
    assert!(state_path.is_file(), "expected .ord/rebase-state on disk");
    let state_before = fs::read(&state_path).unwrap();

    // Continuing without resolving conflicts must fail and preserve rebase-state.
    let blocked = ord.run_in_process(["rebase", "--continue"]);
    assert!(
        !blocked.status.success(),
        "continue must fail while conflicts remain: stdout={} stderr={}",
        stdout(&blocked),
        stderr(&blocked)
    );
    let err = stderr(&blocked);
    assert!(
        err.contains("unresolved conflicts"),
        "expected unresolved conflicts diagnostic, got:\n{err}"
    );
    assert_eq!(
        fs::read(&state_path).unwrap(),
        state_before,
        ".ord/rebase-state must remain intact when --continue is blocked"
    );

    // Resolve the conflict via `ord resolve`, which must succeed while paused.
    ok(ord.run_in_process(["resolve", "--take", "before", "shared.txt"]));

    // Now `--continue --json` must succeed and finish the rebase cleanly.
    let done = ok(ord.run_in_process(["rebase", "--continue", "--json"]));
    let data = parse_rebase_json(&stdout(&done));
    let obj = data.as_object().unwrap();
    assert_eq!(
        obj.get("conflicts")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len),
        Some(0),
        "expected empty conflicts array after resolution: {}",
        stdout(&done)
    );
    assert!(!state_path.exists(), ".ord/rebase-state should be removed");
    assert_eq!(read(&ord, "shared.txt"), b"from-b\n");
    assert_eq!(read(&ord, "after.txt"), b"after\n");
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn continue_preserves_describe_updates_with_and_without_file_edits() {
    let ord = OrdHarness::shared("rebase-continue-describe");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "one.txt", b"one\n");
    ok(ord.run_in_process(["save", "-m", "original one"]));

    write(&ord, "two.txt", b"two\n");
    ok(ord.run_in_process(["save", "-m", "original two"]));

    let scratch = ord.work().parent().unwrap().to_path_buf();
    let editor = write_executable_script(
        &scratch,
        "edit-both.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
LINE_1=$(grep "original one" "$FILE" | head -n 1 | sed 's/^pick /edit /')
LINE_2=$(grep "original two" "$FILE" | head -n 1 | sed 's/^pick /edit /')
{
    echo "$LINE_1"
    echo "$LINE_2"
} > "$FILE"
"#,
    );

    let first_pause = ord
        .command(["rebase", "-i", "@---"])
        .env("EDITOR", &editor)
        .output()
        .unwrap();
    assert!(
        first_pause.status.success(),
        "first edit pause failed: stdout={} stderr={}",
        stdout(&first_pause),
        stderr(&first_pause)
    );

    // Pause 1: update description ONLY (no file edits).
    ok(ord.run_in_process(["describe", "-m", "updated one only"]));
    ok(ord.run_in_process(["rebase", "--continue"]));
    assert!(
        ord.work().join(".ord/rebase-state").is_file(),
        "should still be paused at second edit step"
    );

    // Pause 2: update both file contents and description.
    write(&ord, "two.txt", b"two-edited\n");
    ok(ord.run_in_process(["describe", "-m", "updated two with edit"]));
    ok(ord.run_in_process(["rebase", "--continue"]));
    assert!(!ord.work().join(".ord/rebase-state").exists());

    let log_out = stdout(&ok(ord.run_in_process(["log"])));
    assert!(
        log_out.contains("updated one only"),
        "expected first described message in log:\n{log_out}"
    );
    assert!(
        log_out.contains("updated two with edit"),
        "expected second described message in log:\n{log_out}"
    );
    assert_eq!(read(&ord, "two.txt"), b"two-edited\n");
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn interactive_rebase_json_covers_edit_pause_abort_and_completion_conflicts() {
    let ord = OrdHarness::shared("rebase-interactive-json");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "step1.txt", b"one\n");
    ok(ord.run_in_process(["save", "-m", "step 1"]));

    write(&ord, "step2.txt", b"two\n");
    ok(ord.run_in_process(["save", "-m", "step 2"]));

    let scratch = ord.work().parent().unwrap().to_path_buf();
    let edit_editor = write_executable_script(
        &scratch,
        "edit-step1.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
LINE_1=$(grep "step 1" "$FILE" | head -n 1 | sed 's/^pick /edit /')
LINE_2=$(grep "step 2" "$FILE" | head -n 1)
{
    echo "$LINE_1"
    echo "$LINE_2"
} > "$FILE"
"#,
    );

    // 1. Edit pause emits valid pqvcs/rebase/v1 JSON.
    let paused = ord
        .command(["rebase", "-i", "@---", "--json"])
        .env("EDITOR", &edit_editor)
        .output()
        .unwrap();
    assert!(
        paused.status.success(),
        "edit pause --json failed: stdout={} stderr={}",
        stdout(&paused),
        stderr(&paused)
    );
    let pause_data = parse_rebase_json(&stdout(&paused));
    let pause_obj = pause_data.as_object().unwrap();
    assert_eq!(
        pause_obj.get("paused").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        pause_obj.get("state").and_then(JsonValue::as_str),
        Some("paused")
    );
    assert!(pause_obj.get("op_id").and_then(JsonValue::as_str).is_some());
    assert!(pause_obj
        .get("working_copy")
        .and_then(JsonValue::as_str)
        .is_some());
    assert_eq!(
        pause_obj.get("remaining_steps").and_then(JsonValue::as_i64),
        Some(1)
    );

    // 2. Abort emits valid pqvcs/rebase/v1 JSON.
    let aborted = ok(ord.run_in_process(["rebase", "--abort", "--json"]));
    let abort_data = parse_rebase_json(&stdout(&aborted));
    let abort_obj = abort_data.as_object().unwrap();
    assert_eq!(
        abort_obj.get("aborted").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        abort_obj.get("state").and_then(JsonValue::as_str),
        Some("aborted")
    );
    assert!(abort_obj.get("op_id").and_then(JsonValue::as_str).is_some());
    assert!(abort_obj
        .get("working_copy")
        .and_then(JsonValue::as_str)
        .is_some());
    assert_eq!(
        abort_obj
            .get("conflicts")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len),
        Some(0)
    );
    assert!(!ord.work().join(".ord/rebase-state").exists());

    // 3. Edit pause followed by --continue --json emits valid pqvcs/rebase/v1 completion JSON.
    let paused2 = ord
        .command(["rebase", "-i", "@---", "--json"])
        .env("EDITOR", &edit_editor)
        .output()
        .unwrap();
    assert!(
        paused2.status.success(),
        "second edit pause --json failed: stdout={} stderr={}",
        stdout(&paused2),
        stderr(&paused2)
    );
    let done = ok(ord.run_in_process(["rebase", "--continue", "--json"]));
    let done_data = parse_rebase_json(&stdout(&done));
    let done_obj = done_data.as_object().unwrap();
    assert_eq!(
        done_obj.get("dry_run").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        done_obj.get("noop").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert!(done_obj.get("op_id").and_then(JsonValue::as_str).is_some());
    assert!(done_obj
        .get("working_copy")
        .and_then(JsonValue::as_str)
        .is_some());
    assert_eq!(
        done_obj
            .get("conflicts")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len),
        Some(0)
    );
    assert!(!ord.work().join(".ord/rebase-state").exists());
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn active_rebase_guards_block_mutating_commands_and_allow_pause_safe_commands() {
    let ord = OrdHarness::shared("rebase-active-guards");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    write(&ord, "ignored.log", b"tracked-ignored\n");
    ok(ord.run_in_process(["save", "-m", "base"]));
    ok(ord.run_in_process(["branch", "create", "other"]));

    write(&ord, "step1.txt", b"one\n");
    write(&ord, ".gitignore", b"ignored.log\n");
    ok(ord.run_in_process(["save", "-m", "step 1"]));

    write(&ord, "step2.txt", b"two\n");
    ok(ord.run_in_process(["save", "-m", "step 2"]));

    let scratch = ord.work().parent().unwrap().to_path_buf();
    let edit_editor = write_executable_script(
        &scratch,
        "edit-guard.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
LINE_1=$(grep "step 1" "$FILE" | head -n 1 | sed 's/^pick /edit /')
LINE_2=$(grep "step 2" "$FILE" | head -n 1)
{
    echo "$LINE_1"
    echo "$LINE_2"
} > "$FILE"
"#,
    );

    let paused = ord
        .command(["rebase", "-i", "@---"])
        .env("EDITOR", &edit_editor)
        .output()
        .unwrap();
    assert!(
        paused.status.success(),
        "edit pause failed: stdout={} stderr={}",
        stdout(&paused),
        stderr(&paused)
    );
    let state_path = ord.work().join(".ord/rebase-state");
    let state_before = fs::read(&state_path).unwrap();

    // 1. `ord switch` must fail with active-rebase error and leave state untouched.
    let sw = ord.run_in_process(["switch", "other"]);
    assert!(
        !sw.status.success(),
        "ord switch must be refused during active rebase: stdout={} stderr={}",
        stdout(&sw),
        stderr(&sw)
    );
    assert!(
        stderr(&sw).contains("interactive rebase is already in progress"),
        "unexpected switch stderr:\n{}",
        stderr(&sw)
    );
    assert_eq!(fs::read(&state_path).unwrap(), state_before);
    assert_eq!(read(&ord, "step1.txt"), b"one\n");

    // 2. `ord bisect start` must fail with active-rebase error and not create bisect-state.
    let bs = ord.run_in_process(["bisect", "start", "--bad", "@", "--good", "@-"]);
    assert!(
        !bs.status.success(),
        "ord bisect start must be refused during active rebase: stdout={} stderr={}",
        stdout(&bs),
        stderr(&bs)
    );
    assert!(
        stderr(&bs).contains("interactive rebase is already in progress"),
        "unexpected bisect stderr:\n{}",
        stderr(&bs)
    );
    assert!(!ord.work().join(".ord/bisect-state.json").exists());
    assert_eq!(fs::read(&state_path).unwrap(), state_before);

    // 3. Read-only inspection commands must succeed.
    ok(ord.run_in_process(["status"]));
    ok(ord.run_in_process(["status", "--no-snapshot"]));
    ok(ord.run_in_process(["diff"]));
    ok(ord.run_in_process(["log"]));
    ok(ord.run_in_process(["show"]));

    // 4. Pause-compatible editing commands must succeed.
    ok(ord.run_in_process(["describe", "-m", "step 1 paused describe"]));

    write(&ord, "base.txt", b"dirty-temp\n");
    ok(ord.run_in_process(["restore", "base.txt"]));
    assert_eq!(read(&ord, "base.txt"), b"base\n");

    write(&ord, "extra.txt", b"extra\n");
    ok(ord.run_in_process(["file", "track", "extra.txt"]));

    ok(ord.run_in_process(["file", "untrack", "ignored.log"]));

    // Abort and verify repo integrity.
    ok(ord.run_in_process(["rebase", "--abort"]));
    assert!(!state_path.exists());
    ok(ord.run_in_process(["verify"]));
}

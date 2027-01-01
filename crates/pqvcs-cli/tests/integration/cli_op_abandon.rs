//! End-to-end CLI integration tests for checkpointed `ord op abandon`,
//! `ord verify` over compacted logs, `ord gc` reachability + `--prune-ops-before`,
//! colocated Git bridge preservation, and safety guards.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::record::op_type;

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: std::process::Output, context: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&out),
        stderr(&out),
    );
    stdout(&out)
}

fn inspect_ops(ord: &OrdHarness) -> Vec<pqvcs_cli::ops::IndexedOp> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().to_vec()
}

fn short_op_id(op: &pqvcs_cli::ops::IndexedOp) -> String {
    hex::encode(op.op_id.digest())[..12].to_owned()
}

fn write_and_save(ord: &OrdHarness, name: &str, content: &[u8], msg: &str) {
    fs::write(ord.work().join(name), content).unwrap();
    ok(ord.run_in_process(["save", "-m", msg]), msg);
}

fn extract_json_u64(json: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\":");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in json: {json}"))
        + needle.len();
    let rest = json[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end]
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("failed to parse u64 for {key} in {json}: {e}"))
}

#[test]
fn op_abandon_dry_run_and_keep_compact_oplog_invalidate_cache_and_verify() {
    let ord = OrdHarness::shared("op-abandon-keep-verify");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    write_and_save(&ord, "a.txt", b"v1\n", "save 1");
    write_and_save(&ord, "b.txt", b"v2\n", "save 2");
    write_and_save(&ord, "c.txt", b"v3\n", "save 3");

    let ops_before = inspect_ops(&ord);
    assert!(ops_before.len() >= 4, "expected at least 4 ops");
    assert_eq!(ops_before[0].op_type, op_type::INIT);
    let oplog_path = ord.work().join(".ord").join("oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Dry-run must not modify .ord/oplog and must report exact prune count.
    let dry_json = ok(
        ord.run_in_process(["op", "abandon", "--keep", "2", "--dry-run", "--json"]),
        "op abandon --dry-run",
    );
    assert!(dry_json.contains("\"command\":\"op abandon\""));
    assert!(dry_json.contains("\"dry_run\":true"));
    let expected_pruned = u64::try_from(ops_before.len() - 2).unwrap();
    assert_eq!(extract_json_u64(&dry_json, "ops_pruned"), expected_pruned);
    assert_eq!(extract_json_u64(&dry_json, "ops_kept"), 2);
    assert_eq!(
        fs::read(&oplog_path).unwrap(),
        oplog_before,
        "dry-run must leave .ord/oplog untouched"
    );

    // Real compaction replaces prefix with a signed CHECKPOINT at position 0.
    let live_json = ok(
        ord.run_in_process(["op", "abandon", "--keep", "2", "--json"]),
        "op abandon --keep 2",
    );
    assert!(live_json.contains("\"dry_run\":false"));
    assert_eq!(extract_json_u64(&live_json, "ops_pruned"), expected_pruned);
    assert_eq!(extract_json_u64(&live_json, "ops_kept"), 2);

    let ops_after = inspect_ops(&ord);
    assert_eq!(ops_after.len(), 3, "checkpoint + 2 surviving ops");
    assert_eq!(ops_after[0].op_type, op_type::CHECKPOINT);
    assert_eq!(ops_after[1].op_id, ops_before[ops_before.len() - 2].op_id);
    assert_eq!(ops_after[2].op_id, ops_before[ops_before.len() - 1].op_id);

    // `ord op log`, `ord verify`, and `ord doctor` all succeed on the compacted log.
    let op_log = ok(ord.run_in_process(["op", "log"]), "op log");
    assert!(
        op_log.contains("checkpoint"),
        "op log should show checkpoint: {op_log}"
    );
    ok(ord.run_in_process(["verify"]), "verify after op abandon");
    ok(ord.run_in_process(["doctor"]), "doctor after op abandon");

    // Subsequent saves and repeated compaction keep verifying cleanly.
    write_and_save(&ord, "d.txt", b"v4\n", "save 4");
    ok(
        ord.run_in_process(["verify"]),
        "verify after post-checkpoint save",
    );

    let ops_mid = inspect_ops(&ord);
    let target_range = format!("..{}", short_op_id(&ops_mid[ops_mid.len() - 1]));
    ok(
        ord.run_in_process(["op", "abandon", &target_range]),
        "second op abandon by range",
    );
    let ops_final = inspect_ops(&ord);
    assert_eq!(ops_final.len(), 2, "checkpoint + 1 surviving op");
    assert_eq!(ops_final[0].op_type, op_type::CHECKPOINT);
    ok(
        ord.run_in_process(["verify"]),
        "verify after second compaction",
    );
}

#[test]
fn op_abandon_then_gc_reclaims_abandoned_revision_objects() {
    let ord = OrdHarness::shared("op-abandon-gc-reclaim");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    // Save a revision with unique payload, then abandon it.
    let unique_payload = vec![b'Z'; 32 * 1024];
    write_and_save(&ord, "secret.bin", &unique_payload, "save big file");
    ok(
        ord.run_in_process(["abandon", "@-"]),
        "abandon big file revision",
    );
    write_and_save(&ord, "keep.txt", b"kept\n", "save kept file");

    // Compact oplog so the abandoned revision's old View is no longer in .ord/oplog.
    ok(
        ord.run_in_process(["op", "abandon", "--keep", "1"]),
        "op abandon --keep 1",
    );
    ok(ord.run_in_process(["verify"]), "verify before gc");

    let gc_json = ok(ord.run_in_process(["gc", "--json"]), "gc after op abandon");
    assert!(
        extract_json_u64(&gc_json, "unreachable_removed") > 0,
        "gc should reclaim unreachable objects after op abandon: {gc_json}"
    );
    ok(ord.run_in_process(["verify"]), "verify after gc");
}

#[test]
fn gc_prune_ops_before_compacts_oplog_and_reclaims_objects() {
    let ord = OrdHarness::shared("gc-prune-ops-before");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    write_and_save(&ord, "temp.txt", b"discarded content\n", "save temp");
    ok(ord.run_in_process(["abandon", "@-"]), "abandon temp");
    write_and_save(&ord, "final.txt", b"kept content\n", "save final");

    let ops_before = inspect_ops(&ord);
    assert!(ops_before.len() >= 4);

    // Dry-run previews ops_pruned without modifying .ord/oplog.
    let dry_json = ok(
        ord.run_in_process([
            "gc",
            "--prune-ops-before",
            "2099-01-01",
            "--dry-run",
            "--json",
        ]),
        "gc --prune-ops-before --dry-run",
    );
    assert!(
        extract_json_u64(&dry_json, "ops_pruned") > 0,
        "expected ops_pruned > 0 in dry-run: {dry_json}"
    );
    assert_eq!(inspect_ops(&ord).len(), ops_before.len());

    // Live run compacts oplog and reclaims unreachable objects.
    let live_json = ok(
        ord.run_in_process(["gc", "--prune-ops-before", "2099-01-01", "--json"]),
        "gc --prune-ops-before",
    );
    assert!(
        extract_json_u64(&live_json, "ops_pruned") > 0,
        "expected ops_pruned > 0: {live_json}"
    );
    assert!(
        extract_json_u64(&live_json, "unreachable_removed") > 0,
        "expected unreachable_removed > 0: {live_json}"
    );
    let ops_after = inspect_ops(&ord);
    assert_eq!(ops_after[0].op_type, op_type::CHECKPOINT);
    ok(
        ord.run_in_process(["verify"]),
        "verify after gc --prune-ops-before",
    );
}

#[test]
fn op_abandon_preserves_colocated_git_bridge_mapping_and_verifies() {
    let ord = OrdHarness::shared("op-abandon-git-bridge");
    ok(ord.run_in_process(["init"]), "init colocated");
    write_and_save(&ord, "file1.txt", b"one\n", "first commit");
    ok(ord.run_in_process(["git", "sync"]), "git sync 1");
    write_and_save(&ord, "file2.txt", b"two\n", "second commit");
    ok(ord.run_in_process(["git", "sync"]), "git sync 2");

    let mapping_before = ok(ord.run_in_process(["git", "mapping"]), "git mapping before");
    assert!(!mapping_before.trim().is_empty());

    ok(
        ord.run_in_process(["op", "abandon", "--keep", "1"]),
        "op abandon colocated",
    );
    assert_eq!(inspect_ops(&ord)[0].op_type, op_type::CHECKPOINT);
    ok(
        ord.run_in_process(["verify"]),
        "verify colocated after op abandon",
    );

    let mapping_after = ok(ord.run_in_process(["git", "mapping"]), "git mapping after");
    assert!(
        !mapping_after.trim().is_empty(),
        "git mapping should remain populated from checkpoint"
    );

    // Subsequent save + git sync + gc + verify must all succeed.
    write_and_save(&ord, "file3.txt", b"three\n", "third commit");
    ok(
        ord.run_in_process(["git", "sync"]),
        "git sync after checkpoint",
    );
    ok(ord.run_in_process(["gc"]), "gc colocated after checkpoint");
    ok(ord.run_in_process(["verify"]), "verify colocated after gc");
}

#[test]
fn op_abandon_blocks_active_stash_and_refuses_agent_environment() {
    let ord = OrdHarness::shared("op-abandon-guards");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    write_and_save(&ord, "base.txt", b"base\n", "base save");
    fs::write(ord.work().join("base.txt"), b"stashed edit\n").unwrap();
    ok(
        ord.run_in_process(["stash", "push", "-m", "wip"]),
        "stash push",
    );
    write_and_save(&ord, "other.txt", b"other\n", "other save");

    // Abandoning past the active stash push must be refused without --force.
    let blocked = ord.run_in_process(["op", "abandon", "--keep", "1"]);
    assert_ne!(
        blocked.status.code(),
        Some(0),
        "op abandon should refuse to prune active stash without --force"
    );
    let err_text = stderr(&blocked);
    assert!(
        err_text.contains("stash"),
        "error should mention active stash: {err_text}"
    );

    // Inside an agent environment, op abandon (and --force) must be refused.
    let agent_out = ord.run_in_process_with_env(
        &ord.work(),
        ["op", "abandon", "--keep", "1", "--force", "--json"],
        &[(
            "ORD_AGENT_RUN",
            Some(std::ffi::OsStr::new("0123456789abcdef0123456789abcdef")),
        )],
    );
    assert_ne!(agent_out.status.code(), Some(0));
    let combined = format!("{}{}", stdout(&agent_out), stderr(&agent_out));
    assert!(
        combined.contains("agent_op_abandon") || combined.contains("device key"),
        "agent env should refuse op abandon: {combined}"
    );

    // Outside agent env, --force overrides the stash guard and preserves active stash in checkpoint.
    ok(
        ord.run_in_process(["op", "abandon", "--keep", "1", "--force"]),
        "op abandon --force",
    );
    ok(
        ord.run_in_process(["verify"]),
        "verify after forced op abandon with stash",
    );
    ok(
        ord.run_in_process(["gc"]),
        "gc preserves active stash objects",
    );
    ok(
        ord.run_in_process(["verify"]),
        "verify after gc with checkpointed stash",
    );

    // Dropping the checkpointed stash must still verify cleanly!
    ok(
        ord.run_in_process(["stash", "drop"]),
        "stash drop after checkpoint",
    );
    ok(
        ord.run_in_process(["verify"]),
        "verify after dropping checkpointed stash",
    );
    let _ = Path::new(".");
}

#[test]
fn op_abandon_clap_enforces_required_mutually_exclusive_selector() {
    let ord = OrdHarness::shared("op-abandon-selector-clap");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    // Missing selector fails in clap with a required-argument usage error.
    let missing = ord.run_in_process(["op", "abandon"]);
    assert_ne!(missing.status.code(), Some(0));
    let missing_err = stderr(&missing);
    assert!(
        missing_err.contains("required arguments were not provided")
            || missing_err.contains("<RANGE|--before <DATE>|--keep <COUNT>>"),
        "expected clap required selector error, got: {missing_err}"
    );

    // Multiple selectors fail in clap with a conflict error.
    let conflict = ord.run_in_process(["op", "abandon", "--before", "30d", "--keep", "10"]);
    assert_ne!(conflict.status.code(), Some(0));
    let conflict_err = stderr(&conflict);
    assert!(
        conflict_err.contains("cannot be used with"),
        "expected clap mutual-exclusion error, got: {conflict_err}"
    );

    // `--help` documents selector requirements and mutual exclusion directly from clap.
    let help = ok(
        ord.run_in_process(["op", "abandon", "--help"]),
        "op abandon --help",
    );
    assert!(
        help.contains("<RANGE|--before <DATE>|--keep <COUNT>>"),
        "expected selector group in help usage, got:\n{help}"
    );
}

#[test]
fn op_abandon_dry_run_surfaces_structured_blockers_in_text_and_json() {
    let ord = OrdHarness::shared("op-abandon-dry-run-blockers");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    write_and_save(&ord, "base.txt", b"base\n", "base save");
    fs::write(ord.work().join("base.txt"), b"stashed edit\n").unwrap();
    ok(
        ord.run_in_process(["stash", "push", "-m", "wip"]),
        "stash push",
    );
    write_and_save(&ord, "other.txt", b"other\n", "other save");
    // Leave an unsaved working-copy edit to trigger a blocking orphan as well.
    fs::write(ord.work().join("unsaved.txt"), b"uncommitted\n").unwrap();

    let oplog_path = ord.work().join(".ord").join("oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Text dry-run lists blockers and recovery steps with selector-bearing hints.
    let dry_text = ok(
        ord.run_in_process(["op", "abandon", "--keep", "1", "--dry-run"]),
        "op abandon --dry-run text",
    );
    assert!(
        dry_text.contains("dry-run:"),
        "expected dry-run header: {dry_text}"
    );
    assert!(
        dry_text.contains("[active stash]"),
        "expected active stash blocker in dry-run text: {dry_text}"
    );
    assert!(
        dry_text.contains("ord stash pop") && dry_text.contains("ord stash drop"),
        "expected stash recovery command in dry-run text: {dry_text}"
    );
    assert!(
        dry_text.contains("[unsaved files]"),
        "expected unsaved files orphan blocker in dry-run text: {dry_text}"
    );
    assert!(
        dry_text.contains("ord op abandon <RANGE>"),
        "expected selector placeholder in dry-run text hint: {dry_text}"
    );

    // JSON dry-run preserves `guard_blocked` and emits structured blocker arrays.
    let dry_json = ok(
        ord.run_in_process(["op", "abandon", "--keep", "1", "--dry-run", "--json"]),
        "op abandon --dry-run json",
    );
    assert!(
        dry_json.contains("\"guard_blocked\":true"),
        "expected guard_blocked:true in json: {dry_json}"
    );
    assert!(
        dry_json.contains("\"blocking_agent_runs\":["),
        "expected blocking_agent_runs array in json: {dry_json}"
    );
    assert!(
        dry_json.contains("\"blocking_stashes\":[{\"class\":\"active_stash\""),
        "expected structured blocking_stashes in json: {dry_json}"
    );
    assert!(
        dry_json.contains("\"recovery_command\":\"ord stash drop\""),
        "expected stash recovery_command in json: {dry_json}"
    );
    assert!(
        dry_json.contains("\"blocking_orphans\":[")
            && dry_json.contains("\"class\":\"unsaved_files\""),
        "expected structured blocking_orphans in json: {dry_json}"
    );

    // Dry-run must remain strictly read-only and leave .ord/oplog untouched.
    assert_eq!(
        fs::read(&oplog_path).unwrap(),
        oplog_before,
        "dry-run with blockers must not mutate .ord/oplog"
    );
}

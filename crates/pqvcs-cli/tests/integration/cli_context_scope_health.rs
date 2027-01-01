//! Integration tests for `ord context` path scoping, run health (`dead_runs`
//! and `recent_runs`), budget trimming order, and sibling workspace staleness.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};

use pqvcs_cli::ops::record;
use pqvcs_cli_engine::commands::run_meta::{write_run_metadata, RunMetadata};
use pqvcs_cli_test_support::{
    agent_signer, current_view, init_repo, stderr, stdout, with_write_repo, OrdHarness,
};
use pqvcs_kernel::record::op_type;

use super::cli_context::{JsonParser, JsonVal};

fn create_active_file(ord: &OrdHarness, run: &[u8; 16], lock: bool) -> File {
    let dir = ord.work().join(".ord/runs").join(hex::encode(run));
    fs::create_dir_all(&dir).unwrap();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("active"))
        .unwrap();
    if lock {
        file.try_lock().unwrap();
    }
    file
}

#[test]
fn context_path_scope_filters_status_and_diffstat_and_preserves_sections() {
    let ord = OrdHarness::shared("context-path-scope");
    init_repo(&ord);

    let scoped_dir = ord.work().join("scoped");
    let unrelated_dir = ord.work().join("unrelated");
    fs::create_dir_all(&scoped_dir).unwrap();
    fs::create_dir_all(&unrelated_dir).unwrap();

    fs::write(
        scoped_dir.join("keep.rs"),
        b"pub fn keep() -> usize { 1 }\n",
    )
    .unwrap();
    let save = ord.run_in_process(["save", "-m", "initial scoped file"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Modify one scoped file and create 140 unrelated dirty files that would
    // otherwise exhaust a tight budget and evict branches, log, and workspaces.
    fs::write(
        scoped_dir.join("keep.rs"),
        b"pub fn keep() -> usize { 2 }\npub fn extra() {}\n",
    )
    .unwrap();
    for i in 0..140usize {
        fs::write(
            unrelated_dir.join(format!("noise_{i:03}_file.rs")),
            format!("pub fn noise_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    let out = ord.run_in_process([
        "context",
        "--json",
        "--max-bytes",
        "4096",
        "--path",
        "scoped",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let raw = stdout(&out);
    assert!(
        raw.len() <= 4096,
        "expected <= 4096 bytes, got {}",
        raw.len()
    );
    let parsed = JsonParser::parse(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}): {raw}"));
    let data = parsed.get("data").expect("data");

    // Lower-priority sections must remain intact inside the 4 KiB budget.
    for sec in ["branches", "log", "workspaces"] {
        assert!(
            data.get(sec).is_some(),
            "expected `{sec}` section to be preserved under --path scope: {raw}"
        );
    }

    let status = data.get("status").expect("status");
    assert_eq!(
        status
            .get("summary")
            .and_then(|s| s.get("changes_count"))
            .and_then(JsonVal::as_i64),
        Some(1),
        "expected only 1 scoped status change: {raw}"
    );
    let changes = status
        .get("changes")
        .and_then(JsonVal::as_arr)
        .expect("status.changes");
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].get("path").and_then(JsonVal::as_str),
        Some("scoped/keep.rs")
    );

    let diffstat = data.get("diffstat").expect("diffstat");
    assert_eq!(
        diffstat
            .get("summary")
            .and_then(|s| s.get("files_changed"))
            .and_then(JsonVal::as_i64),
        Some(1)
    );
    let files = diffstat
        .get("files")
        .and_then(JsonVal::as_arr)
        .expect("diffstat.files");
    assert_eq!(files.len(), 1);
    assert_eq!(
        files[0].get("path").and_then(JsonVal::as_str),
        Some("scoped/keep.rs")
    );

    // Human renderer surfaces active path filters.
    let human = ord.run_in_process(["context", "--path", "scoped"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let human_text = stdout(&human);
    assert!(
        human_text.contains("paths: scoped"),
        "expected active path filter in human output:\n{human_text}"
    );
}

#[test]
fn context_agent_reports_dead_runs_and_bounded_recent_runs_newest_first() {
    let ord = OrdHarness::shared("context-run-health");
    init_repo(&ord);

    let dead_run = [0xaa; 16];
    let active_run = [0xbb; 16];

    with_write_repo(&ord, |repo, idx, device| {
        // Create 12 ended/closed runs (more than the default cap of 10).
        for i in 0u8..12 {
            let mut run = [0u8; 16];
            run[0] = i.saturating_add(1);
            run[15] = 0xee;
            let signer = agent_signer(repo, device, run, b"local:bot", true);
            let v = current_view(repo, idx);
            let start = record(repo, idx, &signer, op_type::RUN_START, &v, &[], None).unwrap();
            let v = current_view(repo, idx);
            if i % 2 == 0 {
                record(repo, idx, &signer, op_type::RUN_END, &v, &[], None).unwrap();
            } else {
                record(
                    repo,
                    idx,
                    device,
                    op_type::RUN_CLOSED,
                    &v,
                    &[],
                    Some(&start),
                )
                .unwrap();
            }
            let meta = RunMetadata {
                description: Some(format!("task-{i}")),
                exit_code: Some(if i == 11 { 124 } else { i32::from(i) }),
                timed_out: i == 11,
                workspace_name: Some("default".to_owned()),
                ..RunMetadata::default()
            };
            write_run_metadata(repo, &run, &meta).unwrap();
        }

        // Dead run: open in oplog, active lock NOT held.
        let dead_signer = agent_signer(repo, device, dead_run, b"local:crashed", true);
        let v = current_view(repo, idx);
        record(repo, idx, &dead_signer, op_type::RUN_START, &v, &[], None).unwrap();
        write_run_metadata(
            repo,
            &dead_run,
            &RunMetadata {
                description: Some("crashed run".to_owned()),
                workspace_name: Some("ws-dead".to_owned()),
                ..RunMetadata::default()
            },
        )
        .unwrap();
        drop(create_active_file(&ord, &dead_run, false));

        // Live active run: open in oplog, active lock held below (must NOT appear in dead_runs).
        let active_signer = agent_signer(repo, device, active_run, b"local:live", true);
        let v = current_view(repo, idx);
        record(repo, idx, &active_signer, op_type::RUN_START, &v, &[], None).unwrap();
    });

    let _live_lock = create_active_file(&ord, &active_run, true);

    let out = ord.run_in_process(["context", "--json", "--section", "agent"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let raw = stdout(&out);
    let parsed = JsonParser::parse(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}): {raw}"));
    let agent = parsed
        .get("data")
        .and_then(|d| d.get("agent"))
        .expect("agent section");

    let dead_runs = agent
        .get("dead_runs")
        .and_then(JsonVal::as_arr)
        .expect("agent.dead_runs");
    assert_eq!(dead_runs.len(), 1, "expected exactly 1 dead run: {raw}");
    let dead_hex = hex::encode(dead_run);
    let dead_prefix = &dead_hex[..8];
    assert_eq!(
        dead_runs[0].get("run_id_prefix").and_then(JsonVal::as_str),
        Some(dead_prefix)
    );
    assert_eq!(
        dead_runs[0].get("workspace").and_then(JsonVal::as_str),
        Some("ws-dead")
    );
    assert_eq!(
        dead_runs[0].get("recovery").and_then(JsonVal::as_str),
        Some(format!("ord agent close {dead_prefix}").as_str())
    );

    let recent_runs = agent
        .get("recent_runs")
        .and_then(JsonVal::as_arr)
        .expect("agent.recent_runs");
    assert_eq!(
        recent_runs.len(),
        10,
        "expected recent_runs bounded to default cap 10: {raw}"
    );
    // Newest first: task-11 (closed, exit_code=124, timed_out=true), then task-10 (ended, exit_code=10, timed_out=false).
    assert_eq!(
        recent_runs[0].get("description").and_then(JsonVal::as_str),
        Some("task-11")
    );
    assert_eq!(
        recent_runs[0].get("status").and_then(JsonVal::as_str),
        Some("closed")
    );
    assert_eq!(
        recent_runs[0].get("exit_code").and_then(JsonVal::as_i64),
        Some(124)
    );
    assert_eq!(
        recent_runs[0].get("timed_out").and_then(JsonVal::as_bool),
        Some(true)
    );
    assert_eq!(
        recent_runs[1].get("description").and_then(JsonVal::as_str),
        Some("task-10")
    );
    assert_eq!(
        recent_runs[1].get("status").and_then(JsonVal::as_str),
        Some("ended")
    );
    assert_eq!(
        recent_runs[1].get("exit_code").and_then(JsonVal::as_i64),
        Some(10)
    );
    assert_eq!(
        recent_runs[1].get("timed_out").and_then(JsonVal::as_bool),
        Some(false)
    );

    // Human output surfaces dead runs and recent runs.
    let human = ord.run_in_process(["context", "--section", "agent"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let human_text = stdout(&human);
    assert!(human_text.contains("dead runs: 1"), "{human_text}");
    assert!(
        human_text.contains(&format!("ord agent close {dead_prefix}")),
        "{human_text}"
    );
    assert!(human_text.contains("recent runs: 10"), "{human_text}");
    assert!(human_text.contains("[timed out]"), "{human_text}");
}

#[test]
fn context_budget_trims_recent_runs_before_dead_runs_and_agent_section() {
    let ord = OrdHarness::shared("context-agent-budget");
    init_repo(&ord);

    with_write_repo(&ord, |repo, idx, device| {
        for i in 0u8..8 {
            let mut run = [0u8; 16];
            run[0] = i.saturating_add(10);
            let signer = agent_signer(repo, device, run, b"local:recent", true);
            let v = current_view(repo, idx);
            record(repo, idx, &signer, op_type::RUN_START, &v, &[], None).unwrap();
            let v = current_view(repo, idx);
            record(repo, idx, &signer, op_type::RUN_END, &v, &[], None).unwrap();
            write_run_metadata(
                repo,
                &run,
                &RunMetadata {
                    description: Some(format!("long recent run description number {i} for budget")),
                    exit_code: Some(1),
                    workspace_name: Some("default".to_owned()),
                    ..RunMetadata::default()
                },
            )
            .unwrap();
        }
        for i in 0u8..2 {
            let mut run = [0u8; 16];
            run[0] = i.saturating_add(100);
            let signer = agent_signer(repo, device, run, b"local:dead", true);
            let v = current_view(repo, idx);
            record(repo, idx, &signer, op_type::RUN_START, &v, &[], None).unwrap();
            write_run_metadata(
                repo,
                &run,
                &RunMetadata {
                    description: Some(format!("dead run {i}")),
                    workspace_name: Some("default".to_owned()),
                    ..RunMetadata::default()
                },
            )
            .unwrap();
        }
    });

    // Full agent-only output first so we can choose a budget that trims recent_runs
    // while keeping dead_runs and the agent section intact.
    let full = ord.run_in_process(["context", "--json", "--section", "agent"]);
    assert_eq!(full.status.code(), Some(0), "{}", stderr(&full));
    let full_len = stdout(&full).len();

    // Target a budget smaller than full_len by ~900 bytes so recent_runs must trim
    // while dead_runs (only 2 items) remain preserved.
    let target_budget = full_len.saturating_sub(900).max(1600);
    let trimmed = ord.run_in_process([
        "context",
        "--json",
        "--section",
        "agent",
        "--max-bytes",
        &target_budget.to_string(),
    ]);
    assert_eq!(trimmed.status.code(), Some(0), "{}", stderr(&trimmed));

    let raw = stdout(&trimmed);
    assert!(
        raw.len() <= target_budget,
        "expected <= {target_budget}, got {}",
        raw.len()
    );
    let parsed = JsonParser::parse(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}): {raw}"));
    let data = parsed.get("data").expect("data");
    let agent = data.get("agent").expect("agent section must survive");
    let dead_runs = agent
        .get("dead_runs")
        .and_then(JsonVal::as_arr)
        .expect("agent.dead_runs");
    let recent_runs = agent
        .get("recent_runs")
        .and_then(JsonVal::as_arr)
        .expect("agent.recent_runs");
    let omitted = data
        .get("budget")
        .and_then(|b| b.get("omitted_counts"))
        .expect("omitted_counts");

    assert_eq!(
        dead_runs.len(),
        2,
        "dead_runs should be preserved while recent_runs are trimmed: {raw}"
    );
    assert!(
        recent_runs.len() < 8,
        "expected recent_runs to be trimmed: {raw}"
    );
    assert_eq!(
        omitted.get("dead_runs").and_then(JsonVal::as_i64),
        Some(0),
        "expected 0 omitted dead_runs: {raw}"
    );
    assert_eq!(
        omitted.get("recent_runs").and_then(JsonVal::as_i64),
        i64::try_from(8usize.saturating_sub(recent_runs.len())).ok(),
        "omitted_counts.recent_runs mismatch: {raw}"
    );
}

#[test]
fn context_reports_sibling_workspace_staleness_and_handles_missing_workspace() {
    let ord = OrdHarness::shared("context-sibling-stale");
    init_repo(&ord);

    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "v1"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));

    let sib_dir = ord.work().parent().unwrap().join("sibling-ws-stale");
    let add = ord.run_in_process([
        "workspace",
        "add",
        "--name",
        "sib",
        sib_dir.to_str().unwrap(),
    ]);
    assert_eq!(add.status.code(), Some(0), "{}", stderr(&add));

    // Initially the sibling workspace is fresh (not stale).
    let fresh = ord.run_in_process(["context", "--json", "--section", "workspaces"]);
    assert_eq!(fresh.status.code(), Some(0), "{}", stderr(&fresh));
    let fresh_raw = stdout(&fresh);
    let fresh_json = JsonParser::parse(&fresh_raw).expect("valid json");
    let fresh_ws = fresh_json
        .get("data")
        .and_then(|d| d.get("workspaces"))
        .and_then(|w| w.get("workspaces"))
        .and_then(JsonVal::as_arr)
        .expect("workspaces array");
    let sib_entry = fresh_ws
        .iter()
        .find(|w| w.get("name").and_then(JsonVal::as_str) == Some("sib"))
        .expect("sib workspace entry");
    assert_eq!(
        sib_entry.get("available").and_then(JsonVal::as_bool),
        Some(true)
    );
    assert_eq!(
        sib_entry.get("stale").and_then(JsonVal::as_bool),
        Some(false)
    );

    // Simulate staleness: write a different valid revision ObjectId into sib/.ord/wc-rev
    // (different from the sibling's revision in view).
    let fake_rev = format!("sha384:{}", "0".repeat(96));
    fs::write(sib_dir.join(".ord").join("wc-rev"), format!("{fake_rev}\n")).unwrap();

    let stale_out = ord.run_in_process(["context", "--json", "--section", "workspaces"]);
    assert_eq!(stale_out.status.code(), Some(0), "{}", stderr(&stale_out));
    let stale_raw = stdout(&stale_out);
    let stale_json = JsonParser::parse(&stale_raw).expect("valid json");
    let stale_ws = stale_json
        .get("data")
        .and_then(|d| d.get("workspaces"))
        .and_then(|w| w.get("workspaces"))
        .and_then(JsonVal::as_arr)
        .expect("workspaces array");
    let sib_stale = stale_ws
        .iter()
        .find(|w| w.get("name").and_then(JsonVal::as_str) == Some("sib"))
        .expect("sib workspace entry");
    assert_eq!(
        sib_stale.get("available").and_then(JsonVal::as_bool),
        Some(true)
    );
    assert_eq!(
        sib_stale.get("stale").and_then(JsonVal::as_bool),
        Some(true),
        "expected sibling workspace to be reported stale: {stale_raw}"
    );

    // Human output highlights stale sibling workspace.
    let human = ord.run_in_process(["context", "--section", "workspaces"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let human_text = stdout(&human);
    assert!(human_text.contains("1 stale"), "{human_text}");
    assert!(human_text.contains("sib [stale]"), "{human_text}");

    // Removing the sibling directory must set available: false and stale: false without failing.
    fs::remove_dir_all(&sib_dir).unwrap();
    let missing = ord.run_in_process(["context", "--json", "--section", "workspaces"]);
    assert_eq!(missing.status.code(), Some(0), "{}", stderr(&missing));
    let missing_raw = stdout(&missing);
    let missing_json = JsonParser::parse(&missing_raw).expect("valid json");
    let missing_ws = missing_json
        .get("data")
        .and_then(|d| d.get("workspaces"))
        .and_then(|w| w.get("workspaces"))
        .and_then(JsonVal::as_arr)
        .expect("workspaces array");
    let sib_missing = missing_ws
        .iter()
        .find(|w| w.get("name").and_then(JsonVal::as_str) == Some("sib"))
        .expect("sib workspace entry");
    assert_eq!(
        sib_missing.get("available").and_then(JsonVal::as_bool),
        Some(false)
    );
    assert_eq!(
        sib_missing.get("stale").and_then(JsonVal::as_bool),
        Some(false)
    );
}

#[test]
fn context_and_policy_surface_live_blast_radius_usage_headroom_and_ttl() {
    let ord = OrdHarness::shared("context-live-blast-radius");
    init_repo(&ord);

    let run = [0x9a; 16];
    let run_hex = hex::encode(run);
    with_write_repo(&ord, |repo, idx, device| {
        let signer = agent_signer(repo, device, run, b"local:budget-watcher", true);
        let v = current_view(repo, idx);
        record(repo, idx, &signer, op_type::RUN_START, &v, &[], None).unwrap();
        write_run_metadata(
            repo,
            &run,
            &RunMetadata {
                description: Some("live budget telemetry".to_owned()),
                workspace_name: Some("default".to_owned()),
                max_files: Some(2),
                max_lines: Some(5),
                max_bytes: None,
                ..RunMetadata::default()
            },
        )
        .unwrap();
    });
    let _lock = create_active_file(&ord, &run, true);

    let oplog_len_before = fs::metadata(ord.work().join(".ord/oplog")).unwrap().len();

    // Modify one file (within caps: 1/2 files, 3/5 lines, unbounded bytes).
    fs::write(ord.work().join("alpha.txt"), "one\ntwo\nthree\n").unwrap();

    let env = [
        ("ORD_AGENT_RUN", Some(OsStr::new(&run_hex))),
        ("ORD_AGENT_KEY", Some(OsStr::new("dummy-agent-key"))),
    ];

    // 1. Full `ord context --json` (reuses Status/Diffstat ScanOverlayStore scan).
    let ctx_full = ord.run_in_process_with_env(&ord.work(), ["context", "--json"], &env);
    assert_eq!(ctx_full.status.code(), Some(0), "{}", stderr(&ctx_full));
    let full_raw = stdout(&ctx_full);
    let full_parsed = JsonParser::parse(&full_raw).expect("valid context json");
    let full_run = full_parsed
        .get("data")
        .and_then(|d| d.get("agent"))
        .and_then(|a| a.get("active_run"))
        .expect("agent.active_run");
    assert_eq!(full_run.get("max_files").and_then(JsonVal::as_i64), Some(2));
    assert_eq!(full_run.get("max_lines").and_then(JsonVal::as_i64), Some(5));
    assert!(matches!(full_run.get("max_bytes"), Some(JsonVal::Null)));
    assert!(
        full_run
            .get("remaining_ttl_ms")
            .and_then(JsonVal::as_i64)
            .is_some_and(|ms| ms > 0),
        "expected positive remaining_ttl_ms: {full_raw}"
    );
    assert_eq!(
        full_run.get("expired").and_then(JsonVal::as_bool),
        Some(false)
    );
    assert_eq!(
        full_run
            .get("usage")
            .and_then(|u| u.get("files"))
            .and_then(JsonVal::as_i64),
        Some(1)
    );
    assert_eq!(
        full_run
            .get("usage")
            .and_then(|u| u.get("lines"))
            .and_then(JsonVal::as_i64),
        Some(3)
    );
    let ctx_bytes = full_run
        .get("usage")
        .and_then(|u| u.get("bytes"))
        .and_then(JsonVal::as_i64)
        .expect("usage.bytes");
    assert!(ctx_bytes > 0, "expected positive diff bytes: {full_raw}");
    assert_eq!(
        full_run
            .get("headroom")
            .and_then(|h| h.get("files"))
            .and_then(JsonVal::as_i64),
        Some(1)
    );
    assert_eq!(
        full_run
            .get("headroom")
            .and_then(|h| h.get("lines"))
            .and_then(JsonVal::as_i64),
        Some(2)
    );
    assert!(matches!(
        full_run.get("headroom").and_then(|h| h.get("bytes")),
        Some(JsonVal::Null)
    ));
    assert_eq!(
        full_run.get("exceeded").and_then(JsonVal::as_bool),
        Some(false)
    );

    // 2. `ord context --json --section agent` (no Status/Diffstat) still computes identical usage.
    let ctx_agent_only = ord.run_in_process_with_env(
        &ord.work(),
        ["context", "--json", "--section", "agent"],
        &env,
    );
    assert_eq!(
        ctx_agent_only.status.code(),
        Some(0),
        "{}",
        stderr(&ctx_agent_only)
    );
    let agent_only_parsed = JsonParser::parse(&stdout(&ctx_agent_only)).expect("valid json");
    let agent_only_run = agent_only_parsed
        .get("data")
        .and_then(|d| d.get("agent"))
        .and_then(|a| a.get("active_run"))
        .expect("agent.active_run");
    assert_eq!(
        agent_only_run
            .get("usage")
            .and_then(|u| u.get("bytes"))
            .and_then(JsonVal::as_i64),
        Some(ctx_bytes)
    );

    // 3. `ord agent policy --json` reports identical files, lines, and bytes.
    let pol_within = ord.run_in_process_with_env(&ord.work(), ["agent", "policy", "--json"], &env);
    assert_eq!(pol_within.status.code(), Some(0), "{}", stderr(&pol_within));
    let pol_parsed = JsonParser::parse(&stdout(&pol_within)).expect("valid policy json");
    let pol_data = pol_parsed.get("data").expect("data");
    assert_eq!(
        pol_data
            .get("usage")
            .and_then(|u| u.get("files"))
            .and_then(JsonVal::as_i64),
        Some(1)
    );
    assert_eq!(
        pol_data
            .get("usage")
            .and_then(|u| u.get("lines"))
            .and_then(JsonVal::as_i64),
        Some(3)
    );
    assert_eq!(
        pol_data
            .get("usage")
            .and_then(|u| u.get("bytes"))
            .and_then(JsonVal::as_i64),
        Some(ctx_bytes)
    );
    assert_eq!(
        pol_data.get("exceeded").and_then(JsonVal::as_bool),
        Some(false)
    );

    // 4. Exceed caps before close: both `ord agent policy` and `ord context` report
    //    0 remaining headroom and `exceeded: true`, without mutating `.ord/oplog`.
    fs::write(ord.work().join("beta.txt"), "four\nfive\nsix\n").unwrap();
    fs::write(ord.work().join("gamma.txt"), "seven\n").unwrap();

    let ctx_over = ord.run_in_process_with_env(&ord.work(), ["context", "--json"], &env);
    assert_eq!(ctx_over.status.code(), Some(0), "{}", stderr(&ctx_over));
    let over_parsed = JsonParser::parse(&stdout(&ctx_over)).expect("valid over json");
    let over_run = over_parsed
        .get("data")
        .and_then(|d| d.get("agent"))
        .and_then(|a| a.get("active_run"))
        .expect("agent.active_run");
    assert_eq!(
        over_run
            .get("usage")
            .and_then(|u| u.get("files"))
            .and_then(JsonVal::as_i64),
        Some(3)
    );
    assert_eq!(
        over_run
            .get("usage")
            .and_then(|u| u.get("lines"))
            .and_then(JsonVal::as_i64),
        Some(7)
    );
    assert_eq!(
        over_run
            .get("headroom")
            .and_then(|h| h.get("files"))
            .and_then(JsonVal::as_i64),
        Some(0)
    );
    assert_eq!(
        over_run
            .get("headroom")
            .and_then(|h| h.get("lines"))
            .and_then(JsonVal::as_i64),
        Some(0)
    );
    assert_eq!(
        over_run.get("exceeded").and_then(JsonVal::as_bool),
        Some(true)
    );

    let ctx_text =
        ord.run_in_process_with_env(&ord.work(), ["context", "--section", "agent"], &env);
    assert_eq!(ctx_text.status.code(), Some(0), "{}", stderr(&ctx_text));
    let text_out = stdout(&ctx_text);
    assert!(text_out.contains("ttl:"), "{text_out}");
    assert!(
        text_out.contains("budget: files=3/2 (rem 0) lines=7/5 (rem 0) bytes="),
        "{text_out}"
    );
    assert!(text_out.contains("[EXCEEDED]"), "{text_out}");

    let pol_over = ord.run_in_process_with_env(&ord.work(), ["agent", "policy", "--json"], &env);
    assert_eq!(pol_over.status.code(), Some(0), "{}", stderr(&pol_over));
    let pol_over_parsed = JsonParser::parse(&stdout(&pol_over)).expect("valid policy over json");
    let pol_over_data = pol_over_parsed.get("data").expect("data");
    assert_eq!(
        pol_over_data
            .get("headroom")
            .and_then(|h| h.get("files"))
            .and_then(JsonVal::as_i64),
        Some(0)
    );
    assert_eq!(
        pol_over_data.get("exceeded").and_then(JsonVal::as_bool),
        Some(true)
    );

    // Strictly read-only: .ord/oplog was never mutated.
    assert_eq!(
        fs::metadata(ord.work().join(".ord/oplog")).unwrap().len(),
        oplog_len_before
    );
}

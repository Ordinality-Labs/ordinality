//! End-to-end integration tests for `ord agent` sub-hour TTLs, wall-clock
//! timeouts, automatic out-of-scope revert, and layered policy reporting.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli::prefs::{AGENT_FINALIZATION_RESERVE_ENV, AGENT_MIN_DURATION_ENV};
use pqvcs_cli_engine::commands::run_meta::decode_run_metadata;
use pqvcs_cli_test_support::{binary, OrdHarness};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{op_type, DelegationRecord, StoredRecord};

use crate::backend_agent::{indexed_ops, init_repository, ord_with_private_key_dir};
use crate::backend_agent_scope::agent_list_statuses;

fn child_command(ord: &OrdHarness, mode: &str, extra_args: &[&str]) -> Command {
    let test_exe = std::env::current_exe().unwrap();
    let mut cmd = ord.command([
        "agent",
        "--allow-env",
        "ORD_AGENT_TR_MODE",
        "--allow-env",
        "ORD_AGENT_TR_WORK",
        "--allow-env",
        "CARGO_BIN_EXE_ord",
        "--allow-env",
        "NEXTEST_BIN_EXE_ord",
    ]);
    cmd.args(extra_args);
    cmd.args([
        "--",
        test_exe.to_str().unwrap(),
        "--exact",
        "backend_agent_timeout_revert::child_helper",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("ORD_AGENT_TR_MODE", mode)
    .env("ORD_AGENT_TR_WORK", ord.work());
    cmd
}

#[test]
#[ignore]
fn child_helper() {
    let Ok(mode) = std::env::var("ORD_AGENT_TR_MODE") else {
        return;
    };
    let work = PathBuf::from(std::env::var("ORD_AGENT_TR_WORK").unwrap());
    match mode.as_str() {
        "noop" => {}
        "sleep-30s" => thread::sleep(Duration::from_secs(30)),
        "modify-denied-only" => {
            fs::write(work.join("denied.txt"), b"leaked\n").unwrap();
            fs::write(work.join("extra_denied.txt"), b"untracked leak\n").unwrap();
        }
        "modify-allowed-and-denied" => {
            fs::write(work.join("allowed/ok.txt"), b"agent edit\n").unwrap();
            fs::write(work.join("denied.txt"), b"leaked\n").unwrap();
        }
        "save-denied-only" => {
            fs::create_dir_all(work.join("src/secrets")).unwrap();
            fs::write(work.join("src/secrets/key.txt"), b"top-secret\n").unwrap();
            let status = Command::new(binary())
                .args(["save", "-m", "leak secret"])
                .current_dir(&work)
                .status()
                .unwrap();
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1));
            }
        }
        other => panic!("unknown child mode {other}"),
    }
}

fn delegation_records(work: &Path) -> Vec<DelegationRecord> {
    let runs_dir = work.join(".ord/runs");
    let mut out = Vec::new();
    for entry in fs::read_dir(&runs_dir).unwrap() {
        let path = entry.unwrap().path().join("delegation");
        if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            let stored = StoredRecord::decode(&bytes).unwrap();
            let rec = stored
                .to_signed::<DelegationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            out.push(rec);
        }
    }
    out
}

fn read_single_run_metadata(work: &Path) -> Vec<u8> {
    let runs_dir = work.join(".ord/runs");
    let mut meta_files = Vec::new();
    for entry in fs::read_dir(&runs_dir).unwrap() {
        let path = entry.unwrap().path().join("metadata");
        if path.is_file() {
            meta_files.push(path);
        }
    }
    assert_eq!(
        meta_files.len(),
        1,
        "expected 1 run metadata file: {meta_files:?}"
    );
    fs::read(&meta_files[0]).unwrap()
}

#[test]
fn agent_timeout_terminates_child_records_run_end_persists_metadata_and_verifies() {
    let ord = ord_with_private_key_dir("agent-timeout");
    init_repository(&ord);

    let start = Instant::now();
    let out = child_command(
        &ord,
        "sleep-30s",
        &["--name", "timeout-tester", "--timeout", "200ms"],
    )
    .env(AGENT_MIN_DURATION_ENV, "100")
    .output()
    .unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(15),
        "expected agent to terminate near 200ms timeout, took {elapsed:?}"
    );
    assert_ne!(
        out.status.code(),
        Some(0),
        "expected non-zero exit on timeout"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("timed out"), "{stderr}");
    assert!(stderr.contains("200ms"), "{stderr}");

    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");

    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    let statuses = agent_list_statuses(&list_stdout);
    assert!(!statuses.is_empty(), "{list_stdout}");
    assert!(
        statuses.iter().all(|status| {
            !status.starts_with("dead") && *status != "active" && *status != "running"
        }),
        "unexpected run statuses {statuses:?}:\n{list_stdout}"
    );

    // Verify local unsigned run metadata recorded v6 timeout + sandbox metadata (`timed_out=true`, `timeout_ms=200`, `workspace_name="default"`).
    let raw_meta = read_single_run_metadata(&ord.work());
    assert!(
        raw_meta.starts_with(b"ord/run-meta/v7\0"),
        "expected v7 metadata magic, got {:?}",
        &raw_meta[..raw_meta.len().min(20)]
    );
    let meta = decode_run_metadata(&raw_meta).expect("decode v6 run metadata");
    assert!(meta.timed_out, "expected timed_out = true");
    assert_eq!(meta.timeout_ms, Some(200));
    assert_eq!(meta.workspace_name.as_deref(), Some("default"));
    assert_eq!(meta.sandbox_mode.as_deref(), Some("workspace"));
    assert_eq!(meta.network_policy.as_deref(), Some("off"));

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_ttl_sub_hour_issues_exact_millisecond_delegation_expiry_and_verifies() {
    let ord = ord_with_private_key_dir("agent-sub-hour-ttl");
    init_repository(&ord);

    let out = child_command(&ord, "noop", &["--name", "ttl-tester", "--ttl", "5m"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "agent --ttl 5m failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let delegations = delegation_records(&ord.work());
    assert_eq!(delegations.len(), 1);
    let d = &delegations[0];
    assert_eq!(d.expiry.saturating_sub(d.not_before), 300_000);

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // `--hours` and `--ttl` must conflict cleanly.
    let conflict = child_command(&ord, "noop", &["--hours", "1", "--ttl", "5m"])
        .output()
        .unwrap();
    assert_ne!(conflict.status.code(), Some(0));
    let conflict_err = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        conflict_err.contains("--hours") && conflict_err.contains("--ttl"),
        "{conflict_err}"
    );
}

#[test]
fn agent_ttl_short_budget_terminates_before_delegation_expiry_and_records_run_end() {
    let ord = ord_with_private_key_dir("agent-short-ttl-budget");
    init_repository(&ord);

    let start = Instant::now();
    let out = child_command(&ord, "sleep-30s", &["--name", "ttl-budget", "--ttl", "2s"])
        .env(AGENT_FINALIZATION_RESERVE_ENV, "1800")
        .output()
        .unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(15),
        "expected agent to terminate before 2s delegation expiry, took {elapsed:?}"
    );
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("timed out"), "{stderr}");
    assert!(stderr.contains("delegation ttl"), "{stderr}");

    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");

    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    let statuses = agent_list_statuses(&list_stdout);
    assert!(!statuses.is_empty(), "{list_stdout}");
    assert!(
        statuses.iter().all(|status| {
            !status.starts_with("dead") && *status != "active" && *status != "running"
        }),
        "unexpected run statuses {statuses:?}:\n{list_stdout}"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_scope_violation_auto_reverts_only_rejected_paths_and_prevents_device_leak() {
    let ord = ord_with_private_key_dir("agent-auto-revert");
    init_repository(&ord);
    fs::create_dir_all(ord.work().join("allowed")).unwrap();
    fs::write(ord.work().join("allowed/ok.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("tracked.txt"), b"keep me\n").unwrap();
    fs::write(ord.work().join("denied.txt"), b"original\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "baseline"]).status.code(),
        Some(0)
    );

    // 1. Out-of-scope-only edits are automatically reverted; unrelated tracked files stay intact.
    let out = child_command(
        &ord,
        "modify-denied-only",
        &["--name", "revert-tester", "--scope", "allowed/**"],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("automatically reverted"), "{stderr}");
    assert!(stderr.contains("denied.txt"), "{stderr}");
    assert!(stderr.contains("extra_denied.txt"), "{stderr}");

    assert_eq!(
        fs::read(ord.work().join("denied.txt")).unwrap(),
        b"original\n"
    );
    assert!(!ord.work().join("extra_denied.txt").exists());
    assert_eq!(
        fs::read(ord.work().join("tracked.txt")).unwrap(),
        b"keep me\n"
    );

    let ops_before_save = indexed_ops(&ord.work());
    let types: Vec<u64> = ops_before_save.iter().map(|op| op.op_type).collect();
    assert!(!types.contains(&op_type::RUN_CLOSED), "{types:?}");
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");

    let status = ord.run_in_process(["status"]);
    assert_eq!(status.status.code(), Some(0));
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(!status_out.contains("denied.txt"), "{status_out}");
    assert!(!status_out.contains("extra_denied.txt"), "{status_out}");

    // A subsequent `ord save` must report nothing to save (no out-of-scope leak under Device_Key).
    let save = ord.run_in_process(["save", "-m", "after-rejected"]);
    assert_ne!(save.status.code(), Some(0));
    let save_err = String::from_utf8_lossy(&save.stderr);
    assert!(save_err.contains("nothing to save"), "{save_err}");
    assert_eq!(
        fs::read(ord.work().join("denied.txt")).unwrap(),
        b"original\n"
    );
    assert!(!ord.work().join("extra_denied.txt").exists());

    // 2. Mixed in-scope and out-of-scope edits: ONLY rejected paths are reverted.
    let mixed = child_command(
        &ord,
        "modify-allowed-and-denied",
        &["--name", "revert-mixed", "--scope", "allowed/**"],
    )
    .output()
    .unwrap();
    assert_eq!(mixed.status.code(), Some(1));
    assert_eq!(
        fs::read(ord.work().join("denied.txt")).unwrap(),
        b"original\n"
    );
    assert_eq!(
        fs::read(ord.work().join("allowed/ok.txt")).unwrap(),
        b"agent edit\n"
    );
    assert_eq!(
        fs::read(ord.work().join("tracked.txt")).unwrap(),
        b"keep me\n"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_scope_violation_keep_preserves_rejected_paths_and_prints_restore_hint() {
    let ord = ord_with_private_key_dir("agent-keep-scope-violation");
    init_repository(&ord);
    fs::write(ord.work().join("denied.txt"), b"original\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "baseline"]).status.code(),
        Some(0)
    );

    let out = child_command(
        &ord,
        "modify-denied-only",
        &[
            "--name",
            "keep-tester",
            "--scope",
            "allowed/**",
            "--on-scope-violation",
            "keep",
        ],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("kept on disk"), "{stderr}");
    assert!(stderr.contains("ord restore"), "{stderr}");

    assert_eq!(
        fs::read(ord.work().join("denied.txt")).unwrap(),
        b"leaked\n"
    );
    assert_eq!(
        fs::read(ord.work().join("extra_denied.txt")).unwrap(),
        b"untracked leak\n"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_policy_reports_layered_ttl_timeout_and_on_scope_violation() {
    let ord = ord_with_private_key_dir("agent-policy-layers");
    init_repository(&ord);

    // Default layer.
    let def = ord.run_in_process(["agent", "policy", "--json"]);
    assert_eq!(
        def.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&def.stderr)
    );
    let def_json = String::from_utf8_lossy(&def.stdout);
    assert!(def_json.contains("\"ttl\":\"8h\""), "{def_json}");
    assert!(def_json.contains("\"ttl_ms\":28800000"), "{def_json}");
    assert!(
        def_json.contains("\"ttl_source\":\"default\""),
        "{def_json}"
    );
    assert!(def_json.contains("\"timeout\":null"), "{def_json}");
    assert!(def_json.contains("\"timeout_ms\":null"), "{def_json}");
    assert!(
        def_json.contains("\"timeout_source\":\"default\""),
        "{def_json}"
    );
    assert!(
        def_json.contains("\"on_scope_violation\":\"revert\""),
        "{def_json}"
    );
    assert!(
        def_json.contains("\"on_scope_violation_source\":\"default\""),
        "{def_json}"
    );

    // Global layer.
    for args in [
        ["config", "set", "--global", "agent.default_ttl", "30m"],
        ["config", "set", "--global", "agent.default_timeout", "10m"],
        [
            "config",
            "set",
            "--global",
            "agent.on_scope_violation",
            "keep",
        ],
    ] {
        let r = ord.run_in_process(args);
        assert_eq!(
            r.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
    }
    let glob = ord.run_in_process(["agent", "policy", "--json"]);
    assert_eq!(glob.status.code(), Some(0));
    let glob_json = String::from_utf8_lossy(&glob.stdout);
    assert!(glob_json.contains("\"ttl\":\"30m\""), "{glob_json}");
    assert!(glob_json.contains("\"ttl_ms\":1800000"), "{glob_json}");
    assert!(
        glob_json.contains("\"ttl_source\":\"global\""),
        "{glob_json}"
    );
    assert!(glob_json.contains("\"timeout\":\"10m\""), "{glob_json}");
    assert!(glob_json.contains("\"timeout_ms\":600000"), "{glob_json}");
    assert!(
        glob_json.contains("\"timeout_source\":\"global\""),
        "{glob_json}"
    );
    assert!(
        glob_json.contains("\"on_scope_violation\":\"keep\""),
        "{glob_json}"
    );
    assert!(
        glob_json.contains("\"on_scope_violation_source\":\"global\""),
        "{glob_json}"
    );

    // Local + profile layers.
    for args in [
        ["config", "set", "agent.default_ttl", "15m"],
        ["config", "set", "agent.profile.ci.ttl", "5m"],
        ["config", "set", "agent.profile.ci.timeout", "2m"],
        [
            "config",
            "set",
            "agent.profile.ci.on_scope_violation",
            "revert",
        ],
    ] {
        let r = ord.run_in_process(args);
        assert_eq!(
            r.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
    }
    let local = ord.run_in_process(["agent", "policy", "--json"]);
    assert_eq!(local.status.code(), Some(0));
    let local_json = String::from_utf8_lossy(&local.stdout);
    assert!(local_json.contains("\"ttl\":\"15m\""), "{local_json}");
    assert!(
        local_json.contains("\"ttl_source\":\"local\""),
        "{local_json}"
    );
    assert!(local_json.contains("\"timeout\":\"10m\""), "{local_json}");
    assert!(
        local_json.contains("\"timeout_source\":\"global\""),
        "{local_json}"
    );

    let prof = ord.run_in_process(["agent", "policy", "--profile", "ci", "--json"]);
    assert_eq!(prof.status.code(), Some(0));
    let prof_json = String::from_utf8_lossy(&prof.stdout);
    assert!(prof_json.contains("\"ttl\":\"5m\""), "{prof_json}");
    assert!(prof_json.contains("\"ttl_ms\":300000"), "{prof_json}");
    assert!(
        prof_json.contains("\"ttl_source\":\"profile:ci (local)\""),
        "{prof_json}"
    );
    assert!(prof_json.contains("\"timeout\":\"2m\""), "{prof_json}");
    assert!(prof_json.contains("\"timeout_ms\":120000"), "{prof_json}");
    assert!(
        prof_json.contains("\"timeout_source\":\"profile:ci (local)\""),
        "{prof_json}"
    );
    assert!(
        prof_json.contains("\"on_scope_violation\":\"revert\""),
        "{prof_json}"
    );
    assert!(
        prof_json.contains("\"on_scope_violation_source\":\"profile:ci (local)\""),
        "{prof_json}"
    );

    // Text policy output includes the new fields.
    let text = ord.run_in_process(["agent", "policy", "--profile", "ci"]);
    assert_eq!(text.status.code(), Some(0));
    let text_out = String::from_utf8_lossy(&text.stdout);
    assert!(
        text_out.contains("ttl:") && text_out.contains("5m  (profile:ci (local))"),
        "{text_out}"
    );
    assert!(
        text_out.contains("timeout:") && text_out.contains("2m  (profile:ci (local))"),
        "{text_out}"
    );
    assert!(
        text_out.contains("on_scope_violation:")
            && text_out.contains("revert  (profile:ci (local))"),
        "{text_out}"
    );
}

#[test]
fn agent_nested_save_scope_violation_reverts_and_emits_revert_notice_without_kept_hint() {
    let ord = ord_with_private_key_dir("agent-nested-save-revert");
    init_repository(&ord);

    let out = child_command(
        &ord,
        "save-denied-only",
        &[
            "--name",
            "coder",
            "--sandbox",
            "off",
            "--scope",
            "src/**",
            "--deny-path",
            "src/secrets/**",
        ],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path(s) out of delegation scope: src/secrets/key.txt"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "ord agent will automatically revert rejected path(s) on disk when this run closes"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("ord: automatically reverted out-of-scope path(s): src/secrets/key.txt"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("kept on disk"),
        "nested save under default revert policy must not print 'kept on disk': {stderr}"
    );
    assert!(
        !stderr.contains("ord restore"),
        "nested save under default revert policy must not suggest 'ord restore': {stderr}"
    );
    assert!(
        !ord.work().join("src/secrets/key.txt").exists(),
        "expected src/secrets/key.txt to be reverted on disk"
    );

    let types: Vec<u64> = indexed_ops(&ord.work())
        .iter()
        .map(|op| op.op_type)
        .collect();
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_nested_save_scope_violation_keep_preserves_file_and_prints_restore_hint() {
    let ord = ord_with_private_key_dir("agent-nested-save-keep");
    init_repository(&ord);

    let out = child_command(
        &ord,
        "save-denied-only",
        &[
            "--name",
            "coder",
            "--sandbox",
            "off",
            "--scope",
            "src/**",
            "--deny-path",
            "src/secrets/**",
            "--on-scope-violation",
            "keep",
        ],
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path(s) out of delegation scope: src/secrets/key.txt"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "hint: rejected path(s) were kept on disk; run 'ord restore src/secrets/key.txt'"
        ),
        "{stderr}"
    );
    assert!(
        !stderr.contains("automatically reverted"),
        "keep mode must not emit an auto-revert confirmation: {stderr}"
    );
    assert_eq!(
        fs::read(ord.work().join("src/secrets/key.txt")).unwrap(),
        b"top-secret\n"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

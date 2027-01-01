//! Integration tests for unified agent policy resolution in `ord context` and
//! expanded `ord context` text rendering (banners, conflicts, scan warnings,
//! diffstat truncation, and conflicted/active-run sibling workspaces).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs::{self, File, OpenOptions};

use pqvcs_cli::ops::record;
use pqvcs_cli_engine::commands::run_meta::{write_run_metadata, RunMetadata};
use pqvcs_cli_test_support::{
    agent_signer, current_view, init_repo, stderr, stdout, with_write_repo, OrdHarness,
};
use pqvcs_kernel::record::op_type;

use super::cli_context::{JsonParser, JsonVal};

fn create_locked_active_file(ord: &OrdHarness, run: &[u8; 16]) -> File {
    let dir = ord.work().join(".ord/runs").join(hex::encode(run));
    fs::create_dir_all(&dir).unwrap();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("active"))
        .unwrap();
    file.try_lock().unwrap();
    file
}

#[test]
fn context_policy_matches_agent_policy_for_blast_radius_and_sandbox() {
    let ord = OrdHarness::shared("context-policy-parity");
    init_repo(&ord);

    for (key, value) in [
        ("agent.default_max_files", "12"),
        ("agent.default_max_lines", "400"),
        ("agent.default_max_bytes", "65536"),
        ("agent.sandbox", "workspace"),
        ("agent.network", "allowlist"),
        ("agent.network_allowlist", "api.example.com"),
        ("agent.allow_read", "/tmp/ord-read"),
        ("agent.allow_write", "/tmp/ord-write"),
        ("agent.allow_env", "RUST_LOG"),
        ("agent.profile.tight.max_files", "3"),
        ("agent.profile.tight.sandbox", "strict"),
        ("agent.profile.tight.network", "off"),
    ] {
        let res = ord.run_in_process(["config", "set", key, value]);
        assert_eq!(res.status.code(), Some(0), "set {key}: {}", stderr(&res));
    }

    // Default (no profile): compare `ord context --json` against `ord agent policy --json`.
    let ap_out = ord.run_in_process(["agent", "policy", "--json"]);
    assert_eq!(ap_out.status.code(), Some(0), "{}", stderr(&ap_out));
    let ap_json = JsonParser::parse(&stdout(&ap_out)).expect("valid agent policy json");
    let ap_data = ap_json.get("data").expect("agent policy data");

    let ctx_out = ord.run_in_process(["context", "--json", "--section", "agent"]);
    assert_eq!(ctx_out.status.code(), Some(0), "{}", stderr(&ctx_out));
    let ctx_json = JsonParser::parse(&stdout(&ctx_out)).expect("valid context json");
    let ctx_policy = ctx_json
        .get("data")
        .and_then(|d| d.get("agent"))
        .and_then(|a| a.get("policy"))
        .expect("context agent.policy");

    for key in ["max_files", "max_lines", "max_bytes"] {
        assert_eq!(
            ctx_policy.get(key),
            ap_data.get(key),
            "mismatch on policy.{key}"
        );
    }
    assert_eq!(
        ctx_policy.get("max_files").and_then(JsonVal::as_i64),
        Some(12)
    );
    assert_eq!(
        ctx_policy.get("max_lines").and_then(JsonVal::as_i64),
        Some(400)
    );
    assert_eq!(
        ctx_policy.get("max_bytes").and_then(JsonVal::as_i64),
        Some(65536)
    );

    let ctx_sb = ctx_policy
        .get("sandbox_policy")
        .expect("policy.sandbox_policy");
    for key in [
        "sandbox",
        "network",
        "network_allowlist",
        "allow_read",
        "allow_write",
        "allow_env",
    ] {
        assert_eq!(
            ctx_sb.get(key),
            ap_data.get(key),
            "mismatch on sandbox_policy.{key}"
        );
    }

    // Text mode displays blast-radius limits and sandbox_policy.
    let human = ord.run_in_process(["context", "--section", "agent"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = stdout(&human);
    assert!(
        text.contains("max_files=12 max_lines=400 max_bytes=65536"),
        "{text}"
    );
    assert!(
        text.contains("sandbox_policy: sandbox=workspace network=allowlist"),
        "{text}"
    );
    assert!(
        text.contains("network_allowlist=[api.example.com]"),
        "{text}"
    );
    assert!(text.contains("allow_read=[/tmp/ord-read]"), "{text}");
    assert!(text.contains("allow_write=[/tmp/ord-write]"), "{text}");
    assert!(text.contains("allow_env=[RUST_LOG]"), "{text}");

    // Named profile override parity.
    let ap_prof = ord.run_in_process(["agent", "policy", "--profile", "tight", "--json"]);
    assert_eq!(ap_prof.status.code(), Some(0), "{}", stderr(&ap_prof));
    let ap_prof_data = JsonParser::parse(&stdout(&ap_prof))
        .expect("valid profile agent policy json")
        .get("data")
        .cloned()
        .expect("data");

    let ctx_prof = ord.run_in_process([
        "context",
        "--json",
        "--section",
        "agent",
        "--profile",
        "tight",
    ]);
    assert_eq!(ctx_prof.status.code(), Some(0), "{}", stderr(&ctx_prof));
    let ctx_prof_json = JsonParser::parse(&stdout(&ctx_prof)).expect("valid profile context json");
    let ctx_prof_policy = ctx_prof_json
        .get("data")
        .and_then(|d| d.get("agent"))
        .and_then(|a| a.get("policy"))
        .expect("profile agent.policy");
    assert_eq!(
        ctx_prof_policy.get("max_files"),
        ap_prof_data.get("max_files")
    );
    assert_eq!(
        ctx_prof_policy
            .get("sandbox_policy")
            .and_then(|s| s.get("sandbox")),
        ap_prof_data.get("sandbox")
    );
    assert_eq!(
        ctx_prof_policy
            .get("sandbox_policy")
            .and_then(|s| s.get("network")),
        ap_prof_data.get("network")
    );
}

#[test]
fn context_text_renders_conflicts_warnings_without_stderr_and_bisect_banner() {
    let ord = OrdHarness::shared("context-text-status-details");
    init_repo(&ord);

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    fs::create_dir_all(ord.work().join("nested_repo")).unwrap();
    fs::write(ord.work().join("nested_repo/tracked.txt"), b"tracked\n").unwrap();
    let s1 = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    let b = ord.run_in_process(["branch", "create", "side"]);
    assert_eq!(b.status.code(), Some(0), "{}", stderr(&b));
    let sw_side = ord.run_in_process(["switch", "side"]);
    assert_eq!(sw_side.status.code(), Some(0), "{}", stderr(&sw_side));
    fs::write(ord.work().join("shared.txt"), b"side change\n").unwrap();
    let s_side = ord.run_in_process(["save", "-m", "side"]);
    assert_eq!(s_side.status.code(), Some(0), "{}", stderr(&s_side));

    let sw_main = ord.run_in_process(["switch", "main"]);
    assert_eq!(sw_main.status.code(), Some(0), "{}", stderr(&sw_main));
    fs::write(ord.work().join("shared.txt"), b"main change\n").unwrap();
    let s_main = ord.run_in_process(["save", "-m", "main"]);
    assert_eq!(s_main.status.code(), Some(0), "{}", stderr(&s_main));

    // Create a conflict on shared.txt.
    let merge = ord.run_in_process(["merge", "side"]);
    assert_eq!(merge.status.code(), Some(0), "{}", stderr(&merge));

    // Create a nested repository directory to trigger a non-portability scan warning.
    fs::create_dir_all(ord.work().join("nested_repo").join(".git")).unwrap();

    // Run `ord context` in text mode: stdout must show the conflict path,
    // non-zero warning count, and warning text, while stderr remains empty.
    let text_out = ord.run_in_process(["context", "--section", "status"]);
    assert_eq!(text_out.status.code(), Some(0), "{}", stderr(&text_out));
    assert!(
        text_out.stderr.is_empty(),
        "text-mode context must not emit duplicate warnings to stderr: {}",
        stderr(&text_out)
    );
    let text = stdout(&text_out);
    assert!(
        text.contains("1 conflict(s)") && text.contains("1 warning(s)"),
        "expected accurate conflict and warning counts on stdout:\n{text}"
    );
    assert!(
        text.contains("conflicts:") && text.contains("shared.txt"),
        "expected conflicted path in text output:\n{text}"
    );
    assert!(
        text.contains("warnings:") && text.contains("nested_repo"),
        "expected scan warning text in text output:\n{text}"
    );

    // JSON mode must agree on warnings_count and warnings array.
    let json_out = ord.run_in_process(["context", "--json", "--section", "status"]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    assert!(json_out.stderr.is_empty(), "{}", stderr(&json_out));
    let parsed = JsonParser::parse(&stdout(&json_out)).expect("valid status json");
    let status = parsed.get("data").and_then(|d| d.get("status")).unwrap();
    assert_eq!(
        status
            .get("summary")
            .and_then(|s| s.get("warnings_count"))
            .and_then(JsonVal::as_i64),
        Some(1)
    );
    let warnings = status.get("warnings").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(warnings.len(), 1);

    // Verify bisect banner renders in `ord context` text mode.
    let bisect_ord = OrdHarness::shared("context-bisect-banner");
    init_repo(&bisect_ord);
    for i in 1..=3usize {
        fs::write(bisect_ord.work().join("f.txt"), format!("v{i}\n")).unwrap();
        let sv = bisect_ord.run_in_process(["save", "-m", &format!("c{i}")]);
        assert_eq!(sv.status.code(), Some(0), "{}", stderr(&sv));
    }
    let start = bisect_ord.run_in_process(["bisect", "start", "--bad", "@-", "--good", "@---"]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));
    let bisect_ctx = bisect_ord.run_in_process(["context", "--section", "status"]);
    assert_eq!(bisect_ctx.status.code(), Some(0), "{}", stderr(&bisect_ctx));
    let bisect_text = stdout(&bisect_ctx);
    assert!(
        bisect_text.contains("bisect: in progress"),
        "expected bisect banner in context text output:\n{bisect_text}"
    );
}

#[test]
fn context_text_diffstat_prints_truncation_notice_over_20_files() {
    let ord = OrdHarness::shared("context-diffstat-truncation");
    init_repo(&ord);

    for i in 0..25usize {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("line {i}\n"),
        )
        .unwrap();
    }

    let out = ord.run_in_process(["context", "--section", "diffstat"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("25 file(s) changed"), "{text}");
    assert!(text.contains("file_00.txt"), "{text}");
    assert!(text.contains("file_19.txt"), "{text}");
    assert!(
        !text.contains("file_20.txt"),
        "21st file should be truncated:\n{text}"
    );
    assert!(
        text.contains("... and 5 more file(s)"),
        "expected truncation notice for remaining 5 files:\n{text}"
    );
}

#[test]
fn context_text_workspaces_flags_conflicted_and_active_run_siblings() {
    let ord = OrdHarness::shared("context-sibling-conflict-active");
    init_repo(&ord);

    fs::write(ord.work().join("doc.txt"), b"base\n").unwrap();
    let s1 = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    let b = ord.run_in_process(["branch", "create", "other"]);
    assert_eq!(b.status.code(), Some(0), "{}", stderr(&b));
    let sw_other = ord.run_in_process(["switch", "other"]);
    assert_eq!(sw_other.status.code(), Some(0), "{}", stderr(&sw_other));
    fs::write(ord.work().join("doc.txt"), b"other\n").unwrap();
    let s_other = ord.run_in_process(["save", "-m", "other"]);
    assert_eq!(s_other.status.code(), Some(0), "{}", stderr(&s_other));

    let sw_main = ord.run_in_process(["switch", "main"]);
    assert_eq!(sw_main.status.code(), Some(0), "{}", stderr(&sw_main));
    fs::write(ord.work().join("doc.txt"), b"main\n").unwrap();
    let s_main = ord.run_in_process(["save", "-m", "main"]);
    assert_eq!(s_main.status.code(), Some(0), "{}", stderr(&s_main));

    let sib_dir = ord.work().parent().unwrap().join("sibling-ws-flagged");
    let add = ord.run_in_process([
        "workspace",
        "add",
        "--name",
        "sib",
        sib_dir.to_str().unwrap(),
    ]);
    assert_eq!(add.status.code(), Some(0), "{}", stderr(&add));

    // Create a conflict inside the sibling workspace.
    let sib_merge = ord.run_in_process(["-C", sib_dir.to_str().unwrap(), "merge", "other"]);
    assert_eq!(sib_merge.status.code(), Some(0), "{}", stderr(&sib_merge));

    // Register an active agent run assigned to the sibling workspace.
    let run_id = [0x42; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let signer = agent_signer(repo, device, run_id, b"local:worker", true);
        let v = current_view(repo, idx);
        record(repo, idx, &signer, op_type::RUN_START, &v, &[], None).unwrap();
        write_run_metadata(
            repo,
            &run_id,
            &RunMetadata {
                workspace_name: Some("sib".to_owned()),
                ..RunMetadata::default()
            },
        )
        .unwrap();
    });
    let _active_lock = create_locked_active_file(&ord, &run_id);

    let out = ord.run_in_process(["context", "--section", "workspaces"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("1 conflict(s)") && text.contains("1 active run(s)"),
        "expected workspace summary counts:\n{text}"
    );
    assert!(
        text.contains("sib [conflict, 1 active run]"),
        "expected sibling workspace with conflict and active run tags:\n{text}"
    );
}

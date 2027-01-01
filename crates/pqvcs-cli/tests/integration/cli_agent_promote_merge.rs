//! Integration tests for drift-checked 3-way merge promotion (`ord agent promote`).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs::{self, File, OpenOptions};
use std::path::Path;

use pqvcs_cli::keys::{publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, Conflict, EntryKind, Tree};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::{current_view, init_repo, OrdHarness};

fn start_active_agent_run_in(
    ord: &OrdHarness,
    work_dir: &Path,
    run: [u8; 16],
    workload: &[u8],
) -> (String, File, Signer) {
    let run_hex = hex::encode(run);

    let repo = Repo::open(work_dir, LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = pqvcs_keystore::KeyStore::file(ord.key_dir());
    let verified = pqvcs_cli::keys::ensure_key_store_outside_repo(repo.root(), &key_store).unwrap();
    let mut stderr = std::io::sink();
    let device = pqvcs_cli::keys::device_signer_verified(&repo, &verified, &mut stderr).unwrap();
    let Signer::Device(device_key) = &device else {
        panic!("expected device signer");
    };
    let profile = repo.config().profile;
    let (agent_key, _secret) = KeyPair::generate_exportable(profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: workload.to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let signed = SignedRecord::sign(&delegation, device_key, profile).unwrap();
    publish_delegation(&repo, &run, &signed, device_key.public()).unwrap();
    let agent = Signer::Agent {
        key: agent_key,
        delegation_id: signed.entry_id(repo.config().hash),
        delegation: signed,
        run,
    };
    let view = current_view(&repo, &idx);
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    drop(idx);
    drop(repo);

    let dir = ord.work().join(".ord/runs").join(&run_hex);
    fs::create_dir_all(&dir).unwrap();
    let active = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("active"))
        .unwrap();
    active.try_lock().unwrap();
    (run_hex, active, agent)
}

fn finish_agent_run_in(work_dir: &Path, agent: Signer, active: File) {
    let repo = Repo::open(work_dir, LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    pqvcs_cli::wc::scan::snapshot(&repo, &mut idx, &agent).unwrap();
    let view = current_view(&repo, &idx);
    record(&repo, &mut idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    drop(idx);
    drop(repo);
    drop(active);
}

fn read_ops(ord: &OrdHarness) -> Vec<(u64, String)> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops()
        .iter()
        .map(|op| (op.op_type, op.op_id.render()))
        .collect()
}

fn ord_dir_snapshot(ord: &OrdHarness) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let root = ord.work().join(".ord");
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.push((rel, meta.len()));
            }
        }
    }
    out.sort();
    out
}

fn add_workspace(ord: &OrdHarness, name: &str) -> std::path::PathBuf {
    let ws_dir = ord.work().parent().unwrap().join(name);
    let out = ord.run_in_process(["workspace", "add", ws_dir.to_str().unwrap(), "--name", name]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "workspace add {name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    ws_dir
}

#[test]
fn promote_no_drift_uses_op_restore_fast_path() {
    let ord = OrdHarness::shared("agent-promote-no-drift");
    init_repo(&ord);

    fs::write(ord.work().join("file.txt"), b"v0\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v0"]).status.code(),
        Some(0)
    );

    let ws_a = add_workspace(&ord, "ws-no-drift");
    let (run_a, lock_a, signer_a) =
        start_active_agent_run_in(&ord, &ws_a, [0x11; 16], b"local:no-drift");
    fs::write(ws_a.join("file.txt"), b"v1\n").unwrap();
    finish_agent_run_in(&ws_a, signer_a, lock_a);

    let ops_before = read_ops(&ord);
    let prom = ord.run_in_process(["agent", "promote", &run_a[..8], "--json"]);
    assert_eq!(
        prom.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prom.stderr)
    );
    let json_text = String::from_utf8_lossy(&prom.stdout);
    assert!(json_text.contains(r#""drifted":false"#), "{json_text}");
    assert!(json_text.contains(r#""merged":false"#), "{json_text}");
    assert!(json_text.contains(r#""forced":false"#), "{json_text}");
    assert!(json_text.contains(r#""conflicts":[]"#), "{json_text}");
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "v1\n"
    );

    let ops_after = read_ops(&ord);
    let new_ops = &ops_after[ops_before.len()..];
    assert!(
        new_ops.iter().any(|(t, _)| *t == op_type::OP_RESTORE),
        "expected OP_RESTORE fast path, got {new_ops:?}"
    );
    assert!(
        !new_ops.iter().any(|(t, _)| *t == op_type::RESTORE),
        "expected no RESTORE op on fast path, got {new_ops:?}"
    );
}

#[test]
fn promote_two_parallel_runs_with_disjoint_edits_merges_and_saves() {
    let ord = OrdHarness::shared("agent-promote-parallel-disjoint");
    init_repo(&ord);

    fs::write(ord.work().join("a.txt"), b"base-a\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"base-b\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );

    let ws_a = add_workspace(&ord, "ws-a");
    let ws_b = add_workspace(&ord, "ws-b");

    // Run A edits a.txt; Run B edits b.txt from the same base.
    let (run_a, lock_a, signer_a) =
        start_active_agent_run_in(&ord, &ws_a, [0x21; 16], b"local:parallel-a");
    fs::write(ws_a.join("a.txt"), b"from-run-a\n").unwrap();
    finish_agent_run_in(&ws_a, signer_a, lock_a);

    let (run_b, lock_b, signer_b) =
        start_active_agent_run_in(&ord, &ws_b, [0x22; 16], b"local:parallel-b");
    fs::write(ws_b.join("b.txt"), b"from-run-b\n").unwrap();
    finish_agent_run_in(&ws_b, signer_b, lock_b);

    // Promote Run A first -> no drift -> fast path OP_RESTORE.
    let ops_before_a = read_ops(&ord);
    let prom_a = ord.run_in_process(["agent", "promote", &run_a[..8], "--json"]);
    assert_eq!(
        prom_a.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prom_a.stderr)
    );
    let json_a = String::from_utf8_lossy(&prom_a.stdout);
    assert!(json_a.contains(r#""drifted":false"#), "{json_a}");
    assert!(json_a.contains(r#""merged":false"#), "{json_a}");
    let ops_after_a = read_ops(&ord);
    assert!(ops_after_a[ops_before_a.len()..]
        .iter()
        .any(|(t, _)| *t == op_type::OP_RESTORE));

    // Promote Run B second with --save -> detects drift, 3-way merges via RESTORE, saves onto parent.
    let prom_b = ord.run_in_process([
        "agent",
        "promote",
        &run_b[..8],
        "--save",
        "-m",
        "Merged A and B",
        "--json",
    ]);
    assert_eq!(
        prom_b.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prom_b.stderr)
    );
    let json_b = String::from_utf8_lossy(&prom_b.stdout);
    assert!(json_b.contains(r#""drifted":true"#), "{json_b}");
    assert!(json_b.contains(r#""merged":true"#), "{json_b}");
    assert!(json_b.contains(r#""conflicts":[]"#), "{json_b}");
    assert!(json_b.contains(r#""save_op_id":"#), "{json_b}");

    // Both edits must be preserved in working copy.
    assert_eq!(
        fs::read_to_string(ord.work().join("a.txt")).unwrap(),
        "from-run-a\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("b.txt")).unwrap(),
        "from-run-b\n"
    );

    // Oplog recorded forward RESTORE and SAVE after Run A's promotion.
    let ops_after_b = read_ops(&ord);
    let new_ops = &ops_after_b[ops_after_a.len()..];
    assert!(
        new_ops.iter().any(|(t, _)| *t == op_type::RESTORE),
        "expected RESTORE op for merged promote, got {new_ops:?}"
    );
    assert!(
        new_ops.iter().any(|(t, _)| *t == op_type::SAVE),
        "expected SAVE op, got {new_ops:?}"
    );

    let verify_out = ord.run_in_process(["verify"]);
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn promote_overlapping_edits_records_conflict_v1_and_resolves_with_ord_resolve() {
    let ord = OrdHarness::shared("agent-promote-conflict-v1");
    init_repo(&ord);

    fs::write(ord.work().join("shared.txt"), b"line1\nbase\nline3\n").unwrap();
    fs::write(ord.work().join("clean.txt"), b"clean-base\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );

    let ws_agent = add_workspace(&ord, "ws-overlap");
    let (run_id, lock, signer) =
        start_active_agent_run_in(&ord, &ws_agent, [0x31; 16], b"local:overlap");
    fs::write(ws_agent.join("shared.txt"), b"line1\nfrom-agent\nline3\n").unwrap();
    fs::write(ws_agent.join("clean.txt"), b"clean-from-agent\n").unwrap();
    finish_agent_run_in(&ws_agent, signer, lock);

    // Concurrent human edit on shared.txt in default workspace.
    fs::write(ord.work().join("shared.txt"), b"line1\nfrom-human\nline3\n").unwrap();

    // 1. --save must refuse cleanly without mutating working copy or committing RESTORE.
    let save_refused = ord.run_in_process([
        "agent",
        "promote",
        &run_id[..8],
        "--save",
        "-m",
        "should fail",
    ]);
    assert_ne!(save_refused.status.code(), Some(0));
    let save_err = String::from_utf8_lossy(&save_refused.stderr);
    assert!(
        save_err.contains("unresolved conflict")
            && save_err.contains("shared.txt")
            && save_err.contains("left unchanged")
            && save_err.contains("ord resolve"),
        "expected R11 conflict save refusal: {save_err}"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "line1\nfrom-human\nline3\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("clean.txt")).unwrap(),
        "clean-base\n"
    );

    // 2. Promote without --save merges clean.txt and records pqvcs/conflict/v1 on shared.txt.
    let prom = ord.run_in_process(["agent", "promote", &run_id[..8], "--json"]);
    assert_eq!(
        prom.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prom.stderr)
    );
    let prom_json = String::from_utf8_lossy(&prom.stdout);
    assert!(prom_json.contains(r#""drifted":true"#), "{prom_json}");
    assert!(prom_json.contains(r#""merged":true"#), "{prom_json}");
    assert!(
        prom_json.contains(r#""conflicts":["shared.txt"]"#),
        "{prom_json}"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("clean.txt")).unwrap(),
        "clean-from-agent\n"
    );

    // Verify stored conflict object decodes as frozen pqvcs/conflict/v1 (not v2).
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = current_view(&repo, &idx);
        let wc_rev = repo.workspace_working_copy(&view).unwrap();
        let change = Change::decode(&repo.store().get(wc_rev).unwrap()).unwrap();
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        let shared = tree
            .entries()
            .iter()
            .find(|e| e.name == b"shared.txt")
            .expect("shared.txt entry");
        assert_eq!(shared.kind, EntryKind::Conflict);
        let conflict_bytes = repo.store().get(&shared.target).unwrap();
        let decoded = Conflict::decode(&conflict_bytes)
            .expect("conflict object must decode as frozen pqvcs/conflict/v1");
        assert_eq!(decoded.origin, pqvcs_kernel::history::ConflictOrigin::Merge);
    }

    // 3. Refusing a second drifted merge while unresolved conflicts exist in current workspace.
    let ws_other = add_workspace(&ord, "ws-other");
    let (run_other, lock_other, signer_other) =
        start_active_agent_run_in(&ord, &ws_other, [0x32; 16], b"local:other");
    fs::write(ws_other.join("extra.txt"), b"extra\n").unwrap();
    finish_agent_run_in(&ws_other, signer_other, lock_other);

    let existing_conflict_err = ord.run_in_process(["agent", "promote", &run_other[..8]]);
    assert_ne!(existing_conflict_err.status.code(), Some(0));
    let ec_stderr = String::from_utf8_lossy(&existing_conflict_err.stderr);
    assert!(
        ec_stderr.contains("already has an unresolved conflict")
            && ec_stderr.contains("shared.txt")
            && ec_stderr.contains("ord resolve --list"),
        "expected existing-conflict refusal: {ec_stderr}"
    );

    // 4. Resolve with `ord resolve --take theirs shared.txt` and verify.
    let resolve_out = ord.run_in_process(["resolve", "--take", "theirs", "shared.txt"]);
    assert_eq!(
        resolve_out.status.code(),
        Some(0),
        "ord resolve failed: {}",
        String::from_utf8_lossy(&resolve_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "line1\nfrom-agent\nline3\n"
    );

    let verify_out = ord.run_in_process(["verify"]);
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn promote_dry_run_drifted_clean_and_conflicted_is_strictly_read_only() {
    let ord = OrdHarness::shared("agent-promote-dry-run-drift");
    init_repo(&ord);

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("agent_only.txt"), b"a0\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );

    let ws = add_workspace(&ord, "ws-dry");
    let (run_id, lock, signer) =
        start_active_agent_run_in(&ord, &ws, [0x41; 16], b"local:dry-drift");
    fs::write(ws.join("shared.txt"), b"agent-edit\n").unwrap();
    fs::write(ws.join("agent_only.txt"), b"a1\n").unwrap();
    finish_agent_run_in(&ws, signer, lock);

    // Drift default workspace with an overlapping edit on shared.txt and an unrelated file.
    fs::write(ord.work().join("shared.txt"), b"human-edit\n").unwrap();
    fs::write(ord.work().join("human_only.txt"), b"h1\n").unwrap();

    let ord_before = ord_dir_snapshot(&ord);
    let ops_before = read_ops(&ord);

    let dry_human = ord.run_in_process([
        "agent",
        "promote",
        &run_id[..8],
        "--dry-run",
        "--save",
        "-m",
        "preview",
    ]);
    assert_eq!(
        dry_human.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dry_human.stderr)
    );
    let human_text = String::from_utf8_lossy(&dry_human.stdout);
    assert!(
        human_text.contains("base drift detected"),
        "expected drift notice: {human_text}"
    );
    assert!(
        human_text.contains("shared.txt") && human_text.contains("pqvcs/conflict/v1"),
        "expected conflict preview: {human_text}"
    );
    assert!(
        human_text.contains("would refuse --save"),
        "expected save refusal preview: {human_text}"
    );
    assert!(
        human_text.contains("agent_only.txt"),
        "expected merged diff path: {human_text}"
    );

    let dry_json = ord.run_in_process([
        "agent",
        "promote",
        &run_id[..8],
        "--dry-run",
        "--save",
        "-m",
        "preview",
        "--json",
    ]);
    assert_eq!(
        dry_json.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dry_json.stderr)
    );
    let json_text = String::from_utf8_lossy(&dry_json.stdout);
    assert!(json_text.contains(r#""dry_run":true"#), "{json_text}");
    assert!(json_text.contains(r#""drifted":true"#), "{json_text}");
    assert!(json_text.contains(r#""merged":true"#), "{json_text}");
    assert!(
        json_text.contains(r#""conflicts":["shared.txt"]"#),
        "{json_text}"
    );
    assert!(
        json_text.contains(r#""save_blocked_by_conflicts":true"#),
        "{json_text}"
    );

    // Strictly read-only: .ord/, oplog, and working copy must be untouched.
    assert_eq!(ord_dir_snapshot(&ord), ord_before);
    assert_eq!(read_ops(&ord), ops_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "human-edit\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("human_only.txt")).unwrap(),
        "h1\n"
    );
}

#[test]
fn promote_force_bypasses_drift_merge_and_snapshots_uncommitted_edits() {
    let ord = OrdHarness::shared("agent-promote-force-override");
    init_repo(&ord);

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );

    let ws = add_workspace(&ord, "ws-force");
    let (run_id, lock, signer) =
        start_active_agent_run_in(&ord, &ws, [0x51; 16], b"local:force-win");
    fs::write(ws.join("shared.txt"), b"winning-snapshot\n").unwrap();
    finish_agent_run_in(&ws, signer, lock);

    // Uncommitted conflicting human edit in default workspace.
    fs::write(ord.work().join("shared.txt"), b"uncommitted-human\n").unwrap();
    let ops_before = read_ops(&ord);

    let prom = ord.run_in_process(["agent", "promote", &run_id[..8], "--force", "--json"]);
    assert_eq!(
        prom.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prom.stderr)
    );
    let json_text = String::from_utf8_lossy(&prom.stdout);
    assert!(json_text.contains(r#""drifted":true"#), "{json_text}");
    assert!(json_text.contains(r#""merged":false"#), "{json_text}");
    assert!(json_text.contains(r#""forced":true"#), "{json_text}");
    assert!(json_text.contains(r#""conflicts":[]"#), "{json_text}");
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "winning-snapshot\n"
    );

    let ops_after = read_ops(&ord);
    let new_ops = &ops_after[ops_before.len()..];
    assert!(
        new_ops.iter().any(|(t, _)| *t == op_type::SNAPSHOT),
        "expected uncommitted edits to be snapshotted before --force restore: {new_ops:?}"
    );
    assert!(
        new_ops.iter().any(|(t, _)| *t == op_type::OP_RESTORE),
        "expected OP_RESTORE on --force: {new_ops:?}"
    );
}

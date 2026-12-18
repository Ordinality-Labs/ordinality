//! Integration tests for unified large-file warnings across all writing
//! commands and `ord save`'s explicit large-file error.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::record::op_type;

use crate::common::git::git_ok;
use crate::common::Sor;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn ok(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "command failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status,
        text(&out.stdout),
        text(&out.stderr)
    );
    out
}

fn init_no_git(sor: &Sor) {
    ok(sor.run(["init", "--no-git"]));
}

fn set_max_new_file_size(sor: &Sor, limit: u64) {
    let path = sor.work().join(".sor/config");
    let config = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        config.replace(
            "max_new_file_size = 1048576",
            &format!("max_new_file_size = {limit}"),
        ),
    )
    .unwrap();
}

fn write_file(sor: &Sor, rel: &str, bytes: &[u8]) {
    let path = sor.work().join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn agent_cmd(sor: &Sor, mode: &str) -> std::process::Command {
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "tester", "--hours", "1", "--"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(helper.into_os_string());
    for arg in [
        "cli_large_file_warnings::agent_child_helper",
        "--exact",
        "--ignored",
        "--nocapture",
    ] {
        args.push(OsString::from(arg));
    }
    let mut cmd = sor.command(args);
    cmd.env("ORD_LARGE_CHILD_MODE", mode)
        .env("ORD_LARGE_CHILD_WORK", sor.work());
    cmd
}

#[test]
#[ignore]
fn agent_child_helper() {
    let mode = std::env::var("ORD_LARGE_CHILD_MODE").unwrap();
    let work = PathBuf::from(std::env::var("ORD_LARGE_CHILD_WORK").unwrap());
    match mode.as_str() {
        "noop" => {}
        "create-large" => {
            fs::write(work.join("during run.bin"), [5u8; 64]).unwrap();
        }
        "create-small" => {
            fs::write(work.join("agent-change.txt"), b"from agent\n").unwrap();
        }
        other => panic!("unexpected ORD_LARGE_CHILD_MODE={other}"),
    }
}

fn latest_run_hex(work: &Path) -> String {
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let run = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::RUN_START)
        .and_then(|op| op.run.as_deref())
        .expect("expected a RUN_START operation");
    hex::encode(run)
}

#[test]
fn save_with_only_oversized_files_fails_with_actionable_error() {
    let sor = Sor::new("large-save-only");
    init_no_git(&sor);
    set_max_new_file_size(&sor, 32);
    write_file(&sor, "big.bin", &[7u8; 64]);
    write_file(&sor, "my dir/it's big.bin", &[8u8; 48]);

    let out = sor.run(["save", "-m", "only-big"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("max_new_file_size (32 bytes)"),
        "expected size limit in error:\n{stderr}"
    );
    assert!(
        stderr.contains("big.bin (64 bytes); add with: ord save --include big.bin"),
        "expected big.bin recovery command:\n{stderr}"
    );
    assert!(
        stderr.contains("my dir/it's big.bin (48 bytes); add with: ord save --include 'my dir/it'\\''s big.bin'"),
        "expected quoted recovery command:\n{stderr}"
    );
    assert!(
        !stderr.contains("ord: warning: big.bin"),
        "error should not duplicate warning lines:\n{stderr}"
    );

    // Including one large file succeeds and warns about the remaining large file.
    let included = ok(sor.run(["save", "--include", "big.bin", "-m", "include-one"]));
    let included_stderr = text(&included.stderr);
    assert!(
        included_stderr.contains(
            "ord: warning: my dir/it's big.bin (48 bytes) is too large to add automatically; add with: ord save --include 'my dir/it'\\''s big.bin'"
        ),
        "expected warning for remaining oversized file:\n{included_stderr}"
    );
    assert!(
        !included_stderr.contains("big.bin (64 bytes)"),
        "included file should not be warned:\n{included_stderr}"
    );
}

#[test]
fn save_with_small_change_and_oversized_file_saves_and_warns() {
    let sor = Sor::new("large-save-mixed");
    init_no_git(&sor);
    set_max_new_file_size(&sor, 32);
    write_file(&sor, "small.txt", b"hello");
    write_file(&sor, "my dir/huge $(id).bin", &[9u8; 64]);

    let out = ok(sor.run(["save", "-m", "mixed"]));
    assert!(text(&out.stdout).starts_with("saved "));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains(
            "ord: warning: my dir/huge $(id).bin (64 bytes) is too large to add automatically; add with: ord save --include 'my dir/huge $(id).bin'"
        ),
        "expected large-file warning on stderr:\n{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn save_escapes_control_bytes_in_large_file_error_and_warning() {
    let sor = Sor::new("large-save-ctrl");
    init_no_git(&sor);
    set_max_new_file_size(&sor, 32);
    write_file(&sor, "bad\x1b[31m.bin", &[3u8; 64]);

    let fail = sor.run(["save", "-m", "only-ctrl"]);
    assert_eq!(fail.status.code(), Some(1));
    let fail_stderr = text(&fail.stderr);
    assert!(!fail_stderr.contains('\x1b'), "{fail_stderr:?}");
    assert!(
        fail_stderr.contains(
            "bad\\x1b[31m.bin (64 bytes); add with: ord save --include 'bad\\x1b[31m.bin'"
        ),
        "{fail_stderr}"
    );

    write_file(&sor, "ok.txt", b"ok");
    let warn = ok(sor.run(["save", "-m", "with-ok"]));
    let warn_stderr = text(&warn.stderr);
    assert!(!warn_stderr.contains('\x1b'), "{warn_stderr:?}");
    assert!(
        warn_stderr.contains(
            "ord: warning: bad\\x1b[31m.bin (64 bytes) is too large to add automatically; add with: ord save --include 'bad\\x1b[31m.bin'"
        ),
        "{warn_stderr}"
    );
}

#[test]
fn agent_warns_for_oversized_files_at_start_end_and_dead_run_closure() {
    // 1. Oversized file exists at run start (non-colocated).
    let sor = Sor::new("large-agent-start-end");
    init_no_git(&sor);
    set_max_new_file_size(&sor, 32);
    write_file(&sor, "start big.bin", &[1u8; 64]);

    let out = ok(agent_cmd(&sor, "noop").output().unwrap());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains(
            "ord: warning: start big.bin (64 bytes) is too large to add automatically; add with: ord save --include 'start big.bin'"
        ),
        "expected start warning:\n{stderr}"
    );
    fs::remove_file(sor.work().join("start big.bin")).unwrap();

    // 2. Oversized file created during the run (end_run snapshot).
    let out = ok(agent_cmd(&sor, "create-large").output().unwrap());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains(
            "ord: warning: during run.bin (64 bytes) is too large to add automatically; add with: ord save --include 'during run.bin'"
        ),
        "expected end-run warning:\n{stderr}"
    );
    fs::remove_file(sor.work().join("during run.bin")).unwrap();

    // 3. Oversized file exists at run start in colocated mode (prepare_start -> super::prepare).
    let coloc = Sor::new("large-agent-coloc");
    git_ok(&coloc, &["init", "-b", "main"]);
    git_ok(&coloc, &["config", "user.name", "Test"]);
    git_ok(&coloc, &["config", "user.email", "test@example.com"]);
    ok(coloc.run(["init", "--git"]));
    set_max_new_file_size(&coloc, 32);
    write_file(&coloc, "coloc big.bin", &[2u8; 64]);

    let out = ok(agent_cmd(&coloc, "noop").output().unwrap());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains(
            "ord: warning: coloc big.bin (64 bytes) is too large to add automatically; add with: ord save --include 'coloc big.bin'"
        ),
        "expected colocated prepare_start warning:\n{stderr}"
    );

    // 4. Dead run closure warns when an oversized file is left behind.
    let dead = Sor::new("large-agent-dead");
    init_no_git(&dead);
    set_max_new_file_size(&dead, 32);
    // Start a real run via the library so it has an open RUN_START op and an
    // unlocked active file, simulating a killed wrapper.
    {
        use pqvcs_cli::keys::{device_signer, publish_delegation, Signer};
        use pqvcs_cli::ops::record;
        use pqvcs_kernel::clock::{Clock, SystemClock};
        use pqvcs_kernel::crypto::KeyPair;
        use pqvcs_kernel::encoding::Canonical;
        use pqvcs_kernel::history::{ChangeId, View};
        use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, SignedRecord};
        use pqvcs_kernel::store::ObjectStore;
        use pqvcs_keystore::KeyStore;

        let repo = Repo::open(&dead.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(dead.key_dir());
        let mut sink = Vec::new();
        let device = device_signer(&repo, &key_store, &mut sink).unwrap();
        let Signer::Device(device_key) = &device else {
            panic!("expected device signer");
        };
        let profile = repo.config().profile;
        let (agent_key, _) = KeyPair::generate_exportable(profile).unwrap();
        let run = ChangeId::random().unwrap().0;
        let now = SystemClock.now();
        let delegation = DelegationRecord {
            delegator: device_key.key_id(),
            agent_public_key: agent_key.public().clone(),
            workload: b"local:dead-test".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: now,
            expiry: now + 3_600_000,
        };
        let signed = SignedRecord::sign(&delegation, device_key, profile).unwrap();
        publish_delegation(&repo, &run, &signed, device_key.public()).unwrap();
        let active_path = repo
            .dir()
            .join("runs")
            .join(hex::encode(run))
            .join("active");
        fs::write(&active_path, b"").unwrap();
        let agent = Signer::Agent {
            key: agent_key,
            delegation_id: signed.entry_id(repo.config().hash),
            delegation: signed,
            run,
        };
        let view_id = idx.current_view().unwrap().clone();
        let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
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
    }
    write_file(&dead, "dead run.bin", &[4u8; 64]);
    let out = ok(dead.run(["status"]));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains(
            "ord: warning: dead run.bin (64 bytes) is too large to add automatically; add with: ord save --include 'dead run.bin'"
        ),
        "expected dead-run closure warning on stderr:\n{stderr}"
    );
}

#[test]
fn undo_undo_run_and_restore_warn_for_oversized_files() {
    let sor = Sor::new("large-undo-restore");
    init_no_git(&sor);
    write_file(&sor, "a.txt", b"v1\n");
    ok(sor.run(["save", "-m", "v1"]));
    write_file(&sor, "a.txt", b"v2\n");
    ok(sor.run(["save", "-m", "v2"]));

    // Record an agent run so `ord undo --run` has a target.
    ok(agent_cmd(&sor, "create-small").output().unwrap());
    let run_hex = latest_run_hex(&sor.work());

    set_max_new_file_size(&sor, 32);
    write_file(&sor, "a.txt", b"v3\n");
    write_file(&sor, "untracked space.bin", &[6u8; 64]);
    let expected = "ord: warning: untracked space.bin (64 bytes) is too large to add automatically; add with: ord save --include 'untracked space.bin'";

    let restore_out = ok(sor.run(["restore", "a.txt"]));
    let restore_stderr = text(&restore_out.stderr);
    assert!(
        restore_stderr.contains(expected),
        "restore missing warning:\n{restore_stderr}"
    );

    let undo_out = ok(sor.run(["undo"]));
    let undo_stderr = text(&undo_out.stderr);
    assert!(
        undo_stderr.contains(expected),
        "undo missing warning:\n{undo_stderr}"
    );

    let undo_run_out = ok(sor.run(["undo", "--run", &run_hex[..8], "--yes"]));
    let undo_run_stderr = text(&undo_run_out.stderr);
    assert!(
        undo_run_stderr.contains(expected),
        "undo --run missing warning:\n{undo_run_stderr}"
    );
}

#[test]
fn git_colocate_and_sync_warn_for_oversized_files() {
    let sor = Sor::new("large-git-commands");
    git_ok(&sor, &["init", "-b", "main"]);
    git_ok(&sor, &["config", "user.name", "Test"]);
    git_ok(&sor, &["config", "user.email", "test@example.com"]);
    init_no_git(&sor);
    set_max_new_file_size(&sor, 32);
    write_file(&sor, "git big.bin", &[9u8; 64]);
    let expected = "ord: warning: git big.bin (64 bytes) is too large to add automatically; add with: ord save --include 'git big.bin'";

    let colocate_out = ok(sor.run(["git", "colocate"]));
    let colocate_stderr = text(&colocate_out.stderr);
    assert!(
        colocate_stderr.contains(expected),
        "git colocate missing warning:\n{colocate_stderr}"
    );

    let sync_out = ok(sor.run(["git", "sync"]));
    let sync_stderr = text(&sync_out.stderr);
    assert!(
        sync_stderr.contains(expected),
        "git sync missing warning:\n{sync_stderr}"
    );
}

#[test]
fn status_reports_oversized_files_only_on_stdout() {
    let sor = Sor::new("large-status-stdout-only");
    init_no_git(&sor);
    set_max_new_file_size(&sor, 32);
    write_file(&sor, "status big.bin", &[3u8; 64]);

    let out = ok(sor.run(["status"]));
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(
        stdout.contains("too large to add automatically:"),
        "stdout missing section:\n{stdout}"
    );
    assert!(
        stdout.contains("status big.bin (64 bytes); add with: ord save --include 'status big.bin'"),
        "stdout missing entry:\n{stdout}"
    );
    assert!(
        !stderr.contains("status big.bin") && !stderr.contains("too large"),
        "status duplicated too-large warning on stderr:\n{stderr}"
    );
}

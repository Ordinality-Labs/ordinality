//! Integration tests for `ord proof warrant` run resolution (`--run` prefix,
//! `--latest`, omitted `--run`, and ambiguity/missing-run diagnostics).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{open_index_write, record};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{op_type, AgentChangeWarrant, StoredRecord};
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[test]
fn proof_warrant_resolves_prefixes_latest_and_rejects_ambiguous_or_missing_runs() {
    let ord = OrdHarness::shared("ctx-warrant-prefixes");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    fs::write(ord.work().join("note.txt"), b"warrant payload\n").unwrap();

    // 1. Missing active run: both omitted --run and --latest fail with an `ord agent list` hint.
    let no_run = ord.run_in_process(["proof", "warrant", "--output", "none.acw"]);
    assert_eq!(no_run.status.code(), Some(1), "{}", stderr(&no_run));
    assert!(
        stderr(&no_run).contains("ord agent list"),
        "{}",
        stderr(&no_run)
    );

    let no_latest = ord.run_in_process([
        "proof",
        "warrant",
        "--latest",
        "--output",
        "none-latest.acw",
    ]);
    assert_eq!(no_latest.status.code(), Some(1), "{}", stderr(&no_latest));
    assert!(
        stderr(&no_latest).contains("ord agent list"),
        "{}",
        stderr(&no_latest)
    );

    // 2. --run and --latest conflict at CLI parse time (exit 2).
    let conflict = ord.run_in_process([
        "proof",
        "warrant",
        "--run",
        "aabb1122",
        "--latest",
        "--output",
        "conflict.acw",
    ]);
    assert_eq!(conflict.status.code(), Some(2), "{}", stderr(&conflict));

    // Record one open run (`aabb1122...`) so we can test 8-char prefix and omitted --run.
    let run_a: [u8; 16] = [
        0xaa, 0xbb, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ];
    let run_b: [u8; 16] = [
        0xaa, 0xbb, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
    ];

    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let mut idx = open_index_write(&repo).unwrap();
        let key_store = KeyStore::file(ord.key_dir());
        let device = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let view = pqvcs_cli_test_support::current_view(&repo, &idx);
        let signer_a =
            pqvcs_cli_test_support::agent_signer(&repo, &device, run_a, b"local:bot-a", true);
        record(
            &repo,
            &mut idx,
            &signer_a,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
    }

    // 3. Omitted --run selects the single open run.
    let single_path = ord.work().join("single.acw");
    let single_out = ord.run_in_process(["proof", "warrant", "--output", "single.acw", "--json"]);
    assert_eq!(
        single_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&single_out),
        stderr(&single_out)
    );
    let single_warrant = StoredRecord::decode(&fs::read(&single_path).unwrap())
        .unwrap()
        .to_signed::<AgentChangeWarrant>()
        .unwrap()
        .decode_record()
        .unwrap();
    assert_eq!(single_warrant.run, run_a.to_vec());

    // 4. 8-character hex prefix resolves run_a cleanly.
    let prefix_a_path = ord.work().join("prefix-a.acw");
    let prefix_a = ord.run_in_process([
        "proof",
        "warrant",
        "--run",
        "aabb1122",
        "--output",
        "prefix-a.acw",
        "--json",
    ]);
    assert_eq!(
        prefix_a.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&prefix_a),
        stderr(&prefix_a)
    );
    let prefix_a_warrant = StoredRecord::decode(&fs::read(&prefix_a_path).unwrap())
        .unwrap()
        .to_signed::<AgentChangeWarrant>()
        .unwrap()
        .decode_record()
        .unwrap();
    assert_eq!(prefix_a_warrant.run, run_a.to_vec());

    // Record a second open run (`aabb9988...`) sharing the `aabb` prefix.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let mut idx = open_index_write(&repo).unwrap();
        let key_store = KeyStore::file(ord.key_dir());
        let device = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let view = pqvcs_cli_test_support::current_view(&repo, &idx);
        let signer_b =
            pqvcs_cli_test_support::agent_signer(&repo, &device, run_b, b"local:bot-b", true);
        record(
            &repo,
            &mut idx,
            &signer_b,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
    }

    // 5. Ambiguous prefix (`aabb`) is rejected with a clear error.
    let ambig = ord.run_in_process(["proof", "warrant", "--run", "aabb", "--output", "ambig.acw"]);
    assert_eq!(ambig.status.code(), Some(1), "{}", stderr(&ambig));
    assert!(stderr(&ambig).contains("ambiguous"), "{}", stderr(&ambig));

    // 6. Omitted --run with multiple open runs fails and hints `ord agent list`.
    let multi = ord.run_in_process(["proof", "warrant", "--output", "multi.acw"]);
    assert_eq!(multi.status.code(), Some(1), "{}", stderr(&multi));
    assert!(
        stderr(&multi).contains("ord agent list"),
        "{}",
        stderr(&multi)
    );

    // 7. --latest selects the newest open run (`run_b`).
    let latest_path = ord.work().join("latest.acw");
    let latest_out = ord.run_in_process([
        "proof",
        "warrant",
        "--latest",
        "--output",
        "latest.acw",
        "--json",
    ]);
    assert_eq!(
        latest_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&latest_out),
        stderr(&latest_out)
    );
    let latest_warrant = StoredRecord::decode(&fs::read(&latest_path).unwrap())
        .unwrap()
        .to_signed::<AgentChangeWarrant>()
        .unwrap()
        .decode_record()
        .unwrap();
    assert_eq!(latest_warrant.run, run_b.to_vec());

    // 8. Unambiguous 8-character prefix for run_b succeeds.
    let prefix_b_path = ord.work().join("prefix-b.acw");
    let prefix_b = ord.run_in_process([
        "proof",
        "warrant",
        "--run",
        "aabb9988",
        "--output",
        "prefix-b.acw",
    ]);
    assert_eq!(
        prefix_b.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&prefix_b),
        stderr(&prefix_b)
    );
    let prefix_b_warrant = StoredRecord::decode(&fs::read(&prefix_b_path).unwrap())
        .unwrap()
        .to_signed::<AgentChangeWarrant>()
        .unwrap()
        .decode_record()
        .unwrap();
    assert_eq!(prefix_b_warrant.run, run_b.to_vec());
}

//! Multi-signer batch verification integration tests for `ord verify`.

use std::fs;

use pqvcs_cli::commands::verify::Summary;
use pqvcs_cli::keys::{delegation_path, Signer};
use pqvcs_cli::CliError;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::record::{op_type, PublicKeyFile, StoredRecord};

use pqvcs_cli_test_support::common::fixture::{frames, write_frames, Hist, Item};
use pqvcs_cli_test_support::common::TestDir;

use crate::verify_helpers::VerifyExt;

fn failure(r: Result<Summary, CliError>) -> (u64, String) {
    match r {
        Err(CliError::Verify { position, reason }) => (position, reason),
        other => panic!("expected a verify failure, got {other:?}"),
    }
}

fn file(name: &str, content: &[u8]) -> (Vec<u8>, Item) {
    (name.as_bytes().to_vec(), Item::File(content.to_vec()))
}

#[test]
fn multi_signer_batch_verify_preserves_signer_order_and_earliest_error_position() {
    let dir = TestDir::new("verify-multi-signer-batch");
    let mut h = Hist::new(dir.path(), HashAlgorithm::Sha384, Profile::Default);
    h.init(); // pos 0 (device 0)
    h.snapshot(&[file("base.txt", b"v0")]); // pos 1 (device 0)

    // Create 6 agent runs (3 ops each: run_start, snapshot, run_end) = 18 agent ops,
    // interleaved with a second device signer.
    let device2_kp = KeyPair::generate(Profile::Default).unwrap();
    let device2_path = h
        .ord()
        .join("signers")
        .join(hex::encode(device2_kp.key_id().as_bytes()));
    fs::write(
        &device2_path,
        PublicKeyFile {
            key: device2_kp.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();
    let device2 = Signer::Device(device2_kp);
    let mut expected_signer_ids = vec![h.device.key().key_id()];
    let mut agents = Vec::new();

    for i in 0u8..6 {
        let mut run = [0u8; 16];
        run[0] = 0xA0 + i;
        let agent = h.agent(run, 2);
        expected_signer_ids.push(agent.key().key_id());
        h.run_start(&agent);
        h.snapshot_as(
            Some(&agent),
            op_type::SNAPSHOT,
            &[file(&format!("agent-{i}.txt"), &[i; 16])],
        );
        h.run_end(&agent);
        agents.push((run, agent));

        if i == 2 {
            expected_signer_ids.push(device2.key().key_id());
            h.snapshot_as(Some(&device2), op_type::SNAPSHOT, &[file("d2.txt", b"d2")]);
        }
    }

    // 1. Clean multi-signer repository verifies with exact signer order.
    let summary = h.verify().unwrap();
    assert_eq!(summary.operations, 21);
    let actual_signer_ids: Vec<_> = summary.signers.iter().map(|s| s.key_id).collect();
    assert_eq!(actual_signer_ids, expected_signer_ids);

    // 2. Corrupt signatures on TWO different signers:
    //    - Agent 1's second op (log position 6)
    //    - Agent 4's second op (log position 16)
    //    Must deterministically report the earliest log position (6).
    let oplog_path = h.ord().join("oplog");
    let original_oplog = fs::read(&oplog_path).unwrap();
    {
        let mut raw_frames = frames(&oplog_path);
        for &pos in &[6usize, 16usize] {
            let mut stored = StoredRecord::decode(&raw_frames[pos]).unwrap();
            let mut sig_bytes = stored.signature.bytes().to_vec();
            sig_bytes[3] ^= 1;
            stored.signature =
                pqvcs_kernel::crypto::Signature::new(stored.signature.alg(), sig_bytes);
            raw_frames[pos] = stored.encode().unwrap();
        }
        write_frames(&oplog_path, &raw_frames);

        for _ in 0..5 {
            let (position, reason) = failure(h.verify());
            assert_eq!(position, 6, "{reason}");
            assert!(reason.contains("signature doesn't verify"), "{reason}");
        }
    }

    // 3. Restore oplog and corrupt Agent 0's delegation (first op at pos 2) AND
    //    Agent 3's op signature (at pos 12) -> must report delegation failure at pos 2.
    fs::write(&oplog_path, &original_oplog).unwrap();
    {
        let mut raw_frames = frames(&oplog_path);
        let mut stored = StoredRecord::decode(&raw_frames[12]).unwrap();
        let mut sig_bytes = stored.signature.bytes().to_vec();
        sig_bytes[3] ^= 1;
        stored.signature = pqvcs_kernel::crypto::Signature::new(stored.signature.alg(), sig_bytes);
        raw_frames[12] = stored.encode().unwrap();
        write_frames(&oplog_path, &raw_frames);

        let del_path = delegation_path(h.repo(), &agents[0].0);
        let mut del_stored = StoredRecord::decode(&fs::read(&del_path).unwrap()).unwrap();
        let mut sig_bytes = del_stored.signature.bytes().to_vec();
        sig_bytes[3] ^= 1;
        del_stored.signature =
            pqvcs_kernel::crypto::Signature::new(del_stored.signature.alg(), sig_bytes);
        fs::write(&del_path, del_stored.encode().unwrap()).unwrap();

        let (position, reason) = failure(h.verify());
        assert_eq!(position, 2, "{reason}");
        assert!(reason.contains("doesn't verify"), "{reason}");
    }
}

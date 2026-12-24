//! `ord verify` examples (Requirement 16): a fresh repository verifies; a
//! removed object, a changed signer file and a swapped Operation order each
//! fail at the right position; agent runs, run closed Operations, unknown
//! object kinds and a torn tail behave as design.md's "CLI: verify" says.
//!
//! `ord init` and Snapshot are other tasks, so repositories are built through
//! the library ([`fixture::Hist`]): `Repo::init`, a generated Device_Key and
//! `ops::record`, storing the objects first as the commands will.

use std::fs;
use std::path::Path;

use pqvcs_cli::commands::verify::{render, SignerKind, Summary};
use pqvcs_cli::keys::{delegation_path, signer_path, Signer};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::CliError;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::{
    op_type, LocalOperationRecord, PublicKeyFile, SignedRecord, StoredRecord,
};

pub(crate) use crate::common::fixture;
use crate::common::{OrdHarness, TestDir};
use fixture::{frames, verify_at, write_frames, Hist, Item};

/// The failure position and reason, or a panic if verify passed or failed otherwise.
fn failure(r: Result<Summary, CliError>) -> (u64, String) {
    match r {
        Err(CliError::Verify { position, reason }) => (position, reason),
        other => panic!("expected a verify failure, got {other:?}"),
    }
}

fn file(name: &str, content: &[u8]) -> (Vec<u8>, Item) {
    (name.as_bytes().to_vec(), Item::File(content.to_vec()))
}

/// init, a snapshot, a save and another snapshot.
fn small_history(root: &Path) -> Hist {
    let mut h = Hist::new(root, HashAlgorithm::Sha384, Profile::Default);
    h.init();
    h.snapshot(&[file("a.txt", b"one")]);
    h.save(b"first");
    h.snapshot(&[file("a.txt", b"one"), file("b.txt", b"two")]);
    h
}

#[test]
fn a_fresh_repository_verifies_and_ord_verify_lists_the_device_key() {
    let ord = OrdHarness::shared("verify-fresh");
    let mut h = Hist::new(&ord.work(), HashAlgorithm::Sha384, Profile::Default);
    h.init();
    h.snapshot(&[file("hello.txt", b"hi")]);
    let s = h.verify().unwrap();
    assert_eq!(s.operations, 2);
    assert_eq!(s.signers.len(), 1);
    assert_eq!(s.signers[0].key_id, h.device.key().key_id());
    assert_eq!(s.signers[0].kind, SignerKind::Device);
    // Two Views, two Changes, two Trees (empty and one entry) and a blob.
    assert_eq!(s.objects, 7);
    assert_eq!(s.not_decoded, 0);
    let key_hex = hex::encode(h.device.key().key_id().as_bytes());
    assert_eq!(
        render(&s),
        format!(
            "verified 2 operations by 1 signers; 7 objects\n  objects: 2 views, 2 changes, 2 trees, 1 blob\n  {key_hex} device\n"
        )
    );
    h.close();

    let out = ord.run(["verify"]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert_eq!(stdout, render(&s));
    // A subdirectory finds the same repository.
    let sub = ord.work().join("sub");
    fs::create_dir(&sub).unwrap();
    let out = ord.command_in(&sub, ["verify"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn an_empty_operation_log_fails_at_zero() {
    let dir = TestDir::new("verify-empty");
    let h = Hist::new(dir.path(), HashAlgorithm::Sha512, Profile::Strict);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 0);
    assert!(reason.contains("no init operation"), "{reason}");
}

#[test]
fn every_kind_of_tree_entry_is_walked_and_unknown_kinds_are_counted() {
    let dir = TestDir::new("verify-kinds");
    let mut h = Hist::new(dir.path(), HashAlgorithm::Sha512, Profile::Default);
    h.init();
    h.snapshot(&[
        file("a", b"small"),
        (
            b"big".to_vec(),
            Item::Large(vec![b"c1".to_vec(), b"c2".to_vec()]),
        ),
        (
            b"d".to_vec(),
            Item::Dir(vec![(b"x".to_vec(), b"in dir".to_vec())]),
        ),
        (
            b"k".to_vec(),
            Item::Conflict(b"mine".to_vec(), b"theirs".to_vec()),
        ),
        (b"sealed".to_vec(), Item::Unknown(b"later".to_vec())),
    ]);
    h.rescue(b"rescued bytes");
    let s = h.verify().unwrap();
    assert_eq!(s.operations, 3);
    assert_eq!(s.not_decoded, 1);
    assert!(render(&s).contains("1 objects of unknown kinds checked for their hash only\n"));

    // A Rescue_Revision's objects are reachable too: removing its blob fails
    // the rescue Operation.
    let blob = pqvcs_kernel::object::Blob {
        content: b"rescued bytes".to_vec(),
    };
    let id = ObjectId::of(h.alg(), &blob).unwrap();
    fs::remove_file(h.repo().store().object_path(&id)).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 2);
    assert!(reason.starts_with("missing object"), "{reason}");

    // An unknown kind is still checked for its hash.
    fs::write(h.repo().store().object_path(&id), blob.encode().unwrap()).unwrap();
    h.verify().unwrap();
    let unknown = h.put_unknown(b"later");
    let path = h.repo().store().object_path(&unknown);
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, bytes).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 1);
    assert!(reason.ends_with("doesn't hash to its ID"), "{reason}");
}

#[test]
fn a_removed_object_fails_at_the_first_operation_that_reaches_it() {
    let ord = OrdHarness::shared("verify-removed");
    let mut h = small_history(&ord.work());
    // b.txt's blob first appears in operation 3.
    let blob = pqvcs_kernel::object::Blob {
        content: b"two".to_vec(),
    };
    let id = ObjectId::of(h.alg(), &blob).unwrap();
    fs::remove_file(h.repo().store().object_path(&id)).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 3);
    assert_eq!(reason, format!("missing object {}", id.render()));
    h.close();

    let out = ord.run(["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.starts_with("ord: verification failed at operation 3: missing object"),
        "{stderr}"
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn a_changed_object_fails_where_it_is_first_reached() {
    let dir = TestDir::new("verify-changed-object");
    let h = small_history(dir.path());
    // a.txt's blob is first named by operation 1 and again by 2 and 3.
    let id = ObjectId::of(
        h.alg(),
        &pqvcs_kernel::object::Blob {
            content: b"one".to_vec(),
        },
    )
    .unwrap();
    let path = h.repo().store().object_path(&id);
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 0x20;
    fs::write(&path, bytes).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 1);
    assert!(reason.contains("doesn't hash to its ID"), "{reason}");
}

fn manifest_failure(prepare: impl FnOnce(&Hist) -> (u64, Vec<(ObjectId, u64)>)) -> (u64, String) {
    let dir = TestDir::new("verify-manifest");
    let mut h = Hist::new(dir.path(), HashAlgorithm::Sha384, Profile::Default);
    h.init();
    let (total_length, chunks) = prepare(&h);
    h.snapshot(&[(
        b"big".to_vec(),
        Item::Manifest {
            total_length,
            chunks,
        },
    )]);
    failure(h.verify())
}

#[test]
fn manifest_chunks_are_checked_as_chunks_of_their_declared_lengths() {
    let (position, reason) = manifest_failure(|h| {
        let blob = h.blob(b"data");
        (4, vec![(blob, 4)])
    });
    assert_eq!(position, 1);
    assert!(reason.contains("not a chunk"), "{reason}");

    let (position, reason) = manifest_failure(|h| {
        let chunk = h.chunk(b"data");
        (4, vec![(chunk, 5)])
    });
    assert_eq!(position, 1);
    assert!(reason.contains("length"), "{reason}");

    let (position, reason) = manifest_failure(|h| {
        let chunk = h.chunk(b"data");
        (5, vec![(chunk, 4)])
    });
    assert_eq!(position, 1);
    assert!(reason.contains("add up"), "{reason}");

    let (position, reason) = manifest_failure(|h| {
        let chunk = h.chunk(b"data");
        (9, vec![(chunk.clone(), 5), (chunk, 4)])
    });
    assert_eq!(position, 1);
    assert!(reason.contains("length"), "{reason}");
}

#[test]
fn a_changed_signer_file_fails_at_the_signers_first_operation() {
    let ord = OrdHarness::shared("verify-signer");
    let mut h = small_history(&ord.work());
    let path = signer_path(h.repo(), &h.device.key().key_id());
    let good = fs::read(&path).unwrap();

    // Another valid key under this Key_ID's name.
    let other = KeyPair::generate(Profile::Default).unwrap();
    let other_file = PublicKeyFile {
        key: other.public().clone(),
    };
    fs::write(&path, other_file.encode().unwrap()).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 0);
    assert!(
        reason.ends_with("holds a key with another Key_ID"),
        "{reason}"
    );

    // Bytes that don't decode.
    fs::write(&path, &good[..good.len() - 1]).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 0);
    assert!(reason.contains("doesn't decode"), "{reason}");

    // No file at all.
    fs::remove_file(&path).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 0);
    assert!(reason.starts_with("no signer file for key"), "{reason}");

    fs::write(&path, &good).unwrap();
    h.verify().unwrap();
    h.close();
    let out = ord.run(["verify"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn a_stray_signer_file_fails_after_the_last_operation() {
    let dir = TestDir::new("verify-stray");
    let h = small_history(dir.path());
    fs::write(h.ord().join("signers").join("not-a-key"), b"x").unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 4);
    assert!(reason.contains("not a Key_ID"), "{reason}");
}

#[test]
fn an_unused_valid_signer_file_is_fine() {
    // A crash between writing the signer file and appending the Operation
    // leaves exactly this.
    let dir = TestDir::new("verify-unused");
    let h = small_history(dir.path());
    let other = KeyPair::generate(Profile::Default).unwrap();
    fs::write(
        signer_path(h.repo(), &other.key_id()),
        PublicKeyFile {
            key: other.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();
    assert_eq!(h.verify().unwrap().signers.len(), 1);
}

#[test]
fn swapped_operations_fail_at_the_earlier_position() {
    let ord = OrdHarness::shared("verify-swap");
    let mut h = small_history(&ord.work());
    h.close();
    let oplog = h.ord().join("oplog");
    let mut bodies = frames(&oplog);
    bodies.swap(1, 2);
    write_frames(&oplog, &bodies);
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 1);
    assert!(reason.contains("previous-operation hash"), "{reason}");

    let out = ord.run(["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.starts_with("ord: verification failed at operation 1: "),
        "{stderr}"
    );

    // Init moved away from the front fails at 0.
    bodies.swap(1, 2);
    bodies.swap(0, 3);
    write_frames(&oplog, &bodies);
    assert_eq!(failure(verify_at(&h.root)).0, 0);
}

#[test]
fn a_removed_operation_fails_where_it_was() {
    let dir = TestDir::new("verify-remove-op");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.ord().join("oplog");
    let mut bodies = frames(&oplog);
    bodies.remove(2);
    write_frames(&oplog, &bodies);
    assert_eq!(failure(verify_at(&h.root)).0, 2);
}

#[test]
fn a_changed_payload_byte_fails_at_that_operation_and_a_new_signature_passes() {
    let dir = TestDir::new("verify-payload");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.ord().join("oplog");
    let good = frames(&oplog);
    let mut bodies = good.clone();
    let mut stored = StoredRecord::decode(&bodies[2]).unwrap();
    // The client time is the payload's last 8 bytes.
    let n = stored.payload.len();
    stored.payload[n - 1] ^= 1;
    bodies[2] = stored.encode().unwrap();
    write_frames(&oplog, &bodies);
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 2);
    assert!(
        reason.starts_with("the signature doesn't verify"),
        "{reason}"
    );

    // A different valid signature over the same payload still passes (E1).
    let mut bodies = good.clone();
    let stored = StoredRecord::decode(&bodies[2]).unwrap();
    let signed = stored.to_signed::<LocalOperationRecord>().unwrap();
    let again = SignedRecord::sign(
        &signed.decode_record().unwrap(),
        h.device.key(),
        Profile::Default,
    )
    .unwrap();
    assert_eq!(again.payload, signed.payload);
    assert_ne!(again.signature, signed.signature);
    bodies[2] = StoredRecord::from_signed(&again).encode().unwrap();
    write_frames(&oplog, &bodies);
    verify_at(&h.root).unwrap();
}

#[test]
fn a_torn_tail_is_a_warning_not_a_failure() {
    let dir = TestDir::new("verify-tail");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.ord().join("oplog");
    let mut bytes = fs::read(&oplog).unwrap();
    bytes.extend_from_slice(&[0, 0, 1, 0, 7, 7]);
    fs::write(&oplog, bytes).unwrap();
    let before = fs::read(&oplog).unwrap();
    let s = verify_at(&h.root).unwrap();
    assert_eq!(s.operations, 4);
    assert_eq!(s.report.unrecovered_tail_bytes, 6);
    assert_eq!(fs::read(&oplog).unwrap(), before);
    assert_eq!(
        fs::read_dir(h.ord())
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("oplog.discarded-"))
            .count(),
        0
    );
    let warning = pqvcs_cli::commands::verify::tail_warning(&s.report).unwrap();
    assert!(warning.contains("6 bytes"), "{warning}");
}

#[test]
fn a_damaged_middle_frame_fails_at_its_position() {
    let dir = TestDir::new("verify-frame");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.ord().join("oplog");
    let mut bodies = frames(&oplog);
    bodies[1] = b"not a stored record".to_vec();
    write_frames(&oplog, &bodies);
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 1);
    assert!(reason.contains("damaged"), "{reason}");
}

#[test]
fn first_frame_damage_is_not_masked_by_an_unused_signer_entry() {
    let dir = TestDir::new("verify-frame-signer-io");
    let mut h = small_history(dir.path());
    h.close();
    let oplog = h.ord().join("oplog");
    let mut bodies = frames(&oplog);
    bodies[0] = b"not a stored record".to_vec();
    write_frames(&oplog, &bodies);
    let mut unused = h.device.key().key_id().0;
    unused[0] ^= 1;
    fs::create_dir(h.ord().join("signers").join(hex::encode(unused))).unwrap();
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 0);
    assert!(reason.contains("damaged"), "{reason}");
}

#[test]
fn later_log_damage_does_not_mask_an_earlier_failure() {
    let dir = TestDir::new("verify-earliest");
    let mut h = small_history(dir.path());
    h.snapshot(&[file("c.txt", b"three")]);
    let first_revision = h.idx().ops()[0].created[0].clone();
    let missing = h.repo().store().object_path(&first_revision);
    h.close();
    fs::remove_file(missing).unwrap();
    let oplog = h.ord().join("oplog");
    let mut bodies = frames(&oplog);
    bodies[3] = b"not a stored record".to_vec();
    write_frames(&oplog, &bodies);
    let (position, reason) = failure(verify_at(&h.root));
    assert_eq!(position, 0);
    assert!(reason.starts_with("missing object"), "{reason}");
}

#[test]
fn agent_runs_verify_and_list_the_agent_signer() {
    let dir = TestDir::new("verify-agent");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    h.run_start(&agent);
    h.snapshot_as(
        Some(&agent),
        op_type::SNAPSHOT,
        &[file("agent.txt", b"by agent")],
    );
    h.save(b"device inside the run");
    h.run_end(&agent);
    // A second run whose wrapper died, closed by the device.
    let dead = h.agent([10; 16], 2);
    let start = h.run_start(&dead);
    h.run_closed(&start);
    let s = h.verify().unwrap();
    assert_eq!(s.operations, 10);
    let kinds: Vec<_> = s.signers.iter().map(|s| s.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            SignerKind::Device,
            SignerKind::Agent { run: vec![9; 16] },
            SignerKind::Agent { run: vec![10; 16] },
        ]
    );
    assert!(render(&s).contains(&format!(
        "    {} agent run {}\n",
        hex::encode(agent.key().key_id().as_bytes()),
        "09".repeat(16)
    )));
    assert_eq!(s.signers[1].delegator, Some(h.device.key().key_id()));
    assert_eq!(s.signers[2].delegator, Some(h.device.key().key_id()));

    // If an agent's delegator is absent from the active device signer list,
    // render still lists the agent with its delegator key prefix so no verified
    // signer is hidden.
    let mut orphan_summary = s.clone();
    orphan_summary
        .signers
        .retain(|signer| signer.kind != SignerKind::Device);
    let orphan_rendered = render(&orphan_summary);
    let delegator_prefix: String = hex::encode(h.device.key().key_id().as_bytes())
        .chars()
        .take(12)
        .collect();
    assert!(
        orphan_rendered.contains(&format!(
            "  {} agent run {} (delegated by {delegator_prefix})\n",
            hex::encode(agent.key().key_id().as_bytes()),
            "09".repeat(16)
        )),
        "{orphan_rendered}"
    );
}

#[test]
fn a_tampered_delegation_fails_at_the_run_start() {
    let dir = TestDir::new("verify-delegation");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    h.run_start(&agent);
    h.snapshot_as(Some(&agent), op_type::SNAPSHOT, &[file("x", b"y")]);
    h.run_end(&agent);
    let path = delegation_path(h.repo(), &[9; 16]);
    let good = fs::read(&path).unwrap();
    let mut bad = good.clone();
    let n = bad.len();
    bad[n - 10] ^= 1;
    fs::write(&path, &bad).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 4);
    assert!(reason.contains("delegation"), "{reason}");

    fs::remove_file(&path).unwrap();
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 4);
    assert!(reason.contains("no delegation file"), "{reason}");

    // A Delegation of another run in this run's place.
    let other = h.agent([11; 16], 8);
    drop(other);
    fs::copy(delegation_path(h.repo(), &[11; 16]), &path).unwrap();
    let (position, _) = failure(h.verify());
    assert_eq!(position, 4);

    fs::write(&path, &good).unwrap();
    h.verify().unwrap();
}

#[test]
fn an_agent_operation_outside_its_window_fails_there() {
    let dir = TestDir::new("verify-window");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 2);
    h.run_start(&agent);
    // Hand-made: the next agent Operation dated two hours ahead.
    let view = h.idx().current_view().unwrap().clone();
    let Signer::Agent {
        key,
        delegation_id,
        run,
        ..
    } = &agent
    else {
        unreachable!()
    };
    let rec = LocalOperationRecord {
        operation_type: op_type::RUN_END,
        repository: h.repo().config().repository.to_vec(),
        signer: key.key_id(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run.to_vec()),
        previous: h.idx().head(&key.key_id()).unwrap().to_vec(),
        inputs: vec![view.clone()],
        outputs: vec![view],
        client_time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock)
            + 2 * 3_600_000,
    };
    h.append_raw(Some(&agent), &rec);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 5);
    assert!(
        reason.contains("outside its delegation's window"),
        "{reason}"
    );
}

#[test]
fn a_delegation_signed_by_an_agent_key_fails_at_its_run_start() {
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope};
    let dir = TestDir::new("verify-subagent");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    h.run_start(&agent);
    // The agent, holding its own key, delegates to a key of its own making.
    let sub = KeyPair::generate(Profile::Default).unwrap();
    let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
    let record = DelegationRecord {
        delegator: agent.key().key_id(),
        agent_public_key: sub.public().clone(),
        workload: b"local:sub".to_vec(),
        agent_run: vec![12; 16],
        scopes: vec![DelegationScope {
            repository: h.repo().config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now - 1000,
        expiry: now + 3_600_000,
    };
    let delegation = SignedRecord::sign(&record, agent.key(), Profile::Default).unwrap();
    let path = delegation_path(h.repo(), &[12; 16]);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        StoredRecord::from_signed(&delegation).encode().unwrap(),
    )
    .unwrap();
    let delegation_id = delegation.entry_id(h.alg());
    let sub = Signer::Agent {
        key: sub,
        delegation,
        delegation_id,
        run: [12; 16],
    };
    h.run_start(&sub);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 5);
    assert!(reason.contains("from an agent key"), "{reason}");
}

#[test]
fn a_later_forged_agent_claim_by_the_device_key_fails_at_itself() {
    let dir = TestDir::new("verify-forged-role");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    h.run_start(&agent);
    h.run_end(&agent);
    h.verify().unwrap();
    let Signer::Agent { delegation_id, .. } = &agent else {
        unreachable!()
    };
    // Claims the device key as signer, with the run's agent fields, but is
    // signed by the agent key: the device never signed it.
    let device = h.device.key().key_id();
    let view = h.idx().current_view().unwrap().clone();
    let rec = LocalOperationRecord {
        operation_type: op_type::RUN_END,
        repository: h.repo().config().repository.to_vec(),
        signer: device,
        delegation: Some(delegation_id.clone()),
        agent_run: Some(vec![9; 16]),
        previous: h.idx().head(&device).unwrap().to_vec(),
        inputs: vec![view.clone()],
        outputs: vec![view],
        client_time: 0,
    };
    h.append_raw(Some(&agent), &rec);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 6, "{reason}");
    assert!(!reason.contains("from an agent key"), "{reason}");
}

#[test]
fn a_run_end_after_the_run_was_closed_fails_at_the_end() {
    let dir = TestDir::new("verify-closed");
    let mut h = small_history(dir.path());
    let agent = h.agent([9; 16], 8);
    let start = h.run_start(&agent);
    h.run_closed(&start);
    h.verify().unwrap();
    h.run_end(&agent);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 6);
    assert!(reason.contains("isn't open"), "{reason}");
}

#[test]
fn an_undo_naming_no_earlier_operation_fails_there() {
    let dir = TestDir::new("verify-undo");
    let mut h = small_history(dir.path());
    let target = h.idx().undo_target().unwrap().op_id.clone();
    h.undo_op(&target);
    h.verify().unwrap();
    let key = h.device.key().key_id();
    let view = h.idx().current_view().unwrap().clone();
    let rec = LocalOperationRecord {
        operation_type: op_type::UNDO,
        repository: h.repo().config().repository.to_vec(),
        signer: key,
        delegation: None,
        agent_run: None,
        previous: h.idx().head(&key).unwrap().to_vec(),
        inputs: vec![view.clone(), ObjectId::of_encoded(h.alg(), b"nothing")],
        outputs: vec![view],
        client_time: 0,
    };
    h.append_raw(None, &rec);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 5);
    assert!(reason.contains("names no earlier operation"), "{reason}");
}

#[test]
fn a_view_chain_break_fails_at_the_operation_that_breaks_it() {
    let dir = TestDir::new("verify-view-chain");
    let mut h = small_history(dir.path());
    let key = h.device.key().key_id();
    // Inputs that name the init View instead of the current one.
    let first_view = h.idx().ops()[0].output_view.clone();
    let rec = LocalOperationRecord {
        operation_type: op_type::RESCUE,
        repository: h.repo().config().repository.to_vec(),
        signer: key,
        delegation: None,
        agent_run: None,
        previous: h.idx().head(&key).unwrap().to_vec(),
        inputs: vec![first_view.clone()],
        outputs: vec![first_view, h.idx().ops()[1].created[0].clone()],
        client_time: 0,
    };
    h.append_raw(None, &rec);
    let (position, reason) = failure(h.verify());
    assert_eq!(position, 4);
    assert!(reason.contains("input view"), "{reason}");
}

#[test]
fn a_clean_read_only_repository_verifies() {
    let dir = TestDir::new("verify-read-only-files");
    let mut h = small_history(dir.path());
    h.close();
    let _restore = readonly_files(&h.ord());
    let s = verify_at(&h.root).unwrap();
    assert_eq!(s.operations, 4);
}

struct WritableAgain(Vec<(std::path::PathBuf, fs::Permissions)>);

impl Drop for WritableAgain {
    fn drop(&mut self) {
        for (path, permissions) in &self.0 {
            let _ = fs::set_permissions(path, permissions.clone());
        }
    }
}

fn readonly_files(dir: &Path) -> WritableAgain {
    let paths: Vec<_> = listing(dir)
        .into_iter()
        .map(|(path, _)| {
            let permissions = fs::metadata(&path).unwrap().permissions();
            (path, permissions)
        })
        .collect();
    for (path, _) in &paths {
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions).unwrap();
    }
    WritableAgain(paths)
}

#[test]
fn ord_verify_takes_only_the_read_lock_and_writes_nothing() {
    let ord = OrdHarness::shared("verify-readonly");
    let mut h = small_history(&ord.work());
    h.close();
    let before = listing(&h.ord());
    // Two readers at once: a held read lock doesn't stop `ord verify`.
    let held = Repo::open(&h.root, LockMode::Read).unwrap();
    let out = ord.run(["verify"]);
    assert_eq!(out.status.code(), Some(0));
    drop(held);
    assert_eq!(listing(&h.ord()), before);
}

#[test]
fn parallel_verify_reports_earliest_failing_operation_across_corrupted_batches() {
    let dir = TestDir::new("verify-parallel-earliest-op");
    let mut h = Hist::new(dir.path(), HashAlgorithm::Sha384, Profile::Default);
    h.init();

    // Operation 1: snapshot with 12 files (> PARALLEL_OBJECT_THRESHOLD).
    let op1_files: Vec<_> = (0u8..12)
        .map(|i| file(&format!("op1-{i:02}.txt"), &[i; 32]))
        .collect();
    h.snapshot(&op1_files);

    // Operation 2: snapshot with 12 different files.
    let op2_files: Vec<_> = (0u8..12)
        .map(|i| file(&format!("op2-{i:02}.txt"), &[i.wrapping_add(100); 32]))
        .collect();
    h.snapshot(&op2_files);

    // Corrupt/remove multiple blobs in BOTH operation 1 and operation 2.
    let op1_bad_a = pqvcs_kernel::object::Blob {
        content: vec![3; 32],
    }
    .encode()
    .unwrap();
    let op1_bad_b = pqvcs_kernel::object::Blob {
        content: vec![9; 32],
    }
    .encode()
    .unwrap();
    let op2_bad = pqvcs_kernel::object::Blob {
        content: vec![105; 32],
    }
    .encode()
    .unwrap();
    let id1_a = ObjectId::of_encoded(HashAlgorithm::Sha384, &op1_bad_a);
    let id1_b = ObjectId::of_encoded(HashAlgorithm::Sha384, &op1_bad_b);
    let id2 = ObjectId::of_encoded(HashAlgorithm::Sha384, &op2_bad);

    fs::remove_file(h.repo().store().object_path(&id1_a)).unwrap();
    fs::write(h.repo().store().object_path(&id1_b), b"tampered").unwrap();
    fs::remove_file(h.repo().store().object_path(&id2)).unwrap();

    // Operation 1 must always be reported (never operation 2), and within
    // operation 1 the deterministic frontier order must report id1_b first
    // (entries are popped LIFO, so op1-09 precedes op1-03).
    let expected_reason = format!("object {} doesn't hash to its ID", id1_b.render());
    for _ in 0..5 {
        let (position, reason) = failure(h.verify());
        assert_eq!(position, 1);
        assert_eq!(reason, expected_reason);
    }
}

/// Every path under `dir` with its bytes.
fn listing(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            } else {
                out.push((e.path(), fs::read(e.path()).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn verify_passes_scoped_agent_run_and_fails_on_forged_uncovered_or_denied_path() {
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope};

    fn scoped_agent(h: &Hist, run: [u8; 16], patterns: Vec<Vec<u8>>) -> Signer {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
        let record = DelegationRecord {
            delegator: h.device.key().key_id(),
            agent_public_key: key.public().clone(),
            workload: b"local:scoped".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: h.repo().config().repository.to_vec(),
                patterns,
                actions: vec![ActionType::Land],
            }],
            not_before: now - 1000,
            expiry: now + 3_600_000,
        };
        let delegation = SignedRecord::sign(&record, h.device.key(), Profile::Default).unwrap();
        let path = delegation_path(h.repo(), &run);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            StoredRecord::from_signed(&delegation).encode().unwrap(),
        )
        .unwrap();
        let delegation_id = delegation.entry_id(h.alg());
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        }
    }

    fn base_hist(root: &Path) -> Hist {
        let mut h = Hist::new(root, HashAlgorithm::Sha384, Profile::Default);
        h.init();
        h.snapshot(&[file("a.txt", b"one")]);
        h.save(b"first");
        h
    }

    // 1. Valid scoped agent run passes verify.
    let dir_ok = TestDir::new("verify-scope-ok");
    let mut h_ok = base_hist(dir_ok.path());
    let agent_ok = scoped_agent(
        &h_ok,
        [0x41; 16],
        vec![b"docs/**".to_vec(), b"!docs/secret.md".to_vec()],
    );
    h_ok.run_start(&agent_ok);
    h_ok.snapshot_as(
        Some(&agent_ok),
        op_type::SNAPSHOT,
        &[
            file("a.txt", b"one"),
            (
                b"docs".to_vec(),
                Item::Dir(vec![(b"guide.md".to_vec(), b"allowed\n".to_vec())]),
            ),
        ],
    );
    h_ok.run_end(&agent_ok);
    h_ok.verify().unwrap();

    fn forge_agent_snapshot(h: &mut Hist, agent: &Signer, items: &[(Vec<u8>, Item)]) {
        let before_view_id = h.idx().current_view().unwrap().clone();
        let before_view = h.view();
        let current: pqvcs_kernel::history::Change = h.get(&before_view.working_copy);
        let rev = h.put(&pqvcs_kernel::history::Change {
            predecessors: vec![before_view.working_copy.clone()],
            tree: h.tree(items),
            time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock),
            ..current
        });
        let after_view =
            pqvcs_kernel::history::View::new(rev.clone(), before_view.branches().to_vec()).unwrap();
        // Normal recording must now fail closed with AgentScopeViolation.
        let err = h
            .record(
                Some(agent),
                op_type::SNAPSHOT,
                &after_view,
                std::slice::from_ref(&rev),
                None,
            )
            .unwrap_err();
        assert!(
            matches!(err, CliError::AgentScopeViolation { .. }),
            "expected AgentScopeViolation, got {err:?}"
        );
        // Forge the frame directly into the oplog to test offline `ord verify`.
        let after_view_id = h.put(&after_view);
        let Signer::Agent {
            key,
            delegation_id,
            run,
            ..
        } = agent
        else {
            unreachable!()
        };
        let rec = LocalOperationRecord {
            operation_type: op_type::SNAPSHOT,
            repository: h.repo().config().repository.to_vec(),
            signer: key.key_id(),
            delegation: Some(delegation_id.clone()),
            agent_run: Some(run.to_vec()),
            previous: h.idx().head(&key.key_id()).unwrap().to_vec(),
            inputs: vec![before_view_id],
            outputs: vec![after_view_id, rev],
            client_time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock),
        };
        h.append_raw(Some(agent), &rec);
    }

    // 2. Forged agent snapshot touching an uncovered path fails at exact op position.
    let dir_uncovered = TestDir::new("verify-scope-uncovered");
    let mut h_uncovered = base_hist(dir_uncovered.path());
    let agent_bad = scoped_agent(&h_uncovered, [0x42; 16], vec![b"docs/**".to_vec()]);
    h_uncovered.run_start(&agent_bad); // position 3
    forge_agent_snapshot(
        &mut h_uncovered,
        &agent_bad,
        &[file("a.txt", b"one"), file("Cargo.toml", b"tampered\n")],
    ); // position 4
    h_uncovered.run_end(&agent_bad); // position 5
    let (position, reason) = failure(h_uncovered.verify());
    assert_eq!(position, 4, "{reason}");
    assert!(reason.contains("Cargo.toml"), "{reason}");

    // 3. Forged agent snapshot touching a denied path fails at exact op position.
    let dir_denied = TestDir::new("verify-scope-denied");
    let mut h_denied = base_hist(dir_denied.path());
    let agent_denied = scoped_agent(
        &h_denied,
        [0x43; 16],
        vec![b"docs/**".to_vec(), b"!docs/secret.md".to_vec()],
    );
    h_denied.run_start(&agent_denied); // position 3
    forge_agent_snapshot(
        &mut h_denied,
        &agent_denied,
        &[
            file("a.txt", b"one"),
            (
                b"docs".to_vec(),
                Item::Dir(vec![(b"secret.md".to_vec(), b"leaked\n".to_vec())]),
            ),
        ],
    ); // position 4
    h_denied.run_end(&agent_denied); // position 5
    let (position, reason) = failure(h_denied.verify());
    assert_eq!(position, 4, "{reason}");
    assert!(reason.contains("docs/secret.md"), "{reason}");
}

#[test]
fn verify_rejects_crafted_agent_branch_and_revision_scope_violations() {
    use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
    use pqvcs_kernel::history::{Change, ChangeId, View};
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope};

    fn scoped_agent(h: &Hist, run: [u8; 16], patterns: Vec<Vec<u8>>) -> Signer {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
        let record = DelegationRecord {
            delegator: h.device.key().key_id(),
            agent_public_key: key.public().clone(),
            workload: b"local:scoped".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: h.repo().config().repository.to_vec(),
                patterns,
                actions: vec![ActionType::Land],
            }],
            not_before: now - 1000,
            expiry: now + 3_600_000,
        };
        let delegation = SignedRecord::sign(&record, h.device.key(), Profile::Default).unwrap();
        let path = delegation_path(h.repo(), &run);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            StoredRecord::from_signed(&delegation).encode().unwrap(),
        )
        .unwrap();
        let delegation_id = delegation.entry_id(h.alg());
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        }
    }

    for (idx, operation_type) in [
        op_type::GIT_IMPORT,
        op_type::MERGE,
        op_type::REBASE,
        op_type::DUPLICATE,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = TestDir::new(&format!("verify-branch-scope-{idx}"));
        let mut h = Hist::new(dir.path(), HashAlgorithm::Sha384, Profile::Default);
        h.init();
        h.snapshot(&[(
            b"src".to_vec(),
            Item::Dir(vec![(b"main.rs".to_vec(), b"fn main() {}\n".to_vec())]),
        )]);
        h.save(b"baseline");

        let agent = scoped_agent(
            &h,
            [0x50 + u8::try_from(idx).unwrap(); 16],
            vec![b"src/**".to_vec(), b"!secret/**".to_vec()],
        );
        h.run_start(&agent); // position 3

        // Keep working_copy completely unchanged, but add a new branch `probe`
        // whose revision touches denied path `secret/note.txt`.
        let before_view_id = h.idx().current_view().unwrap().clone();
        let before_view = h.view();
        let main_tip = before_view
            .branches()
            .iter()
            .find(|(name, _)| name.as_slice() == b"main")
            .unwrap()
            .1
            .clone();
        let probe_tree = h.tree(&[
            (
                b"src".to_vec(),
                Item::Dir(vec![(b"main.rs".to_vec(), b"fn main() {}\n".to_vec())]),
            ),
            (
                b"secret".to_vec(),
                Item::Dir(vec![(b"note.txt".to_vec(), b"leaked\n".to_vec())]),
            ),
        ]);
        let probe_rev = h.put(&Change {
            id: ChangeId::random().unwrap(),
            parents: vec![main_tip],
            predecessors: vec![],
            tree: probe_tree,
            description: b"out-of-scope branch commit".to_vec(),
            time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock),
        });
        let mut branches = before_view.branches().to_vec();
        branches.push((b"probe".to_vec(), probe_rev.clone()));
        let after_view = View::new(before_view.working_copy.clone(), branches).unwrap();

        let created = if operation_type == op_type::GIT_IMPORT {
            let sync = GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Unborn(b"refs/heads/main".to_vec()),
                vec![],
                vec![],
                vec![probe_rev.clone()],
            )
            .unwrap();
            vec![h.put(&sync)]
        } else {
            vec![probe_rev.clone()]
        };

        // Normal recording must reject the out-of-scope operation before appending.
        let err = h
            .record(Some(&agent), operation_type, &after_view, &created, None)
            .unwrap_err();
        assert!(
            matches!(err, CliError::AgentScopeViolation { .. }),
            "expected AgentScopeViolation for op_type {operation_type}, got {err:?}"
        );

        // Forge the operation directly into the oplog to verify `ord verify` catches it.
        let after_view_id = h.put(&after_view);
        let Signer::Agent {
            key,
            delegation_id,
            run,
            ..
        } = &agent
        else {
            unreachable!()
        };
        let mut outputs = vec![after_view_id];
        outputs.extend(created);
        let rec = LocalOperationRecord {
            operation_type,
            repository: h.repo().config().repository.to_vec(),
            signer: key.key_id(),
            delegation: Some(delegation_id.clone()),
            agent_run: Some(run.to_vec()),
            previous: h.idx().head(&key.key_id()).unwrap().to_vec(),
            inputs: vec![before_view_id],
            outputs,
            client_time: pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock),
        };
        h.append_raw(Some(&agent), &rec); // position 4
        h.run_end(&agent); // position 5

        let (position, reason) = failure(h.verify());
        assert_eq!(position, 4, "op_type {operation_type}: {reason}");
        assert!(
            reason.contains("secret/note.txt"),
            "op_type {operation_type}: {reason}"
        );
    }
}

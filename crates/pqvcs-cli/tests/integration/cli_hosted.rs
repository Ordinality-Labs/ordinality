//! CLI integration tests for explicit hosted enrollment pins and sync gating.

use std::fs;

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord};
use pqvcs_server_core::change_proof::canonical_policy_digest;
use pqvcs_server_core::hosted_enrollment::{HostedPolicyPin, LocalEnrollmentPin, SyncHealth};
use pqvcs_server_core::policy::{Policy, Rule, Voter};
use pqvcs_server_core::rec_codec::put_b;

use crate::common::Sor;

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

fn hex16(byte: u8) -> String {
    hex::encode([byte; 16])
}

fn hex48(byte: u8) -> String {
    hex::encode([byte; 48])
}

fn enrollment_args(verb: &str) -> Vec<String> {
    enrollment_args_for(verb, [4; 48])
}

fn enrollment_args_for(verb: &str, publisher: [u8; 48]) -> Vec<String> {
    let mut out = vec![
        "hosted".to_owned(),
        verb.to_owned(),
        "--team".to_owned(),
        hex16(1),
        "--authority-journal".to_owned(),
        hex16(2),
        "--target-log".to_owned(),
        hex16(3),
        "--target".to_owned(),
        "refs/heads/main".to_owned(),
        "--trusted-policy-publisher".to_owned(),
        hex::encode(publisher),
        "--witness-roster-digest".to_owned(),
        hex48(5),
    ];
    for grant in [
        "enrolled-reader",
        "policy-publisher",
        "witness-submitter",
        "evidence-writer",
        "evidence-reader",
        "exporter",
    ] {
        out.push("--grant".to_owned());
        out.push(grant.to_owned());
    }
    for transfer in [
        "policy-distribution",
        "witness-operations",
        "evidence-retention",
    ] {
        out.push("--transfer".to_owned());
        out.push(transfer.to_owned());
    }
    for evidence in [
        "enrollment-metadata",
        "policy-releases",
        "accepted-proof-bytes",
        "witness-evidence",
    ] {
        out.push("--evidence".to_owned());
        out.push(evidence.to_owned());
    }
    out.push("--retention-ms".to_owned());
    out.push("30000".to_owned());
    out.push("--cancellation-export-ms".to_owned());
    out.push("5000".to_owned());
    out
}

fn init() -> Sor {
    let sor = Sor::new("hosted-enrollment");
    let init = sor.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    sor
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn preview_digest(output: &str) -> String {
    output
        .lines()
        .find_map(|line| line.strip_prefix("preview_digest = "))
        .unwrap()
        .to_owned()
}

#[test]
fn hosted_preview_discloses_exact_scope_and_writes_nothing() {
    let sor = init();
    let pin = sor.work().join(".sor/hosted-enrollment");
    let before = fs::read_dir(sor.work().join(".sor"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();

    let out = sor.run(enrollment_args("preview"));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    for expected in [
        "hosted enrollment preview\n",
        "preview_digest = ",
        "team = 01010101010101010101010101010101\n",
        "repository = ",
        "repository_format = 1\n",
        "hash_algorithm = sha384\n",
        "signature_profile = pqvcs-profile-default-v1\n",
        "authority_journal = 02020202020202020202020202020202\n",
        "target_log = 03030303030303030303030303030303\n",
        "trusted_policy_publisher = 040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404\n",
        "requested_grants = enrolled-reader,policy-publisher,witness-submitter,evidence-writer,evidence-reader,exporter\n",
        "transfer_choices = policy-distribution,witness-operations,evidence-retention\n",
        "evidence_classes = enrollment-metadata,policy-releases,accepted-proof-bytes,witness-evidence\n",
        "retention_ms = 30000\n",
        "cancellation_export_ms = 5000\n",
    ] {
        assert!(stdout.contains(expected), "missing {expected}: {stdout}");
    }
    assert!(!pin.exists());
    let after = fs::read_dir(sor.work().join(".sor"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(after, before);

    let mut json_args = enrollment_args("preview");
    json_args.push("--json".to_owned());
    let json = sor.run(json_args);
    assert_eq!(json.status.code(), Some(0), "{}", text(&json.stderr));
    assert!(text(&json.stdout).starts_with(
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"hosted preview\",\"ok\":true,\"data\":{\"schema\":\"ordinality.hosted-enrollment-preview.v1\""
    ));
    assert!(!pin.exists());
}

#[test]
fn hosted_enroll_requires_exact_approval_digest_and_is_inert_on_retry() {
    let sor = init();
    let pin = sor.work().join(".sor/hosted-enrollment");
    let preview = sor.run(enrollment_args("preview"));
    let digest = preview_digest(&text(&preview.stdout));

    let mut wrong = enrollment_args("enroll");
    wrong.push("--approve-digest".to_owned());
    wrong.push(hex48(0));
    let wrong = sor.run(wrong);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(text(&wrong.stderr).contains("approval does not pin the exact preview"));
    assert!(!pin.exists());

    let mut enroll = enrollment_args("enroll");
    enroll.push("--approve-digest".to_owned());
    enroll.push(digest);
    let first = sor.run(enroll.clone());
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    assert_eq!(
        text(&first.stdout),
        "hosted enrollment pinned; sync enabled\n"
    );
    assert!(pin.is_file());
    let pinned = fs::read(&pin).unwrap();

    let retry = sor.run(enroll);
    assert_eq!(retry.status.code(), Some(0), "{}", text(&retry.stderr));
    assert_eq!(text(&retry.stdout), "hosted enrollment already pinned\n");
    assert_eq!(fs::read(&pin).unwrap(), pinned);

    let status = sor.run(["hosted", "status", "--json"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let stdout = text(&status.stdout);
    assert!(stdout.contains("\"command\":\"hosted status\""), "{stdout}");
    assert!(stdout.contains("\"sync_enabled\":true"), "{stdout}");
    assert!(stdout.contains("\"active_policy\":null"), "{stdout}");
    assert!(
        stdout.contains("\"last_sync\":\"never-synced\""),
        "{stdout}"
    );
}

#[test]
fn hosted_disable_sync_preserves_local_cli_and_offline_proof_verification() {
    let sor = init();
    let preview = sor.run(enrollment_args("preview"));
    let digest = preview_digest(&text(&preview.stdout));
    let mut enroll = enrollment_args("enroll");
    enroll.push("--approve-digest".to_owned());
    enroll.push(digest);
    assert!(sor.run(enroll).status.success());

    let verify_before = sor.run(["verify", "--json"]);
    assert_eq!(
        verify_before.status.code(),
        Some(0),
        "{}",
        text(&verify_before.stderr)
    );
    let proof = sor.work().join("positive.ocp");
    fs::write(&proof, POSITIVE_BUNDLE).unwrap();

    let pin_path = sor.work().join(".sor/hosted-enrollment");
    let mut pinned = LocalEnrollmentPin::decode(&fs::read(&pin_path).unwrap()).unwrap();
    let active_policy = HostedPolicyPin {
        policy_id: [8; 48],
        epoch: 3,
        digest: [42; 48],
    };
    pinned.activate_policy(active_policy).unwrap();
    pinned.record_sync_health(SyncHealth::Synced);
    fs::write(&pin_path, pinned.encode_vec().unwrap()).unwrap();

    let disabled = sor.run(["hosted", "disable-sync"]);
    assert_eq!(
        disabled.status.code(),
        Some(0),
        "{}",
        text(&disabled.stderr)
    );
    assert_eq!(
        text(&disabled.stdout),
        "hosted sync disabled; local policy and proofs unchanged\n"
    );
    let status = sor.run(["hosted", "status"]);
    assert!(text(&status.stdout).contains("sync_enabled = false"));
    let after_disable = LocalEnrollmentPin::decode(&fs::read(&pin_path).unwrap()).unwrap();
    assert_eq!(after_disable.active_policy, Some(active_policy));
    assert_eq!(after_disable.last_sync, SyncHealth::Synced);
    assert!(!after_disable.sync_enabled);

    let verify_after = sor.run(["verify", "--json"]);
    assert_eq!(
        verify_after.status.code(),
        Some(0),
        "{}",
        text(&verify_after.stderr)
    );
    assert_eq!(verify_after.stdout, verify_before.stdout);

    let unenrolled = sor.dir().join("unenrolled-verifier");
    fs::create_dir(&unenrolled).unwrap();
    fs::copy(&proof, unenrolled.join("exported-proof.ocp")).unwrap();
    assert!(!unenrolled.join(".sor").exists());
    let proof_verify = sor
        .command_in(
            &unenrolled,
            ["proof", "verify", "exported-proof.ocp", "--json"],
        )
        .output()
        .unwrap();
    assert_eq!(
        proof_verify.status.code(),
        Some(0),
        "{}",
        text(&proof_verify.stderr)
    );
    assert!(text(&proof_verify.stdout).contains("\"accepted\":true"));
    assert!(text(&proof_verify.stdout).contains("\"code\":\"OK\""));

    let enabled = sor.run(["hosted", "enable-sync"]);
    assert_eq!(enabled.status.code(), Some(0), "{}", text(&enabled.stderr));
    assert!(text(&sor.run(["hosted", "status"]).stdout).contains("sync_enabled = true"));
}

#[test]
fn hosted_enroll_refuses_to_replace_a_different_pin() {
    let sor = init();
    let preview = sor.run(enrollment_args("preview"));
    let digest = preview_digest(&text(&preview.stdout));
    let mut enroll = enrollment_args("enroll");
    enroll.push("--approve-digest".to_owned());
    enroll.push(digest);
    assert!(sor.run(enroll).status.success());

    let second_preview_args = enrollment_args("preview")
        .into_iter()
        .map(|arg| {
            if arg == "30000" {
                "30001".to_owned()
            } else {
                arg
            }
        })
        .collect::<Vec<_>>();
    let second_preview = sor.run(second_preview_args);
    let second_digest = preview_digest(&text(&second_preview.stdout));
    let mut second = enrollment_args("enroll")
        .into_iter()
        .map(|arg| {
            if arg == "30000" {
                "30001".to_owned()
            } else {
                arg
            }
        })
        .collect::<Vec<_>>();
    second.push("--approve-digest".to_owned());
    second.push(second_digest);
    let out = sor.run(second);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("refusing to replace"));
}

fn repository_id(sor: &Sor) -> [u8; 16] {
    let config = fs::read_to_string(sor.work().join(".sor/config")).unwrap();
    let text = config
        .lines()
        .find_map(|line| line.strip_prefix("repository = "))
        .unwrap();
    let mut out = [0u8; 16];
    hex::decode_to_slice(text, &mut out).unwrap();
    out
}

fn write_publisher_key(sor: &Sor, key: &KeyPair) {
    let path = sor
        .work()
        .join(".sor/signers")
        .join(hex::encode(key.key_id().as_bytes()));
    let bytes = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .unwrap();
    fs::write(path, bytes).unwrap();
}

fn enroll_for_publisher(sor: &Sor, key: &KeyPair) {
    let preview = sor.run(enrollment_args_for("preview", *key.key_id().as_bytes()));
    let digest = preview_digest(&text(&preview.stdout));
    let mut enroll = enrollment_args_for("enroll", *key.key_id().as_bytes());
    enroll.push("--approve-digest".to_owned());
    enroll.push(digest);
    assert_eq!(sor.run(enroll).status.code(), Some(0));
    write_publisher_key(sor, key);
}

struct ReleaseFixture<'a> {
    key: &'a KeyPair,
    team_id: [u8; 16],
    target: Vec<u8>,
    epoch: u64,
    fill: u8,
    predecessor: Option<[u8; 48]>,
    name: &'a str,
}

fn strict_typed_pk() -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, b"ML-DSA-87").unwrap();
    put_b(&mut out, &vec![1; 2_592]).unwrap();
    out
}

fn canonical_policy_bytes(fill: u8) -> Vec<u8> {
    Policy {
        domain: [1; 16],
        repo: None,
        epoch: 0,
        previous: Vec::new(),
        proposer_account: [10; 16],
        proposer_key: [17; 48],
        update_threshold: 1,
        voters: vec![Voter {
            account: [20; 16],
            typed_pk: strict_typed_pk(),
            role: 1,
        }],
        e5_human: 1,
        e5_agent: 2,
        wait_enabled: false,
        max_requests: 8,
        request_lifetime_ms: 3_600_000,
        rules: vec![
            Rule::Grant {
                purpose: 1,
                account: [30; 16],
                pattern: format!("src/{fill}/**").into_bytes(),
                effect: 1,
            },
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 1,
            },
        ],
    }
    .encode()
    .unwrap()
}

fn write_release_with(sor: &Sor, repository: [u8; 16], fixture: ReleaseFixture<'_>) -> [u8; 48] {
    let policy_bytes = canonical_policy_bytes(fixture.fill);
    let digest = canonical_policy_digest(&policy_bytes);
    let record = HostedPolicyRelease {
        team_id: fixture.team_id.to_vec(),
        repository: repository.to_vec(),
        branch_or_target: fixture.target,
        policy_id: vec![8; 48],
        epoch: fixture.epoch,
        version: fixture.epoch,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: fixture
            .predecessor
            .map_or_else(Vec::new, |digest| digest.to_vec()),
        policy_bytes,
    };
    let signed = SignedRecord::sign(&record, fixture.key, Profile::Default).unwrap();
    let bytes = StoredRecord::from_signed(&signed).encode().unwrap();
    fs::write(sor.work().join(fixture.name), bytes).unwrap();
    digest
}

fn write_release(
    sor: &Sor,
    key: &KeyPair,
    repository: [u8; 16],
    epoch: u64,
    fill: u8,
    predecessor: Option<[u8; 48]>,
    name: &str,
) -> [u8; 48] {
    write_release_with(
        sor,
        repository,
        ReleaseFixture {
            key,
            team_id: [1; 16],
            target: b"refs/heads/main".to_vec(),
            epoch,
            fill,
            predecessor,
            name,
        },
    )
}

fn import_release(sor: &Sor, name: &str) -> std::process::Output {
    sor.run(["hosted", "policy-import", name])
}

fn imported_policy_pin(sor: &Sor) -> HostedPolicyPin {
    let bytes = fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap();
    LocalEnrollmentPin::decode(&bytes)
        .unwrap()
        .active_policy
        .unwrap()
}

#[test]
fn hosted_policy_import_activates_verified_chain_and_replay_is_inert() {
    let sor = init();
    let key = KeyPair::generate(Profile::Default).unwrap();
    enroll_for_publisher(&sor, &key);
    let repository = repository_id(&sor);

    let p0 = write_release(&sor, &key, repository, 0, 10, None, "policy-p0.bin");
    let out = import_release(&sor, "policy-p0.bin");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("hosted policy preview: epoch none -> 0"));
    assert!(text(&out.stdout).contains("hosted policy activated: epoch 0"));
    assert_eq!(
        imported_policy_pin(&sor),
        HostedPolicyPin {
            policy_id: [8; 48],
            epoch: 0,
            digest: p0,
        }
    );

    let p1 = write_release(&sor, &key, repository, 1, 11, Some(p0), "policy-p1.bin");
    let out = import_release(&sor, "policy-p1.bin");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("hosted policy preview: epoch 0 -> 1"));
    assert!(text(&out.stdout).contains("rule_delta = rules added=[grant"));
    assert!(text(&out.stdout).contains("pattern=\"src/11/**\""));
    assert!(text(&out.stdout).contains("removed=[grant"));
    assert_eq!(
        imported_policy_pin(&sor),
        HostedPolicyPin {
            policy_id: [8; 48],
            epoch: 1,
            digest: p1,
        }
    );
    let staged = sor.work().join(".sor/hosted-policy").join(hex::encode(p1));
    assert!(staged.is_file());

    let pin_before = fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap();
    let replay = import_release(&sor, "policy-p1.bin");
    assert_eq!(replay.status.code(), Some(0), "{}", text(&replay.stderr));
    assert!(text(&replay.stdout).contains("hosted policy already active"));
    assert_eq!(
        fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap(),
        pin_before
    );
}

#[test]
fn hosted_policy_import_refuses_rollback_fork_gap_and_untrusted_signature() {
    let sor = init();
    let key = KeyPair::generate(Profile::Default).unwrap();
    enroll_for_publisher(&sor, &key);
    let repository = repository_id(&sor);
    let p0 = write_release(&sor, &key, repository, 0, 10, None, "policy-p0.bin");
    assert!(import_release(&sor, "policy-p0.bin").status.success());
    let p1 = write_release(&sor, &key, repository, 1, 11, Some(p0), "policy-p1.bin");
    assert!(import_release(&sor, "policy-p1.bin").status.success());
    let pin_before = fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap();

    for (name, expected) in [
        ("policy-p0.bin", "ERR_HOSTED_POLICY_ROLLBACK"),
        ("policy-fork.bin", "ERR_HOSTED_POLICY_FORK"),
        ("policy-gap.bin", "ERR_HOSTED_POLICY_CHAIN_GAP"),
    ] {
        if name == "policy-fork.bin" {
            write_release(&sor, &key, repository, 1, 12, Some(p0), name);
        }
        if name == "policy-gap.bin" {
            write_release(&sor, &key, repository, 3, 13, Some(p1), name);
        }
        let out = import_release(&sor, name);
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(
            text(&out.stderr).contains(expected),
            "{} missing in {}",
            expected,
            text(&out.stderr)
        );
        assert_eq!(
            fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap(),
            pin_before
        );
    }

    let wrong_key = KeyPair::generate(Profile::Default).unwrap();
    write_release(
        &sor,
        &wrong_key,
        repository,
        2,
        14,
        Some(p1),
        "policy-wrong-signer.bin",
    );
    let out = import_release(&sor, "policy-wrong-signer.bin");
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("ERR_HOSTED_POLICY_WRONG_SIGNER"));
    assert_eq!(
        fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap(),
        pin_before
    );

    let cross_team_digest = write_release_with(
        &sor,
        repository,
        ReleaseFixture {
            key: &key,
            team_id: [2; 16],
            target: b"refs/heads/main".to_vec(),
            epoch: 2,
            fill: 16,
            predecessor: Some(p1),
            name: "policy-cross-team.bin",
        },
    );
    let out = import_release(&sor, "policy-cross-team.bin");
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("ERR_HOSTED_POLICY_RELEASE_BINDING"));
    assert_eq!(
        fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap(),
        pin_before
    );
    assert!(
        !sor.work()
            .join(".sor/hosted-policy")
            .join(hex::encode(cross_team_digest))
            .exists(),
        "cross-team release must not be staged"
    );

    write_release_with(
        &sor,
        repository,
        ReleaseFixture {
            key: &key,
            team_id: [1; 16],
            target: b"refs/heads/other".to_vec(),
            epoch: 2,
            fill: 15,
            predecessor: Some(p1),
            name: "policy-wrong-target.bin",
        },
    );
    let out = import_release(&sor, "policy-wrong-target.bin");
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("ERR_HOSTED_POLICY_RELEASE_BINDING"));
    assert_eq!(
        fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap(),
        pin_before
    );

    let mut corrupted = fs::read(sor.work().join("policy-p1.bin")).unwrap();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 1;
    fs::write(sor.work().join("policy-corrupt.bin"), corrupted).unwrap();
    let out = import_release(&sor, "policy-corrupt.bin");
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("invalid signed policy release"));
    assert_eq!(
        fs::read(sor.work().join(".sor/hosted-enrollment")).unwrap(),
        pin_before
    );
}

#[test]
fn hosted_policy_import_recovers_interrupted_staging_without_marking_sync_current() {
    let sor = init();
    let key = KeyPair::generate(Profile::Default).unwrap();
    enroll_for_publisher(&sor, &key);
    let repository = repository_id(&sor);
    let p0 = write_release(&sor, &key, repository, 0, 10, None, "policy-p0.bin");
    assert!(import_release(&sor, "policy-p0.bin").status.success());
    let p1 = write_release(&sor, &key, repository, 1, 11, Some(p0), "policy-p1.bin");

    let pin_path = sor.work().join(".sor/hosted-enrollment");
    let mut pinned = LocalEnrollmentPin::decode(&fs::read(&pin_path).unwrap()).unwrap();
    pinned.record_sync_health(SyncHealth::Unavailable);
    fs::write(&pin_path, pinned.encode_vec().unwrap()).unwrap();

    // Simulate a client restart after the fully verified release was staged but
    // before the atomic pin update. A partial temporary file is recovery debris,
    // never evidence.
    let policy_dir = sor.work().join(".sor/hosted-policy");
    let staged = policy_dir.join(hex::encode(p1));
    fs::copy(sor.work().join("policy-p1.bin"), &staged).unwrap();
    fs::write(
        policy_dir.join(format!("{}.tmp-interrupted", hex::encode(p1))),
        b"partial",
    )
    .unwrap();
    assert_eq!(
        LocalEnrollmentPin::decode(&fs::read(&pin_path).unwrap())
            .unwrap()
            .active_policy,
        Some(HostedPolicyPin {
            policy_id: [8; 48],
            epoch: 0,
            digest: p0,
        })
    );

    let out = import_release(&sor, "policy-p1.bin");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let recovered = LocalEnrollmentPin::decode(&fs::read(&pin_path).unwrap()).unwrap();
    assert_eq!(
        recovered.active_policy,
        Some(HostedPolicyPin {
            policy_id: [8; 48],
            epoch: 1,
            digest: p1,
        })
    );
    assert_eq!(recovered.last_sync, SyncHealth::Unavailable);
}

#[cfg(unix)]
#[test]
fn hosted_policy_import_and_status_reject_fifos_and_symlinks_without_hanging() {
    use std::os::unix::fs::symlink;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let sor = init();
    let key = KeyPair::generate(Profile::Default).unwrap();
    enroll_for_publisher(&sor, &key);
    let repository = repository_id(&sor);
    let _p0 = write_release(&sor, &key, repository, 0, 10, None, "policy-p0.bin");
    let pin_path = sor.work().join(".sor/hosted-enrollment");
    let pin_before = fs::read(&pin_path).unwrap();

    let fifo = sor.work().join("policy.fifo");
    let mkfifo = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(mkfifo.success(), "mkfifo failed");

    let run_with_timeout = |args: &[&str]| {
        let mut child = sor
            .command(args.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("ord {:?} hung on special file", args);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let fifo_out = run_with_timeout(&["hosted", "policy-import", fifo.to_str().unwrap()]);
    assert_eq!(fifo_out.status.code(), Some(1));
    assert!(
        text(&fifo_out.stderr).contains("expected a regular file"),
        "stderr: {}",
        text(&fifo_out.stderr)
    );
    assert_eq!(fs::read(&pin_path).unwrap(), pin_before);

    let link = sor.work().join("policy-link.bin");
    symlink(sor.work().join("policy-p0.bin"), &link).unwrap();
    let link_out = run_with_timeout(&["hosted", "policy-import", link.to_str().unwrap()]);
    assert_eq!(link_out.status.code(), Some(1));
    assert_eq!(fs::read(&pin_path).unwrap(), pin_before);

    let ok_out = import_release(&sor, "policy-p0.bin");
    assert_eq!(ok_out.status.code(), Some(0), "{}", text(&ok_out.stderr));

    // Also verify read_pin rejects a FIFO and a symlink at .sor/hosted-enrollment.
    let saved_pin = sor.dir().join("saved-pin");
    fs::rename(&pin_path, &saved_pin).unwrap();
    let mkfifo_pin = Command::new("mkfifo").arg(&pin_path).status().unwrap();
    assert!(mkfifo_pin.success(), "mkfifo for pin failed");
    let status_fifo = run_with_timeout(&["hosted", "status"]);
    assert_eq!(status_fifo.status.code(), Some(1));
    assert!(
        text(&status_fifo.stderr).contains("expected a regular file"),
        "stderr: {}",
        text(&status_fifo.stderr)
    );

    fs::remove_file(&pin_path).unwrap();
    symlink(&saved_pin, &pin_path).unwrap();
    let status_link = run_with_timeout(&["hosted", "status"]);
    assert_eq!(status_link.status.code(), Some(1));
}

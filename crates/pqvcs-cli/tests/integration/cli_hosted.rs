//! CLI integration tests for explicit hosted enrollment pins and sync gating.

use std::fs;

use pqvcs_server_core::hosted_enrollment::{HostedPolicyPin, LocalEnrollmentPin, SyncHealth};

use crate::common::Sor;

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

fn hex16(byte: u8) -> String {
    hex::encode([byte; 16])
}

fn hex48(byte: u8) -> String {
    hex::encode([byte; 48])
}

fn enrollment_args(verb: &str) -> Vec<String> {
    let mut out = vec![
        "hosted".to_owned(),
        verb.to_owned(),
        "--team".to_owned(),
        hex16(1),
        "--authority-journal".to_owned(),
        hex16(2),
        "--target-log".to_owned(),
        hex16(3),
        "--trusted-policy-publisher".to_owned(),
        hex48(4),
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

#[test]
fn hosted_enroll_and_status_reject_oversized_pin() {
    let sor = init();
    let preview = sor.run(enrollment_args("preview"));
    let digest = preview_digest(&text(&preview.stdout));
    let mut enroll = enrollment_args("enroll");
    enroll.push("--approve-digest".to_owned());
    enroll.push(digest);

    let pin_path = sor.work().join(".sor/hosted-enrollment");
    let oversized =
        vec![b'x'; usize::try_from(pqvcs_cli::commands::hosted::MAX_PIN_BYTES).unwrap() + 1];
    fs::write(&pin_path, &oversized).unwrap();

    let enroll_out = sor.run(enroll);
    assert_eq!(enroll_out.status.code(), Some(1));
    assert!(
        text(&enroll_out.stderr).contains("exceeds maximum size"),
        "stderr: {}",
        text(&enroll_out.stderr)
    );
    assert_eq!(fs::read(&pin_path).unwrap(), oversized);

    let status_out = sor.run(["hosted", "status"]);
    assert_eq!(status_out.status.code(), Some(1));
    assert!(
        text(&status_out.stderr).contains("exceeds maximum size"),
        "stderr: {}",
        text(&status_out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn hosted_enroll_and_status_reject_symlink_and_fifo() {
    let sor = init();
    let preview = sor.run(enrollment_args("preview"));
    let digest = preview_digest(&text(&preview.stdout));
    let mut enroll = enrollment_args("enroll");
    enroll.push("--approve-digest".to_owned());
    enroll.push(digest);

    let pin_path = sor.work().join(".sor/hosted-enrollment");
    let target = sor.dir().join("external-pin");
    fs::write(&target, b"external").unwrap();
    std::os::unix::fs::symlink(&target, &pin_path).unwrap();

    let sym_enroll = sor.run(enroll.clone());
    assert_eq!(sym_enroll.status.code(), Some(1));
    assert!(fs::symlink_metadata(&pin_path)
        .unwrap()
        .file_type()
        .is_symlink());

    let sym_status = sor.run(["hosted", "status"]);
    assert_eq!(sym_status.status.code(), Some(1));

    fs::remove_file(&pin_path).unwrap();
    let mkfifo = std::process::Command::new("mkfifo")
        .arg(&pin_path)
        .status()
        .unwrap();
    assert!(mkfifo.success());

    let fifo_enroll = sor.run(enroll);
    assert_eq!(fifo_enroll.status.code(), Some(1));
    assert!(
        text(&fifo_enroll.stderr).contains("expected a regular file"),
        "stderr: {}",
        text(&fifo_enroll.stderr)
    );

    let fifo_status = sor.run(["hosted", "status"]);
    assert_eq!(fifo_status.status.code(), Some(1));
    assert!(
        text(&fifo_status.stderr).contains("expected a regular file"),
        "stderr: {}",
        text(&fifo_status.stderr)
    );
}

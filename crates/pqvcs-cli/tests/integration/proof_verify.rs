//! Process-boundary coverage for the portable M5 proof verifier.

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::{KeyPair, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_server_core::change_proof::{
    decode, domain_digest, encode, DigestDomain, PccValue, ProofEnvelope, RecordKind,
};
use pqvcs_server_core::rec_codec::put_b;

use crate::common::{binary, Sor, TestDir};

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

fn snapshot(directory: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn collect(directory: &Path, files: &mut Vec<(PathBuf, Vec<u8>)>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(&path, files);
            } else {
                files.push((path.clone(), fs::read(path).unwrap()));
            }
        }
    }
    let mut files = Vec::new();
    collect(directory, &mut files);
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

fn first_signer_file(repo_work: &Path) -> PathBuf {
    let mut signers: Vec<PathBuf> = fs::read_dir(repo_work.join(".sor/signers"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .collect();
    signers.sort();
    signers
        .into_iter()
        .next()
        .expect("repository should contain at least one signer public key")
}

fn write_wrong_trust_anchor(dir: &Path) -> PathBuf {
    let wrong_key = KeyPair::generate(SigAlgorithm::MlDsa87.profile()).unwrap();
    let file = PublicKeyFile {
        key: wrong_key.public().clone(),
    };
    let path = dir.join("wrong-trust-anchor.pub");
    fs::write(&path, file.encode().unwrap()).unwrap();
    path
}

fn set_field_bytes(envelope: &mut ProofEnvelope, kind: RecordKind, field_id: u64, value: Vec<u8>) {
    let record = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .expect("record present");
    let field = record
        .fields
        .iter_mut()
        .find(|field| field.id == field_id)
        .expect("field present");
    field.value = PccValue::Bytes(value);
}

fn set_field_bool(envelope: &mut ProofEnvelope, kind: RecordKind, field_id: u64, value: bool) {
    let record = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .expect("record present");
    let field = record
        .fields
        .iter_mut()
        .find(|field| field.id == field_id)
        .expect("field present");
    field.value = PccValue::Bool(value);
}

fn recompute_authorization_digest(envelope: &mut ProofEnvelope) {
    let auth = envelope
        .record(RecordKind::Authorization)
        .expect("authorization record");
    let signed_action = auth.bytes(1).expect("signedActionBytes").to_vec();
    let delegation_id = auth.bytes(6).expect("delegationId").to_vec();
    let delegation_bytes = auth.bytes(13).expect("delegationBytes").to_vec();
    let mut preimage = Vec::new();
    put_b(&mut preimage, &signed_action).unwrap();
    put_b(&mut preimage, &delegation_id).unwrap();
    put_b(&mut preimage, &delegation_bytes).unwrap();
    let digest = domain_digest(DigestDomain::Authorization, &preimage);
    set_field_bytes(envelope, RecordKind::Authorization, 16, digest.to_vec());
}

fn mutate_bundle(original: &[u8], mutate: impl FnOnce(&mut ProofEnvelope)) -> Vec<u8> {
    let mut envelope = decode(original).expect("decode original bundle");
    mutate(&mut envelope);
    recompute_authorization_digest(&mut envelope);
    let first = encode(&envelope).expect("re-encode mutated bundle");
    let transport_digest = decode(&first)
        .expect("decode mutated bundle")
        .transport_digest;
    set_field_bytes(
        &mut envelope,
        RecordKind::Result,
        6,
        transport_digest.to_vec(),
    );
    encode(&envelope).expect("re-encode mutated bundle with updated result digest")
}

fn proof_path(output: &[u8]) -> String {
    let text = String::from_utf8(output.to_vec()).unwrap();
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).unwrap() + marker.len();
    let end = text[start..].find('"').unwrap() + start;
    text[start..end].to_owned()
}

fn assert_human_create_json(output: &[u8], git_present: bool) {
    let text = String::from_utf8(output.to_vec()).unwrap();
    for required in [
        "\"schema\":\"pqvcs/proof-create-result/v1\"",
        "\"accepted\":true",
        "\"code\":\"OK\"",
        "\"warrant_id\":null",
        "\"warrant_path\":null",
        "\"warrant\":{\"status\":\"verified\",\"present\":false,\"absence\":\"explicit_human_device\"}",
    ] {
        assert!(text.contains(required), "missing {required}: {text}");
    }
    let mapping = format!("\"git_mapping\":{{\"present\":{git_present}");
    assert!(text.contains(&mapping), "missing {mapping}: {text}");
}

fn copied_verify_matches(sor: &Sor, relative_proof: &str, label: &str) -> (Vec<u8>, Vec<u8>) {
    // Without trust anchors, offline verification must fail closed as incomplete (exit 2).
    let no_anchor = sor.run(["proof", "verify", relative_proof, "--json"]);
    assert_eq!(
        no_anchor.status.code(),
        Some(2),
        "{label} verify without trust anchor should be incomplete: {}{}",
        String::from_utf8_lossy(&no_anchor.stdout),
        String::from_utf8_lossy(&no_anchor.stderr)
    );
    let no_anchor_json = String::from_utf8(no_anchor.stdout).unwrap();
    assert!(no_anchor_json.contains("\"accepted\":false"));
    assert!(no_anchor_json.contains("\"status\":\"incomplete\""));

    let original_verify = sor.run(["proof", "verify", relative_proof, "--repo", ".", "--json"]);
    assert!(
        original_verify.status.success(),
        "{label} original verify: {}{}",
        String::from_utf8_lossy(&original_verify.stdout),
        String::from_utf8_lossy(&original_verify.stderr)
    );
    let outside = sor.dir().join(format!("{label}-verifier"));
    fs::create_dir(&outside).unwrap();
    let copied = outside.join("copied-proof.ocp");
    fs::copy(sor.work().join(relative_proof), &copied).unwrap();
    let anchor = outside.join("device-trust-anchor.pub");
    fs::copy(first_signer_file(&sor.work()), &anchor).unwrap();
    let copied_verify = sor
        .command_in(&outside, ["proof", "verify"])
        .arg(&copied)
        .arg("--trust-anchor")
        .arg(&anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        copied_verify.status.success(),
        "{label} copied verify: {}{}",
        String::from_utf8_lossy(&copied_verify.stdout),
        String::from_utf8_lossy(&copied_verify.stderr)
    );
    assert_eq!(copied_verify.stdout, original_verify.stdout);
    (original_verify.stdout, copied_verify.stdout)
}

#[test]
fn independent_verifier_accepts_copied_bundle_in_another_process_and_directory() {
    let sor = Sor::new("proof-producer-independent");
    let init = sor.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(sor.work().join("change.txt"), b"independent verification\n").unwrap();
    let create = sor.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create: {}{}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );
    let original = sor.work().join(proof_path(&create.stdout));
    let signer = first_signer_file(&sor.work());

    let producer = TestDir::new_on_disk("proof-producer");
    let producer_cwd = producer.path().join("producer");
    fs::create_dir(&producer_cwd).unwrap();
    let producer_bundle = producer.path().join("positive.ocp");
    fs::copy(&original, &producer_bundle).unwrap();
    let producer_anchor = producer.path().join("trust-anchor.pub");
    fs::copy(&signer, &producer_anchor).unwrap();

    // This process records the producer-side result, then exits before the
    // verifier subprocess is started.
    let recorded = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&producer_bundle)
        .arg("--trust-anchor")
        .arg(&producer_anchor)
        .arg("--json")
        .current_dir(&producer_cwd)
        .output()
        .expect("run producer-side proof evaluation");
    assert!(
        recorded.status.success(),
        "producer-side proof evaluation failed: {}{}",
        String::from_utf8_lossy(&recorded.stdout),
        String::from_utf8_lossy(&recorded.stderr)
    );
    let recorded_result = String::from_utf8(recorded.stdout).unwrap();
    assert!(recorded_result.contains("\"accepted\":true"));
    assert!(recorded_result.contains("\"code\":\"OK\""));
    assert!(recorded_result.contains("pqvcs/proof-verify-result/v1"));
    assert!(recorded_result.contains("\"integrity\":\"verified\""));
    assert!(recorded_result.contains("\"authorization\":\"verified\""));

    let verifier_dir = producer.path().join("verifier-only");
    fs::create_dir(&verifier_dir).unwrap();
    let copied = verifier_dir.join("copied-proof.ocp");
    fs::copy(&producer_bundle, &copied).unwrap();
    let copied_anchor = verifier_dir.join("copied-anchor.pub");
    fs::copy(&producer_anchor, &copied_anchor).unwrap();
    let producer_before = snapshot(producer.path());
    let verifier_before = snapshot(&verifier_dir);

    let verified = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&copied)
        .arg("--trust-anchor")
        .arg(&copied_anchor)
        .arg("--json")
        .current_dir(&verifier_dir)
        .output()
        .expect("run independent verifier process");
    assert!(
        verified.status.success(),
        "independent verifier failed: {}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(verified.stdout, recorded_result.as_bytes());
    assert_eq!(snapshot(producer.path()), producer_before);
    assert_eq!(snapshot(&verifier_dir), verifier_before);
}

#[test]
fn human_proof_create_and_verify_work_in_a_standalone_repository() {
    let sor = Sor::new("proof-human-standalone");
    let init = sor.run(["init", "--no-git"]);
    assert!(
        init.status.success(),
        "ord init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    let create = sor.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_human_create_json(&create.stdout, false);
    let proof = proof_path(&create.stdout);
    assert!(!sor.work().join(".sor/proofs/warrants").exists());
    let (original, copied) = copied_verify_matches(&sor, &proof, "standalone");
    assert!(original.windows(15).any(|w| w == b"\"accepted\":true"));
    assert_eq!(original, copied);
}

#[test]
fn human_proof_create_and_verify_work_in_a_colocated_repository() {
    let sor = Sor::new("proof-human-colocated");
    crate::git_common::init_git(&sor, "true");
    let mut init_command = sor.command(["init", "--git"]);
    crate::git_common::isolate_git(&mut init_command, &sor);
    let init = init_command.output().unwrap();
    assert!(
        init.status.success(),
        "ord init --git: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    let mut create_command = sor.command(["proof", "create", "--json"]);
    crate::git_common::isolate_git(&mut create_command, &sor);
    let create = create_command.output().unwrap();
    assert!(
        create.status.success(),
        "proof create: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_human_create_json(&create.stdout, true);
    let proof = proof_path(&create.stdout);
    copied_verify_matches(&sor, &proof, "colocated");
}

#[test]
fn human_proof_create_rejects_an_agent_warrant_before_mutation() {
    let sor = Sor::new("proof-human-warrant-rejected");
    let init = sor.run(["init", "--no-git"]);
    assert!(init.status.success());
    fs::write(sor.work().join("human.txt"), b"human proof\n").unwrap();
    fs::write(sor.dir().join("supplied.acw"), b"not a warrant").unwrap();
    let before = snapshot(&sor.work());
    let create = sor
        .command(["proof", "create", "--json", "--warrant"])
        .arg(sor.dir().join("supplied.acw"))
        .output()
        .unwrap();
    assert!(!create.status.success());
    assert!(
        String::from_utf8_lossy(&create.stderr).contains("active agent run"),
        "stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_eq!(snapshot(&sor.work()), before);
}

#[test]
fn synthetic_non_cryptographic_fixture_is_refused_with_exit_1() {
    let dir = TestDir::new_on_disk("proof-synthetic-refused");
    let bundle = dir.path().join("positive.ocp");
    fs::write(&bundle, POSITIVE_BUNDLE).unwrap();

    let output = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&bundle)
        .arg("--json")
        .current_dir(dir.path())
        .output()
        .expect("run proof verify");
    assert_eq!(output.status.code(), Some(1));
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains("\"accepted\":false"), "stdout: {json}");
    assert!(
        json.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "stdout: {json}"
    );
}

#[test]
fn human_bundle_rejects_wrong_trust_anchor_and_corrupted_signatures() {
    let sor = Sor::new("proof-human-tamper");
    assert!(sor.run(["init", "--no-git"]).status.success());
    fs::write(sor.work().join("human.txt"), b"signed change\n").unwrap();
    let create = sor.run(["proof", "create", "--json"]);
    assert!(create.status.success());
    let bundle_bytes = fs::read(sor.work().join(proof_path(&create.stdout))).unwrap();
    let anchor = first_signer_file(&sor.work());

    let scratch = TestDir::new_on_disk("proof-human-tamper-out");
    let wrong_anchor = write_wrong_trust_anchor(scratch.path());

    // Wrong trust anchor must refuse with ERR_PCC_ACTION_SIGNATURE_INVALID (exit 1).
    let valid_copy = scratch.path().join("valid.ocp");
    fs::write(&valid_copy, &bundle_bytes).unwrap();
    let wrong_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_copy)
        .arg("--trust-anchor")
        .arg(&wrong_anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(wrong_out.status.code(), Some(1));
    let wrong_json = String::from_utf8(wrong_out.stdout).unwrap();
    assert!(wrong_json.contains("\"accepted\":false"));
    assert!(
        wrong_json.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "stdout: {wrong_json}"
    );

    // Zeroed authorization.signature.bytes must fail closed with exit 1.
    let zeroed_sig = mutate_bundle(&bundle_bytes, |env| {
        let len = env
            .record(RecordKind::Authorization)
            .unwrap()
            .bytes(12)
            .unwrap()
            .len();
        set_field_bytes(env, RecordKind::Authorization, 12, vec![0u8; len]);
    });
    let zeroed_sig_path = scratch.path().join("zeroed-sig.ocp");
    fs::write(&zeroed_sig_path, &zeroed_sig).unwrap();
    let zeroed_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&zeroed_sig_path)
        .arg("--trust-anchor")
        .arg(&anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(zeroed_out.status.code(), Some(1));
    let zeroed_json = String::from_utf8(zeroed_out.stdout).unwrap();
    assert!(zeroed_json.contains("\"accepted\":false"));
    assert!(
        zeroed_json.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "stdout: {zeroed_json}"
    );

    // Corrupted authorization.signedActionBytes must fail closed with exit 1.
    let corrupted_action = mutate_bundle(&bundle_bytes, |env| {
        let mut bytes = env
            .record(RecordKind::Authorization)
            .unwrap()
            .bytes(1)
            .unwrap()
            .to_vec();
        bytes[0] ^= 0xff;
        set_field_bytes(env, RecordKind::Authorization, 1, bytes);
    });
    let corrupted_action_path = scratch.path().join("corrupted-action.ocp");
    fs::write(&corrupted_action_path, &corrupted_action).unwrap();
    let corrupted_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&corrupted_action_path)
        .arg("--trust-anchor")
        .arg(&anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(corrupted_out.status.code(), Some(1));
    let corrupted_json = String::from_utf8(corrupted_out.stdout).unwrap();
    assert!(corrupted_json.contains("\"accepted\":false"));
    assert!(
        corrupted_json.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "stdout: {corrupted_json}"
    );
}

#[test]
#[ignore]
fn agent_proof_create_child_helper() {
    let Ok(work) = std::env::var("ORD_PROOF_VERIFY_AGENT_WORK") else {
        return;
    };
    let work = PathBuf::from(work);
    fs::create_dir_all(work.join("demo")).unwrap();
    fs::write(work.join("demo/file.txt"), b"agent change\n").unwrap();
    let out = std::process::Command::new(binary())
        .args(["proof", "create", "--json"])
        .current_dir(&work)
        .output()
        .expect("run ord proof create inside agent session");
    assert!(
        out.status.success(),
        "ord proof create failed inside agent session: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    fs::write(work.join("agent-create.json"), &out.stdout).unwrap();
}

#[test]
fn agent_bundle_verifies_crypto_and_refuses_tampering_and_warrant_bypass() {
    let sor = Sor::new("proof-agent-tamper");
    assert!(sor.run(["init", "--no-git"]).status.success());
    let device_anchor = first_signer_file(&sor.work());

    // Run an actual agent session that creates a cryptographically signed agent proof bundle
    // using the current test binary as a cross-platform child helper (no /bin/sh dependency).
    let helper = std::env::current_exe().unwrap();
    let mut agent_args: Vec<std::ffi::OsString> = vec!["agent".into(), "--".into(), helper.into()];
    for arg in [
        "proof_verify::agent_proof_create_child_helper",
        "--exact",
        "--ignored",
        "--nocapture",
    ] {
        agent_args.push(arg.into());
    }
    let agent_run = sor
        .command(agent_args)
        .env("ORD_PROOF_VERIFY_AGENT_WORK", sor.work())
        .output()
        .expect("run ord agent");
    assert!(
        agent_run.status.success(),
        "ord agent run failed: {}{}",
        String::from_utf8_lossy(&agent_run.stdout),
        String::from_utf8_lossy(&agent_run.stderr)
    );
    let create_json = fs::read(sor.work().join("agent-create.json")).unwrap();
    let bundle_bytes = fs::read(sor.work().join(proof_path(&create_json))).unwrap();

    let scratch = TestDir::new_on_disk("proof-agent-tamper-out");
    let valid_bundle = scratch.path().join("agent-valid.ocp");
    fs::write(&valid_bundle, &bundle_bytes).unwrap();
    let copied_anchor = scratch.path().join("device.pub");
    fs::copy(&device_anchor, &copied_anchor).unwrap();
    let wrong_anchor = write_wrong_trust_anchor(scratch.path());

    // 1. Valid agent bundle with explicit --trust-anchor succeeds offline.
    let ok_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_bundle)
        .arg("--trust-anchor")
        .arg(&copied_anchor)
        .arg("--json")
        .current_dir(scratch.path())
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "valid agent bundle failed: {}{}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json = String::from_utf8(ok_out.stdout).unwrap();
    assert!(ok_json.contains("\"accepted\":true"));
    assert!(ok_json.contains("\"integrity\":\"verified\""));
    assert!(ok_json.contains("\"authorization\":\"verified\""));

    // 2. Valid agent bundle WITHOUT trust anchor returns incomplete (exit 2).
    let no_anchor_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_bundle)
        .arg("--json")
        .current_dir(scratch.path())
        .output()
        .unwrap();
    assert_eq!(no_anchor_out.status.code(), Some(2));
    let no_anchor_json = String::from_utf8(no_anchor_out.stdout).unwrap();
    assert!(no_anchor_json.contains("\"accepted\":false"));
    assert!(no_anchor_json.contains("\"status\":\"incomplete\""));

    // 3. Wrong trust anchor returns ERR_ACW_SIGNATURE_INVALID (exit 1).
    let wrong_out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_bundle)
        .arg("--trust-anchor")
        .arg(&wrong_anchor)
        .arg("--json")
        .current_dir(scratch.path())
        .output()
        .unwrap();
    assert_eq!(wrong_out.status.code(), Some(1));
    let wrong_json = String::from_utf8(wrong_out.stdout).unwrap();
    assert!(wrong_json.contains("\"accepted\":false"));
    assert!(
        wrong_json.contains("\"code\":\"ERR_ACW_SIGNATURE_INVALID\""),
        "stdout: {wrong_json}"
    );

    // 4. Zeroed warrant.deviceSignatureBytes returns ERR_ACW_SIGNATURE_INVALID (exit 1).
    let zeroed_warrant_sig = mutate_bundle(&bundle_bytes, |env| {
        let len = env
            .record(RecordKind::Warrant)
            .unwrap()
            .bytes(24)
            .unwrap()
            .len();
        set_field_bytes(env, RecordKind::Warrant, 24, vec![0u8; len]);
    });
    let zeroed_warrant_path = scratch.path().join("zeroed-warrant-sig.ocp");
    fs::write(&zeroed_warrant_path, &zeroed_warrant_sig).unwrap();
    let out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&zeroed_warrant_path)
        .arg("--trust-anchor")
        .arg(&copied_anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"accepted\":false"));
    assert!(
        json.contains("\"code\":\"ERR_ACW_SIGNATURE_INVALID\""),
        "stdout: {json}"
    );

    // 5. Corrupted warrant.signedAcwBytes returns ERR_ACW_SIGNATURE_INVALID (exit 1).
    let corrupted_acw = mutate_bundle(&bundle_bytes, |env| {
        let mut bytes = env
            .record(RecordKind::Warrant)
            .unwrap()
            .bytes(23)
            .unwrap()
            .to_vec();
        bytes[0] ^= 0xff;
        set_field_bytes(env, RecordKind::Warrant, 23, bytes);
    });
    let corrupted_acw_path = scratch.path().join("corrupted-acw.ocp");
    fs::write(&corrupted_acw_path, &corrupted_acw).unwrap();
    let out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&corrupted_acw_path)
        .arg("--trust-anchor")
        .arg(&copied_anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"accepted\":false"));
    assert!(
        json.contains("\"code\":\"ERR_ACW_SIGNATURE_INVALID\""),
        "stdout: {json}"
    );

    // 6. Zeroed authorization.signature.bytes returns ERR_PCC_ACTION_SIGNATURE_INVALID (exit 1).
    let zeroed_action_sig = mutate_bundle(&bundle_bytes, |env| {
        let len = env
            .record(RecordKind::Authorization)
            .unwrap()
            .bytes(12)
            .unwrap()
            .len();
        set_field_bytes(env, RecordKind::Authorization, 12, vec![0u8; len]);
    });
    let zeroed_action_path = scratch.path().join("zeroed-action-sig.ocp");
    fs::write(&zeroed_action_path, &zeroed_action_sig).unwrap();
    let out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&zeroed_action_path)
        .arg("--trust-anchor")
        .arg(&copied_anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"accepted\":false"));
    assert!(
        json.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "stdout: {json}"
    );

    // 7. Corrupted authorization.signedActionBytes returns ERR_PCC_ACTION_SIGNATURE_INVALID (exit 1).
    let corrupted_action = mutate_bundle(&bundle_bytes, |env| {
        let mut bytes = env
            .record(RecordKind::Authorization)
            .unwrap()
            .bytes(1)
            .unwrap()
            .to_vec();
        bytes[0] ^= 0xff;
        set_field_bytes(env, RecordKind::Authorization, 1, bytes);
    });
    let corrupted_action_path = scratch.path().join("corrupted-agent-action.ocp");
    fs::write(&corrupted_action_path, &corrupted_action).unwrap();
    let out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&corrupted_action_path)
        .arg("--trust-anchor")
        .arg(&copied_anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"accepted\":false"));
    assert!(
        json.contains("\"code\":\"ERR_PCC_ACTION_SIGNATURE_INVALID\""),
        "stdout: {json}"
    );

    // 8. Corrupted authorization.delegationBytes returns ERR_ACW_SIGNATURE_INVALID (exit 1).
    let corrupted_delegation = mutate_bundle(&bundle_bytes, |env| {
        let mut bytes = env
            .record(RecordKind::Authorization)
            .unwrap()
            .bytes(13)
            .unwrap()
            .to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        set_field_bytes(env, RecordKind::Authorization, 13, bytes);
    });
    let corrupted_delegation_path = scratch.path().join("corrupted-delegation.ocp");
    fs::write(&corrupted_delegation_path, &corrupted_delegation).unwrap();
    let out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&corrupted_delegation_path)
        .arg("--trust-anchor")
        .arg(&copied_anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"accepted\":false"));
    assert!(
        json.contains("\"code\":\"ERR_ACW_SIGNATURE_INVALID\""),
        "stdout: {json}"
    );

    // 9. Forged warrant-absent bypass (warrant.present = false, empty agentRunId,
    //    zero delegationId, empty delegationBytes) must fail closed even with device trust anchor.
    let forged_warrant_absent = mutate_bundle(&bundle_bytes, |env| {
        set_field_bool(env, RecordKind::Warrant, 1, false);
        set_field_bytes(env, RecordKind::Proposal, 7, Vec::new());
        set_field_bytes(env, RecordKind::Proposal, 8, vec![0u8; 48]);
        set_field_bytes(env, RecordKind::Authorization, 5, Vec::new());
        set_field_bytes(env, RecordKind::Authorization, 6, vec![0u8; 48]);
        set_field_bytes(env, RecordKind::Authorization, 13, Vec::new());
    });
    let forged_path = scratch.path().join("forged-warrant-absent.ocp");
    fs::write(&forged_path, &forged_warrant_absent).unwrap();
    let out = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&forged_path)
        .arg("--trust-anchor")
        .arg(&copied_anchor)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"accepted\":false"), "stdout: {json}");
}

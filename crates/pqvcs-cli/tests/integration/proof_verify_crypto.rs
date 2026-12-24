//! Canonical cryptographic verification integration tests for `ord proof verify`.

use std::fs;

use pqvcs_wire_proofs::change_proof::{self, PccValue, RecordKind};

use crate::common::binary;

const POSITIVE_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");
const TEST_EVALUATION_TIME: &str = "150";

fn proof_path(json_stdout: &[u8]) -> String {
    let text = String::from_utf8(json_stdout.to_vec()).expect("utf8 json");
    let needle = "\"proof_path\":\"";
    let start = text
        .find(needle)
        .unwrap_or_else(|| panic!("missing proof_path in {text}"))
        + needle.len();
    let rest = &text[start..];
    let end = rest.find('"').expect("closing quote for proof_path");
    rest[..end].to_owned()
}

fn recompute_and_reencode_envelope(envelope: &mut change_proof::ProofEnvelope) -> Vec<u8> {
    let digests = change_proof::recompute_proof_digests(envelope, None).unwrap();
    if let Some(warrant) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Warrant)
    {
        if let Some(field) = warrant.fields.iter_mut().find(|field| field.id == 25) {
            field.value = PccValue::Bytes(digests.warrant.to_vec());
        }
    }
    if let Some(auth) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Authorization)
    {
        if let Some(field) = auth.fields.iter_mut().find(|field| field.id == 16) {
            field.value = PccValue::Bytes(digests.authorization.to_vec());
        }
    }
    if let Some(result) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        if let Some(field) = result.fields.iter_mut().find(|field| field.id == 9) {
            field.value = PccValue::Bytes(digests.warrant.to_vec());
        }
        if let Some(field) = result.fields.iter_mut().find(|field| field.id == 10) {
            field.value = PccValue::Bytes(digests.authorization.to_vec());
        }
    }
    let encoded = change_proof::encode(envelope).unwrap();
    let mut decoded = change_proof::decode(&encoded).unwrap();
    let env_digest = change_proof::projected_envelope_digest(&decoded).unwrap();
    if let Some(result) = decoded
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        if let Some(field) = result.fields.iter_mut().find(|field| field.id == 6) {
            field.value = PccValue::Bytes(env_digest.to_vec());
        }
    }
    change_proof::encode(&decoded).unwrap()
}

fn flip_record_bytes_field(bytes: &[u8], kind: RecordKind, field_id: u64) -> Vec<u8> {
    let mut envelope = change_proof::decode(bytes).unwrap();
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
    match &mut field.value {
        PccValue::Bytes(buf) => {
            assert!(!buf.is_empty(), "field {field_id} must be non-empty");
            let last = buf.len() - 1;
            buf[last] ^= 0x01;
        }
        other => panic!("expected bytes for field {field_id}, got {other:?}"),
    }
    recompute_and_reencode_envelope(&mut envelope)
}

#[test]
fn proof_verify_returns_incomplete_when_evaluation_time_or_trust_anchors_missing() {
    let ord = crate::common::OrdHarness::shared("proof-verify-incomplete-inputs");
    assert!(ord.run(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("file.txt"), b"incomplete check\n").unwrap();
    let create = ord.run(["proof", "create", "--json"]);
    assert!(
        create.status.success(),
        "proof create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let proof_file = ord.work().join(proof_path(&create.stdout));
    let signers = ord.work().join(".ord/signers");

    // 1. Omitting --evaluation-time returns exit 2 with pqvcs/proof-incomplete/v1.
    let no_time = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&proof_file)
        .arg("--trust-anchors")
        .arg(&signers)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(no_time.status.code(), Some(2), "{no_time:?}");
    let no_time_json = String::from_utf8(no_time.stdout).unwrap();
    assert!(
        no_time_json.contains("\"schema\":\"pqvcs/proof-incomplete/v1\""),
        "{no_time_json}"
    );
    assert!(
        no_time_json.contains("\"category\":\"warrant-evidence\""),
        "{no_time_json}"
    );
    assert!(
        no_time_json.contains("\"accepted\":false"),
        "{no_time_json}"
    );

    // 2. Omitting --trust-anchors (without --repo) returns exit 2 with pqvcs/proof-incomplete/v1.
    let no_anchors = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&proof_file)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert_eq!(no_anchors.status.code(), Some(2), "{no_anchors:?}");
    let no_anchors_json = String::from_utf8(no_anchors.stdout).unwrap();
    assert!(
        no_anchors_json.contains("\"schema\":\"pqvcs/proof-incomplete/v1\""),
        "{no_anchors_json}"
    );
    assert!(
        no_anchors_json.contains("\"category\":\"authorization-evidence\""),
        "{no_anchors_json}"
    );
    assert!(
        no_anchors_json.contains("\"code\":\"ERR_PCC_AUTHORIZATION_INCOMPLETE\""),
        "{no_anchors_json}"
    );

    // 3. Synthetic-signature legacy bundle is refused (exit 1) when evaluated with real trust anchors.
    let synthetic_path = ord.dir().join("synthetic.ocp");
    fs::write(&synthetic_path, POSITIVE_BUNDLE).unwrap();
    let synthetic_res = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&synthetic_path)
        .arg("--trust-anchors")
        .arg(&signers)
        .args(["--evaluation-time", TEST_EVALUATION_TIME, "--json"])
        .output()
        .unwrap();
    assert_eq!(synthetic_res.status.code(), Some(1), "{synthetic_res:?}");
    let synthetic_json = String::from_utf8(synthetic_res.stdout).unwrap();
    assert!(
        synthetic_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{synthetic_json}"
    );
}

#[test]
fn proof_verify_refuses_forged_signatures_untrusted_signers_and_out_of_window_warrants() {
    let ord = crate::common::OrdHarness::shared("proof-verify-agent-crypto");
    assert!(ord.run(["init", "--no-git"]).status.success());
    let other_ord = crate::common::OrdHarness::new("proof-verify-untrusted-signer");
    assert!(other_ord.run(["init", "--no-git"]).status.success());

    // Create a real agent-warranted v1 proof via `ord agent` + `ord proof warrant` + `ord proof create`.
    let demo = ord.work().join("demo");
    fs::create_dir_all(&demo).unwrap();
    let run_id_file = ord.dir().join("agent-run-id.txt");
    let proof_path_file = ord.dir().join("agent-proof-path.txt");

    // Start an agent run, write an in-scope file, issue a warrant from outside the run, and create proof.
    let agent_helper_dir = ord.dir().join("agent-helper");
    fs::create_dir_all(&agent_helper_dir).unwrap();
    let warrant_file = ord.dir().join("issued.acw");
    let script = format!(
        "set -euo pipefail\n\
         printf '%s' \"$ORD_AGENT_RUN\" > '{}'\n\
         printf 'agent verified change\\n' > demo/allowed.txt\n\
         env -u ORD_AGENT_RUN -u ORD_AGENT_KEY '{}' proof warrant --run \"$ORD_AGENT_RUN\" --output '{}'\n\
         '{}' proof create --json --warrant '{}' > '{}'\n",
        run_id_file.display(),
        binary().display(),
        warrant_file.display(),
        binary().display(),
        warrant_file.display(),
        proof_path_file.display(),
    );
    let agent_out = ord
        .command(["agent", "--name", "verifier-test", "--", "bash", "-c"])
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        agent_out.status.success(),
        "agent run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&agent_out.stdout),
        String::from_utf8_lossy(&agent_out.stderr)
    );

    let create_json = fs::read(&proof_path_file).unwrap();
    let rel_proof = proof_path(&create_json);
    let valid_proof = ord.work().join(&rel_proof);
    let valid_bytes = fs::read(&valid_proof).unwrap();
    let signers = ord.work().join(".ord/signers");
    let wrong_signers = other_ord.work().join(".ord/signers");

    let envelope = change_proof::decode(&valid_bytes).unwrap();
    let warrant_rec = envelope.record(RecordKind::Warrant).unwrap();
    let not_before = warrant_rec.uint(19).expect("warrant not_before");
    let expiry = warrant_rec.uint(20).expect("warrant expiry");
    assert!(not_before > 0 && expiry >= not_before);

    // 1. Valid agent proof with matching trust anchors and in-window evaluation time exits 0.
    let ok = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_proof)
        .arg("--trust-anchors")
        .arg(&signers)
        .args(["--evaluation-time", &not_before.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    let ok_json = String::from_utf8(ok.stdout).unwrap();
    assert!(
        ok_json.contains("\"schema\":\"pqvcs/proof-verify-result/v1\""),
        "{ok_json}"
    );
    assert!(ok_json.contains("\"accepted\":true"), "{ok_json}");

    // 2. Evaluation time before not_before exits 1 with ERR_ACW_NOT_YET_VALID.
    let early = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_proof)
        .arg("--trust-anchors")
        .arg(&signers)
        .args([
            "--evaluation-time",
            &not_before.saturating_sub(1).to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(early.status.code(), Some(1), "{early:?}");
    let early_json = String::from_utf8(early.stdout).unwrap();
    assert!(
        early_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{early_json}"
    );
    assert!(
        early_json.contains("\"code\":\"ERR_ACW_NOT_YET_VALID\""),
        "{early_json}"
    );

    // 3. Evaluation time after expiry exits 1 with ERR_ACW_EXPIRED.
    let expired = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_proof)
        .arg("--trust-anchors")
        .arg(&signers)
        .args([
            "--evaluation-time",
            &expiry.saturating_add(1).to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(expired.status.code(), Some(1), "{expired:?}");
    let expired_json = String::from_utf8(expired.stdout).unwrap();
    assert!(
        expired_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{expired_json}"
    );
    assert!(
        expired_json.contains("\"code\":\"ERR_ACW_EXPIRED\""),
        "{expired_json}"
    );

    // 4. Untrusted signer key exits 1 with pqvcs/proof-refusal/v1.
    let untrusted = std::process::Command::new(binary())
        .args(["proof", "verify"])
        .arg(&valid_proof)
        .arg("--trust-anchors")
        .arg(&wrong_signers)
        .args(["--evaluation-time", &not_before.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(untrusted.status.code(), Some(1), "{untrusted:?}");
    let untrusted_json = String::from_utf8(untrusted.stdout).unwrap();
    assert!(
        untrusted_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "{untrusted_json}"
    );

    // 5. Mutating warrant signature (Warrant field 24), delegation bytes (Authorization field 13),
    //    or action signature (Authorization field 12) exits 1 with pqvcs/proof-refusal/v1.
    for (label, kind, field_id) in [
        ("forged-warrant-sig", RecordKind::Warrant, 24u64),
        ("forged-delegation-sig", RecordKind::Authorization, 13u64),
        ("forged-action-sig", RecordKind::Authorization, 12u64),
    ] {
        let mutated_bytes = flip_record_bytes_field(&valid_bytes, kind, field_id);
        let mutated_path = ord.dir().join(format!("{label}.ocp"));
        fs::write(&mutated_path, mutated_bytes).unwrap();
        let refused = std::process::Command::new(binary())
            .args(["proof", "verify"])
            .arg(&mutated_path)
            .arg("--trust-anchors")
            .arg(&signers)
            .args(["--evaluation-time", &not_before.to_string(), "--json"])
            .output()
            .unwrap();
        assert_eq!(
            refused.status.code(),
            Some(1),
            "{label} should be refused: stdout={} stderr={}",
            String::from_utf8_lossy(&refused.stdout),
            String::from_utf8_lossy(&refused.stderr)
        );
        let refused_json = String::from_utf8(refused.stdout).unwrap();
        assert!(
            refused_json.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
            "{label}: {refused_json}"
        );
        assert!(
            !refused_json.contains("\"accepted\":true"),
            "{label}: {refused_json}"
        );
    }
}

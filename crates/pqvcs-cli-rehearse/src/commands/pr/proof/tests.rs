//! Unit tests for `pr::proof` cryptographic, trust-anchor, and warrant timestamp checks.

use std::fs;
use std::path::PathBuf;

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_wire_proofs::change_proof::{self, PccValue, RecordKind, W_EXPIRY, W_NOT_BEFORE};

use super::{check_proof_file_with_options, ProofCheckOutcome};
use crate::repo::Repo;

const POSITIVE_AGENT_BUNDLE: &[u8] =
    include_bytes!("../../../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

#[test]
fn check_proof_file_enforces_warrant_not_before_expiry_and_empty_repo_signers() {
    let dir = crate::ops::test_support::TestDir::new();
    let repo_root = &dir.0;
    let _repo = Repo::init(repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let bundle_path = repo_root.join("agent.ocp");
    fs::write(&bundle_path, POSITIVE_AGENT_BUNDLE).unwrap();

    let env = change_proof::decode(POSITIVE_AGENT_BUNDLE).unwrap();
    let warrant = env.record(RecordKind::Warrant).unwrap();
    let not_before = warrant.uint(W_NOT_BEFORE).unwrap();
    let expiry = warrant.uint(W_EXPIRY).unwrap();

    // Extract the device signer public key from the fixture so we can test timestamp boundaries
    // with an explicit valid trust anchor as well as with an empty repository trust store.
    let mut anchor_path = PathBuf::new();
    let mut has_explicit_anchor = false;
    if let Some(auth) = env.record(RecordKind::Authorization)
        && let Some(alg_bytes) = auth.bytes(10)
        && let Some(pk_bytes) = auth.bytes(11)
        && let Some(alg) = pqvcs_kernel::crypto::SigAlgorithm::from_id(alg_bytes)
        && let Ok(pk) = pqvcs_kernel::crypto::PublicKey::from_encoded(alg, pk_bytes)
    {
        anchor_path = repo_root.join("fixture-signer.pub");
        let encoded = PublicKeyFile { key: pk }.encode().unwrap();
        fs::write(&anchor_path, encoded).unwrap();
        has_explicit_anchor = true;
    }

    // 1. Before `not_before`: refused with ERR_ACW_NOT_YET_VALID.
    let anchors = if has_explicit_anchor {
        std::slice::from_ref(&anchor_path)
    } else {
        &[]
    };
    let too_early = check_proof_file_with_options(
        repo_root,
        &bundle_path,
        "agent.ocp".to_owned(),
        Some(not_before.saturating_sub(1)),
        anchors,
    )
    .unwrap();
    assert!(
        matches!(
            too_early,
            ProofCheckOutcome::Refused { ref code, ref field, .. }
            if code == "ERR_ACW_NOT_YET_VALID" && field == "warrant.notBefore"
        ),
        "expected ERR_ACW_NOT_YET_VALID, got {too_early:?}"
    );

    // 2. After `expiry`: refused with ERR_ACW_EXPIRED.
    let expired = check_proof_file_with_options(
        repo_root,
        &bundle_path,
        "agent.ocp".to_owned(),
        Some(expiry.saturating_add(1)),
        anchors,
    )
    .unwrap();
    assert!(
        matches!(
            expired,
            ProofCheckOutcome::Refused { ref code, ref field, .. }
            if code == "ERR_ACW_EXPIRED" && field == "warrant.expiry"
        ),
        "expected ERR_ACW_EXPIRED, got {expired:?}"
    );

    // 3. Inside the warrant window, but repository has NO active trusted signers -> fails closed.
    let no_signers = check_proof_file_with_options(
        repo_root,
        &bundle_path,
        "agent.ocp".to_owned(),
        Some(not_before),
        &[],
    )
    .unwrap();
    assert!(
        matches!(no_signers, ProofCheckOutcome::Refused { .. }),
        "expected Refused with empty repo signers, got {no_signers:?}"
    );

    // 4. Unrelated signer in `.ord/signers/` -> fails closed.
    let unrelated = KeyPair::generate(Profile::Default).unwrap();
    let signers_dir = repo_root.join(".ord").join("signers");
    fs::create_dir_all(&signers_dir).unwrap();
    fs::write(
        signers_dir.join(hex::encode(unrelated.key_id().as_bytes())),
        PublicKeyFile {
            key: unrelated.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();
    let wrong_signer = check_proof_file_with_options(
        repo_root,
        &bundle_path,
        "agent.ocp".to_owned(),
        Some(not_before),
        &[],
    )
    .unwrap();
    assert!(
        matches!(wrong_signer, ProofCheckOutcome::Refused { .. }),
        "expected Refused with unrelated signer, got {wrong_signer:?}"
    );

    // 5. Single-decode regression check: PR proof verification must decode the
    // outer envelope once and must not re-decode the capsule for dependency checks.
    let bundle_reads_before = change_proof::change_proof_bundle_read_count();
    let env_decodes_before = change_proof::change_proof_envelope_decode_count();
    let offline_cap_before = pqvcs_wire_proofs::offline_bundle::offline_capsule_read_count();
    let cap_decodes_before = pqvcs_wire_proofs::offline_bundle::capsule_decode_count();
    let _outcome = check_proof_file_with_options(
        repo_root,
        &bundle_path,
        "agent.ocp".to_owned(),
        Some(not_before),
        anchors,
    )
    .unwrap();
    assert_eq!(
        change_proof::change_proof_bundle_read_count() - bundle_reads_before,
        1
    );
    assert_eq!(
        change_proof::change_proof_envelope_decode_count() - env_decodes_before,
        1,
        "ord pr proof check must decode the outer .ocp envelope once"
    );
    assert_eq!(
        pqvcs_wire_proofs::offline_bundle::offline_capsule_read_count() - offline_cap_before,
        1
    );
    assert!(
        pqvcs_wire_proofs::offline_bundle::capsule_decode_count() - cap_decodes_before <= 1,
        "ord pr proof check must decode the capsule at most once in the evaluator"
    );

    // Silence unused import warning for PccValue if not needed.
    let _ = PccValue::Uint(0);
}

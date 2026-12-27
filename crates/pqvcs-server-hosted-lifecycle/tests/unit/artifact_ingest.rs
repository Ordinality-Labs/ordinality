use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{put_u64, Ctx, HashAlg};
use pqvcs_server_hosted_lifecycle::enrollment_pins::EnrollmentRoster;
use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_identity::lineage_stop::LineageStatus;

use pqvcs_server_foundation::rec_codec::{put_b, put_n};
use pqvcs_server_hosted_lifecycle::artifact_ingest::{
    admit_artifact_ingest, decode_statement, pop_input, role9_signing_input, ArtifactDestination,
    ArtifactEvidenceOnly, ArtifactIngestInput, ArtifactIngestVerdict, ArtifactSignatureVerifier,
    EvidenceOnlyReason, IngestErrorKind, POP_CONTEXT, PURPOSE_ARTIFACT, TAG,
};

fn sh(key: [u8; 48]) -> Vec<u8> {
    let mut out = Vec::new();
    put_b(&mut out, b"pqvcs-profile-strict-v1").unwrap();
    put_b(&mut out, b"ML-DSA-87").unwrap();
    put_n(&mut out, 1).unwrap();
    put_b(&mut out, &key).unwrap();
    out
}

#[test]
fn decoder_rejects_wrong_tag_and_header_key_mismatch_with_positions() {
    assert_eq!(
        decode_statement(b"pqvcs/x/v1\0", &ProfileSet::all())
            .unwrap_err()
            .kind,
        IngestErrorKind::UnknownRecord
    );
    let public = vec![7u8; 2592];
    let (_, components) = typed_key_ids(b"ML-DSA-87", &public).unwrap();
    let mut wrong = components;
    wrong[0][0] ^= 1;
    let mut payload = TAG.to_vec();
    payload.extend_from_slice(&sh(wrong[0]));
    put_b(&mut payload, b"ML-DSA-87").unwrap();
    put_b(&mut payload, &public).unwrap();
    put_b(&mut payload, b"sha384").unwrap();
    put_b(&mut payload, &[3; 48]).unwrap();
    put_u64(&mut payload, 1);
    for _ in 0..5 {
        put_b(&mut payload, b"").unwrap();
    }
    put_u64(&mut payload, 1);
    let error = decode_statement(&payload, &ProfileSet::all()).unwrap_err();
    assert_eq!(error.kind, IngestErrorKind::ScopeMismatch);
    assert_eq!(error.field, "signedHeader.keyIds");
    assert_eq!(error.offset, 25);
}

#[test]
fn pop_context_uses_ord_prefix_and_refuses_legacy_pop_signature() {
    assert_eq!(POP_CONTEXT, b"ord/artifact-pop/1\0");

    let public = vec![7u8; 2592];
    let (typed_id, components) = typed_key_ids(b"ML-DSA-87", &public).unwrap();
    let signer = components[0];
    let mut payload = TAG.to_vec();
    payload.extend_from_slice(&sh(signer));
    put_b(&mut payload, b"ML-DSA-87").unwrap();
    put_b(&mut payload, &public).unwrap();
    put_b(&mut payload, b"sha384").unwrap();
    put_b(&mut payload, &[3; 48]).unwrap();
    put_u64(&mut payload, 1);
    for _ in 0..5 {
        put_b(&mut payload, b"").unwrap();
    }
    put_u64(&mut payload, 1);

    let destination = ArtifactDestination {
        ctx: Ctx {
            domain: [1; 16],
            journal: [2; 16],
            repo: Some([3; 16]),
            target_log: [4; 16],
            policy_epoch: 7,
        },
        profile: Profile::Strict,
        native_hash: HashAlg::Sha384,
        parent: [5; 48],
        prior_policy: [6; 48],
        account: [7; 16],
        lineage: [8; 16],
        nonce: [9; 16],
        acceptance_upper_ms: 1_000,
    };

    let decoded = decode_statement(&payload, &ProfileSet::all()).unwrap();
    let canonical_pop = pop_input(&destination, &decoded.typed_key).unwrap();
    assert!(canonical_pop.starts_with(b"ord/artifact-pop/1\0"));
    let role9_input = role9_signing_input(&destination, &decoded, &payload).unwrap();

    let mut legacy_pop = concat!("s", "or/artifact-pop/1\0").as_bytes().to_vec();
    legacy_pop.extend_from_slice(&canonical_pop[POP_CONTEXT.len()..]);

    struct ExactVerifier;
    impl ArtifactSignatureVerifier for ExactVerifier {
        fn verify_artifact_signature(
            &self,
            algorithm: &[u8],
            _public_key: &[u8],
            input: &[u8],
            signature: &[u8],
        ) -> bool {
            algorithm == b"ML-DSA-87" && input == signature
        }
    }

    struct SingleRoster(pqvcs_server_hosted_lifecycle::enrollment_pins::EnrollmentKeyFacts);
    impl EnrollmentRoster for SingleRoster {
        fn enrollment_facts(
            &self,
            key: &[u8; 48],
        ) -> Option<pqvcs_server_hosted_lifecycle::enrollment_pins::EnrollmentKeyFacts> {
            (*key == self.0.key).then_some(self.0)
        }
    }

    let roster = SingleRoster(
        pqvcs_server_hosted_lifecycle::enrollment_pins::EnrollmentKeyFacts {
            account: destination.account,
            lineage: destination.lineage,
            key: typed_id,
            status: LineageStatus::Active,
            purposes: PURPOSE_ARTIFACT,
            not_after_ms: 2_000,
        },
    );
    let packages = [
        Package {
            role: Role::OriginalSubject,
            signer: pqvcs_server_foundation::id::Digest48::from_array(signer),
            sig_alg: b"ML-DSA-87".to_vec(),
            sig: payload.clone(),
        },
        Package {
            role: Role::ScopedArtifactPromotion,
            signer: pqvcs_server_foundation::id::Digest48::from_array(signer),
            sig_alg: b"ML-DSA-87".to_vec(),
            sig: role9_input,
        },
    ];
    let hasher = |alg: &[u8], _bytes: &[u8]| (alg == b"sha384").then(|| vec![0xaa; 48]);

    let promoted = admit_artifact_ingest(
        ArtifactIngestInput {
            statement: &payload,
            packages: &packages,
            destination: &destination,
            pop_signature: &canonical_pop,
        },
        &ProfileSet::all(),
        &roster,
        &ExactVerifier,
        &hasher,
    )
    .unwrap();
    assert!(matches!(promoted, ArtifactIngestVerdict::Promote(_)));

    let refused = admit_artifact_ingest(
        ArtifactIngestInput {
            statement: &payload,
            packages: &packages,
            destination: &destination,
            pop_signature: &legacy_pop,
        },
        &ProfileSet::all(),
        &roster,
        &ExactVerifier,
        &hasher,
    )
    .unwrap();
    assert!(matches!(
        refused,
        ArtifactIngestVerdict::EvidenceOnly(ArtifactEvidenceOnly {
            reason: EvidenceOnlyReason::ProofOfPossessionInvalid,
            ..
        })
    ));
}

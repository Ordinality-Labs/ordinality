use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
use pqvcs_server_hosted_lifecycle::artifact_ingest::ArtifactEvidenceOnly;
use pqvcs_server_hosted_lifecycle::release_monotonicity::{ReleaseEvidenceInput, ReleasePrestate};
use pqvcs_server_ops_core::release_manifest::ReleaseManifest;

use pqvcs_server_foundation::rec_codec::SignedHeader;
use pqvcs_server_hosted_lifecycle::artifact_ingest::EvidenceOnlyReason;
use pqvcs_server_hosted_lifecycle::release_closure::{
    require_native_id, validate_closure, HistoricalArtifactEvidence, NativeRevisionFacts,
    NativeSourceResolution, OtherEvidence, PromotedArtifactEvidence, ReleaseClosureError,
    ReleaseClosureInput, ReleaseEvidenceResolution, ReleaseProvenance,
};
use pqvcs_server_ops_core::release_manifest::Artifact;

fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: [1; 16],
        journal: [2; 16],
        repo: Some([3; 16]),
        target_log: [4; 16],
        policy_epoch: 7,
    }
}

fn prestate() -> ReleasePrestate {
    ReleasePrestate {
        profile: Profile::Strict,
        native_hash: HashAlg::Sha384,
        ctx: ctx(),
        account: [7; 16],
        lineage: [8; 16],
        parent: [5; 48],
        prior_policy: [6; 48],
        acceptance_upper_ms: 1_000,
        log_issuance_root: [9; 48],
        independent_approvals_required: 0,
        capability_enabled: true,
    }
}

fn manifest() -> ReleaseManifest {
    ReleaseManifest {
        header: SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![[1; 48]],
            profile_offset: 0,
        },
        ctx: ctx(),
        channel: b"stable".to_vec(),
        channel_seq: 1,
        previous: None,
        source_repo: [9; 16],
        source_revision: id(10),
        tag_entry: None,
        evidence: vec![id(11), id(21), id(31)],
        artifacts: vec![
            Artifact {
                name: b"a.tar".to_vec(),
                digest: id(12),
            },
            Artifact {
                name: b"b.tar".to_vec(),
                digest: id(22),
            },
        ],
    }
}

fn source_current() -> NativeSourceResolution {
    NativeSourceResolution::Current(NativeRevisionFacts {
        repo: [9; 16],
        revision: id(10),
    })
}

fn promoted(statement: TypedId, artifact: TypedId) -> ReleaseEvidenceResolution {
    ReleaseEvidenceResolution::ArtifactPromoted(PromotedArtifactEvidence {
        entry: statement.clone(),
        statement,
        artifact,
        ctx: ctx(),
        profile: Profile::Strict,
        seq: 7,
    })
}

fn historical(statement: TypedId, artifact: TypedId) -> ReleaseEvidenceResolution {
    ReleaseEvidenceResolution::ArtifactHistorical(HistoricalArtifactEvidence {
        evidence: ArtifactEvidenceOnly {
            reason: EvidenceOnlyReason::MissingScopedPromotion,
            statement_id: statement,
            artifact,
        },
        evaluated_ctx: ctx(),
        evaluated_profile: Profile::Strict,
    })
}

fn input<'a>(
    source: &'a NativeSourceResolution,
    evidence: &'a [ReleaseEvidenceResolution],
) -> ReleaseClosureInput<'a> {
    ReleaseClosureInput {
        release: ReleaseEvidenceInput {
            manifest_bytes: b"",
            promotion_endorsement: None,
            root_package: None,
            root_operation: None,
            independent_approvals: 0,
            release_key: None,
        },
        source,
        tag: None,
        evidence,
    }
}

#[test]
fn stable_provenance_and_error_codes() {
    assert_eq!(
        ReleaseProvenance::Current.code(),
        "RELEASE_PROVENANCE_CURRENT"
    );
    assert_eq!(
        ReleaseProvenance::LegacyBackfill.code(),
        "RELEASE_PROVENANCE_LEGACY_BACKFILL"
    );
    let error = ReleaseClosureError::missing("artifact.binding", 3);
    assert_eq!(error.code(), "ERR_RELEASE_CLOSURE_MISSING_EVIDENCE");
    assert_eq!(error.position(), Some(3));
}

#[test]
fn native_partition_requires_exact_algorithm_and_width() {
    let mut wrong_algorithm = id(1);
    wrong_algorithm.alg = HashAlg::Sha512;
    wrong_algorithm.digest = vec![1; 64];
    let error = require_native_id(&wrong_algorithm, HashAlg::Sha384, "test", 2).unwrap_err();
    assert!(matches!(
        error,
        ReleaseClosureError::ScopeMismatch {
            field: "test",
            position: 2,
        }
    ));

    let wrong_width = TypedId {
        alg: HashAlg::Sha384,
        digest: vec![1; 47],
    };
    let error = require_native_id(&wrong_width, HashAlg::Sha384, "test", 4).unwrap_err();
    assert!(matches!(
        error,
        ReleaseClosureError::MalformedInput {
            field: "test",
            position: 4,
        }
    ));
}

#[test]
fn evidence_resolution_order_is_not_significant() {
    let manifest = manifest();
    let source = source_current();
    let evidence = vec![
        ReleaseEvidenceResolution::Other(OtherEvidence { id: id(31) }),
        promoted(id(21), id(22)),
        promoted(id(11), id(12)),
    ];
    let input = input(&source, &evidence);
    let validated = validate_closure(&manifest, &input, &prestate()).unwrap();
    assert_eq!(validated.provenance, ReleaseProvenance::Current);
    assert_eq!(validated.artifacts.len(), 2);
    assert_eq!(
        validated.artifacts.first().unwrap().promoted_evidence,
        vec![id(11)]
    );
    assert_eq!(
        validated.artifacts.get(1).unwrap().promoted_evidence,
        vec![id(21)]
    );
}

#[test]
fn unrelated_artifact_evidence_refuses_before_closure() {
    let manifest = manifest();
    let source = source_current();
    let evidence = vec![
        promoted(id(11), id(0x99)),
        promoted(id(21), id(22)),
        ReleaseEvidenceResolution::Other(OtherEvidence { id: id(31) }),
    ];
    let input = input(&source, &evidence);
    let error = validate_closure(&manifest, &input, &prestate()).unwrap_err();
    assert!(matches!(
        error,
        ReleaseClosureError::ScopeMismatch {
            field: "evidence.artifact",
            position: 0,
        }
    ));
}

#[test]
fn historical_artifact_evidence_labels_legacy_backfill() {
    let mut manifest = manifest();
    manifest.evidence = vec![id(11)];
    manifest.artifacts.truncate(1);
    let source = source_current();
    let evidence = vec![historical(id(11), id(12))];
    let input = input(&source, &evidence);
    let validated = validate_closure(&manifest, &input, &prestate()).unwrap();
    assert_eq!(validated.provenance, ReleaseProvenance::LegacyBackfill);
    assert_eq!(
        validated.artifacts.first().unwrap().historical_evidence,
        vec![id(11)]
    );
}

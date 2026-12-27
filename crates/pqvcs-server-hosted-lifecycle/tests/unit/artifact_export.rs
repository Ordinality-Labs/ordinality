use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_proofs_custody::external_pin::PinFile;
use pqvcs_wire::capsule::Id;

// Feature: m4-server-core, Property AT-C18: artifact export authorization is exact before any evidence probe.

use pqvcs_server_hosted_lifecycle::artifact_export::{
    authorize_artifact_export, ArtifactExportAuthorizationInput, ArtifactExportEntitlement,
    ArtifactExportError, ArtifactExportScope, ArtifactExportSelector,
};

fn id(fill: u8) -> Id {
    (b"sha384".to_vec(), vec![fill; 48])
}

fn selector() -> ArtifactExportSelector {
    ArtifactExportSelector {
        repo: [3; 16],
        subject: id(0x10),
        result: id(0x11),
        seq: 41,
        index: 6,
        profile: Profile::Strict,
    }
}

fn pin(domain: [u8; 16]) -> PinFile {
    PinFile {
        domain,
        genesis: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![1; 48],
        },
        root_profile: b"pqvcs-profile-strict-v1".to_vec(),
        root_alg: b"root".to_vec(),
        root_public: vec![2; 60],
        root_id: [2; 48],
        native_hash: b"sha384".to_vec(),
        region: b"region".to_vec(),
        owner: [4; 16],
        owner_typed_pk: b"owner".to_vec(),
        recovery: [3; 48],
        policy: [4; 48],
        origin: b"origin".to_vec(),
        roster: [5; 48],
        publisher_note_key: b"note".to_vec(),
        write_floor: 2,
        storage_role: 1,
        legacy: Vec::new(),
    }
}

fn scope() -> ArtifactExportScope {
    ArtifactExportScope {
        domain: [1; 16],
        journal: [2; 16],
        repo: [3; 16],
        target_log: [4; 16],
        policy_epoch: 7,
    }
}

#[test]
fn positive_authorization_binds_selector_scope_pin_and_entitlement() {
    let selector = selector();
    let pin = pin([1; 16]);
    let input = ArtifactExportAuthorizationInput {
        selector: &selector,
        scope: scope(),
        pin: &pin,
        entitlement: Some(ArtifactExportEntitlement::FullDomainAudit),
    };
    let permit = authorize_artifact_export(&input).expect("permit");
    assert_eq!(permit.selector(), &selector);
    assert_eq!(permit.scope(), scope());
    assert_eq!(permit.pin(), &pin);
    assert_eq!(
        permit.entitlement(),
        ArtifactExportEntitlement::FullDomainAudit
    );
}

#[test]
fn malformed_or_mixed_scope_is_refused_before_a_permit_exists() {
    let pin = pin([1; 16]);
    let mut bad = selector();
    bad.subject.1.pop();
    let input = ArtifactExportAuthorizationInput {
        selector: &bad,
        scope: scope(),
        pin: &pin,
        entitlement: Some(ArtifactExportEntitlement::FullDomainAudit),
    };
    assert!(matches!(
        authorize_artifact_export(&input),
        Err(ArtifactExportError::MalformedInput {
            field: "subject",
            ..
        })
    ));

    let selector = selector();
    let wrong_pin = self::pin([9; 16]);
    let input = ArtifactExportAuthorizationInput {
        selector: &selector,
        scope: scope(),
        pin: &wrong_pin,
        entitlement: Some(ArtifactExportEntitlement::FullDomainAudit),
    };
    assert!(matches!(
        authorize_artifact_export(&input),
        Err(ArtifactExportError::MalformedInput {
            field: "pin.domain",
            ..
        })
    ));
}

#[test]
fn absent_entitlement_is_concealed_without_existence_information() {
    let selector = selector();
    let pin = pin([1; 16]);
    let input = ArtifactExportAuthorizationInput {
        selector: &selector,
        scope: scope(),
        pin: &pin,
        entitlement: None,
    };
    assert_eq!(
        authorize_artifact_export(&input).unwrap_err(),
        ArtifactExportError::Concealed
    );
    assert_eq!(
        ArtifactExportError::Concealed.code(),
        "ERR_CONCEALMENT_ACL_CONCEALED"
    );
}

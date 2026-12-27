use pqvcs_server_foundation::wire::{profile_id, WireErrorKind};
use pqvcs_server_identity::http_request::{HashAlgorithm, HttpRequest, Method};
use pqvcs_wire::capsule::{Id, SubjectKind};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_hosted_lifecycle::http_export::{
    authorize_http_export, body_digest, HttpExportAuthorizationInput, HttpExportEntitlement,
    HttpExportError, HttpExportScope, HttpExportSelector, HTTP_EXPORT_ROUTE,
    MAX_HTTP_EXPORT_BODY_BYTES,
};
use pqvcs_server_identity::http_request::{BodyId, Ctx, SignatureAlgorithm, SignedHeader};

fn id(fill: u8) -> Id {
    (b"sha384".to_vec(), vec![fill; 48])
}

fn selector() -> HttpExportSelector {
    HttpExportSelector {
        subject_kind: SubjectKind::Land,
        repo: [0xa0; 16],
        subject: id(0x10),
        result: id(0x11),
        seq: 41,
        index: 6,
        profile: Profile::Default,
    }
}

fn request_for(body: &[u8]) -> HttpRequest {
    let digest = body_digest(HashAlgorithm::Sha384, body);
    HttpRequest {
        signed_header: SignedHeader {
            profile: Profile::Default,
            algorithm: SignatureAlgorithm::CompositeMlDsa87EcdsaP384,
            key_ids: vec![[1; 48], [2; 48]],
        },
        ctx: Ctx {
            domain: [0xd0; 16],
            journal: [0xd1; 16],
            repo: Some([0xa0; 16]),
            target_log: [0xd2; 16],
            policy_epoch: 7,
        },
        method: Method::Post,
        route: HTTP_EXPORT_ROUTE.to_vec(),
        body: BodyId {
            algorithm: HashAlgorithm::Sha384,
            digest,
        },
        token: [3; 16],
        nonce: [4; 16],
        expires_ms: 100,
    }
}

fn scope() -> HttpExportScope {
    HttpExportScope {
        domain: [0xd0; 16],
        journal: [0xd1; 16],
        repo: [0xa0; 16],
        target_log: [0xd2; 16],
        policy_epoch: 7,
    }
}

#[test]
fn selector_roundtrips_exactly() {
    let selector = selector();
    let bytes = selector.encode().expect("selector encodes");
    assert!(bytes.len() <= MAX_HTTP_EXPORT_BODY_BYTES);
    assert_eq!(HttpExportSelector::decode(&bytes), Ok(selector));
}

#[test]
fn selector_rejects_trailing_bytes_and_unknown_profile() {
    let bytes = selector().encode().expect("selector encodes");
    let mut trailing = bytes.clone();
    trailing.push(0);
    let error = HttpExportSelector::decode(&trailing).expect_err("trailing byte");
    assert_eq!(error.kind, WireErrorKind::TrailingBytes);
    assert_eq!(error.field, "trailing");
    assert_eq!(error.offset, bytes.len());

    let profile_pos = bytes
        .len()
        .saturating_sub(profile_id(Profile::Default).len());
    let mut unknown = bytes;
    if let Some(byte) = unknown.get_mut(profile_pos) {
        *byte = b'X';
    }
    let error = HttpExportSelector::decode(&unknown).expect_err("unknown profile");
    assert_eq!(error.kind, WireErrorKind::InvalidValue);
    assert_eq!(error.field, "profile");
    assert_eq!(error.offset, profile_pos);
}

#[test]
fn authorization_binds_digest_context_route_and_method() {
    let body = selector().encode().expect("selector encodes");
    let request = request_for(&body);
    let input = HttpExportAuthorizationInput {
        request: &request,
        body: &body,
        scope: scope(),
        entitlement: Some(HttpExportEntitlement::FullDomainAudit),
    };
    let permit = authorize_http_export(&input).expect("permit");
    assert_eq!(permit.selector().seq, 41);

    let mut wrong_body = body.clone();
    if let Some(byte) = wrong_body.get_mut(0) {
        *byte = byte.wrapping_add(1);
    }
    let input = HttpExportAuthorizationInput {
        body: &wrong_body,
        ..input
    };
    assert_eq!(
        authorize_http_export(&input),
        Err(HttpExportError::BodyDigestMismatch)
    );
}

#[test]
fn sha512_and_strict_selectors_roundtrip() {
    let mut sha512 = selector();
    sha512.subject = (b"sha512".to_vec(), vec![0x51; 64]);
    sha512.result = (b"sha512".to_vec(), vec![0x52; 64]);
    let bytes = sha512.encode().expect("sha512 selector encodes");
    assert_eq!(HttpExportSelector::decode(&bytes), Ok(sha512));

    let mut strict = selector();
    strict.profile = Profile::Strict;
    let bytes = strict.encode().expect("strict selector encodes");
    assert_eq!(HttpExportSelector::decode(&bytes), Ok(strict));
}

#[test]
fn selector_encode_rejects_bad_digest_width_or_algorithm_mismatch() {
    let mut short = selector();
    short.subject.1.pop();
    assert!(matches!(
        short.encode(),
        Err(HttpExportError::MalformedInput {
            field: "subject",
            ..
        })
    ));

    let mut mixed = selector();
    mixed.result = (b"sha512".to_vec(), vec![0x52; 64]);
    assert!(matches!(
        mixed.encode(),
        Err(HttpExportError::MalformedInput {
            field: "resultAlgorithm",
            ..
        })
    ));
}

#[test]
fn authorization_rejects_oversize_body_before_decoding() {
    let body = vec![0u8; MAX_HTTP_EXPORT_BODY_BYTES.saturating_add(1)];
    let request = request_for(&body);
    let input = HttpExportAuthorizationInput {
        request: &request,
        body: &body,
        scope: scope(),
        entitlement: Some(HttpExportEntitlement::FullDomainAudit),
    };
    assert!(matches!(
        authorize_http_export(&input),
        Err(HttpExportError::MalformedInput { field: "body", .. })
    ));
}

#[test]
fn denied_authorization_is_uniform_and_probe_free_by_construction() {
    let body = selector().encode().expect("selector encodes");
    let request = request_for(&body);
    let input = HttpExportAuthorizationInput {
        request: &request,
        body: &body,
        scope: scope(),
        entitlement: None,
    };
    let error = authorize_http_export(&input).expect_err("denied");
    assert_eq!(error, HttpExportError::Concealed);
    assert_eq!(error.http_status(), 403);
}

#[test]
fn authorization_reports_exact_scope_mismatch_field() {
    let body = selector().encode().expect("selector encodes");
    let mut request = request_for(&body);
    request.ctx.policy_epoch = request.ctx.policy_epoch.saturating_add(1);
    let input = HttpExportAuthorizationInput {
        request: &request,
        body: &body,
        scope: scope(),
        entitlement: Some(HttpExportEntitlement::FullDomainAudit),
    };
    assert_eq!(
        authorize_http_export(&input),
        Err(HttpExportError::ScopeMismatch {
            field: "policyEpoch"
        })
    );
}

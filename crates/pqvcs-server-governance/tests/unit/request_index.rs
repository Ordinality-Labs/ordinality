use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::id::Digest48;

use pqvcs_server_governance::request_index::{
    corrupted, decode_link, decode_record, encode_link, encode_record, RequestIndexLimits,
    RequestIntent, RequestScope, RequestToken, StoredLink,
};

fn scope(fill: u8) -> RequestScope {
    RequestScope::new(
        [fill; 16],
        [fill.wrapping_add(1); 16],
        [fill.wrapping_add(2); 16],
    )
}

// Feature: m4-server-core, Property AT-08/AT-C08: immutable request index codecs are exact
#[test]
fn request_index_positive_record_and_link_roundtrip_are_exact() {
    let payload_digest = Digest48::from_array([7; 48]);
    let record_digest = Digest48::from_array([8; 48]);
    let record = encode_record(
        scope(3),
        RequestToken::from_u64(9),
        payload_digest,
        b"signed first intent",
    )
    .expect("encode record");
    let decoded = decode_record(&record, 1024).expect("decode record");
    assert_eq!(decoded.0, scope(3));
    assert_eq!(decoded.1, RequestToken::from_u64(9));
    assert_eq!(decoded.2, payload_digest);
    assert_eq!(decoded.3, b"signed first intent");

    let link = StoredLink {
        scope: scope(3),
        token: RequestToken::from_u64(9),
        payload_digest,
        record_digest,
    };
    let encoded = encode_link(link).expect("encode link");
    assert_eq!(decode_link(&encoded).expect("decode link"), link);
}

// Feature: m4-server-core, Property AT-C08: malformed immutable index bytes fail closed
#[test]
fn request_index_negative_malformed_link_and_record_are_storage_corruption() {
    assert_eq!(decode_link(b""), Err(corrupted()));
    assert_eq!(decode_link(b"not a link"), Err(corrupted()));
    assert_eq!(decode_record(b"", 32), Err(corrupted()));

    let payload_digest = Digest48::from_array([7; 48]);
    let mut record = encode_record(scope(4), RequestToken::from_u64(4), payload_digest, b"x")
        .expect("encode record");
    record.pop();
    assert_eq!(decode_record(&record, 32), Err(corrupted()));
}

#[test]
fn request_index_positive_action_expect_scope_preserves_field_order() {
    let expect = pqvcs_server_identity::action_v2::Expect {
        domain: [1; 16],
        repo_log: [2; 16],
        repo_id: [3; 16],
        native: pqvcs_server_foundation::rec_codec::HashAlg::Sha384,
    };
    let scoped = RequestScope::from(&expect);
    assert_eq!(scoped.domain(), &[1; 16]);
    assert_eq!(scoped.repo_log(), &[2; 16]);
    assert_eq!(scoped.repo_id(), &[3; 16]);
}

#[test]
fn request_index_negative_empty_signed_intent_and_bad_token_width_are_refused() {
    assert_eq!(
        RequestIntent::new(scope(1), RequestToken::from_u64(1), Vec::new(), Vec::new()),
        Err(DomainError::refused(RefusalReason::MalformedInput))
    );
    assert_eq!(
        RequestToken::from_slice(b"short"),
        Err(DomainError::refused(RefusalReason::MalformedInput))
    );
    assert_eq!(
        RequestIndexLimits::new(0, 1),
        Err(DomainError::refused(RefusalReason::BoundExceeded))
    );
}

use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::ProfileSet;

// Feature: m4-server-core, Property AT-13/AT-C11: http-request/v1 wire codec and admission
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_identity::field_wire::{test_b, MIN_KEY_ID_ITEM_LEN};
use pqvcs_server_identity::http_request::{
    BodyId, Ctx, ErrorLabel, Expect, HashAlgorithm, HttpRequest, Method, SignatureAlgorithm,
    SignedHeader, WireError, KEY_ID_LEN, SH_PROFILE_CONTENT_OFFSET, TAG,
};
use pqvcs_wire_test_support::rec_codec::Parts;

fn test_n(value: usize) -> Vec<u8> {
    u32::try_from(value).unwrap().to_be_bytes().to_vec()
}

fn test_u(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn test_d(fill: u8) -> Vec<u8> {
    test_b(&[fill; 16])
}

fn test_k(fill: u8) -> Vec<u8> {
    test_b(&[fill; 48])
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", b"pqvcs/http-request/v1\0".to_vec()),
        ("sh.profile", test_b(b"pqvcs-profile-strict-v1")),
        ("sh.algorithm", test_b(b"ML-DSA-87")),
        ("sh.keyIDs", test_n(1)),
        ("sh.keyID", test_k(0x11)),
        ("ctx.domain", test_d(1)),
        ("ctx.journal", test_d(2)),
        ("ctx.repo", test_d(3)),
        ("ctx.targetLog", test_d(4)),
        ("ctx.policyEpoch", test_u(7)),
        ("method", test_u(1)),
        ("route", test_b(b"/v1/repos/change")),
        ("body.alg", test_b(b"sha384")),
        ("body.digest", test_b(&[6; 48])),
        ("token", test_d(7)),
        ("nonce", test_d(8)),
        ("expiresMs", test_u(2_000)),
    ])
}

fn composite_parts() -> Parts {
    let mut key_ids = test_k(0x21);
    key_ids.extend_from_slice(&test_k(0x22));
    parts()
        .with("sh.profile", test_b(b"pqvcs-profile-default-v1"))
        .with("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512"))
        .with("sh.keyIDs", test_n(2))
        .with("sh.keyID", key_ids)
}

fn duplicate_composite_key_parts() -> (Parts, usize) {
    let mut key_ids = test_k(0x21);
    key_ids.extend_from_slice(&test_k(0x21));
    let p = composite_parts().with("sh.keyID", key_ids);
    let second_content = p.at("sh.keyID") + 52 + 4;
    (p, second_content)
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

fn body() -> BodyId {
    BodyId {
        algorithm: HashAlgorithm::Sha384,
        digest: vec![6; 48],
    }
}

fn pins() -> Expect {
    Expect {
        ctx: ctx(),
        method: Method::Post,
        route: b"/v1/repos/change".to_vec(),
        body: body(),
        token: [7; 16],
        token_consumed: false,
        nonce_redeemed: false,
        now_ms: 1_000,
        zero_rtt: false,
    }
}

fn expected_record() -> HttpRequest {
    HttpRequest {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![[0x11; 48]],
        },
        ctx: ctx(),
        method: Method::Post,
        route: b"/v1/repos/change".to_vec(),
        body: body(),
        token: [7; 16],
        nonce: [8; 16],
        expires_ms: 2_000,
    }
}

fn decode_parts(parts: &Parts) -> Result<HttpRequest, WireError> {
    HttpRequest::decode(&parts.bytes(), &pins())
}

fn error(label: ErrorLabel, field: &'static str, offset: usize) -> WireError {
    WireError::new(label, field, offset)
}

fn assert_error(parts: &Parts, label: ErrorLabel, field: &'static str, offset: usize) {
    assert_eq!(decode_parts(parts), Err(error(label, field, offset)));
}

fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

fn expected_truncation_error(parts: &Parts, cut: usize) -> WireError {
    let key_count_at = parts.at("sh.keyIDs");
    let first_key_at = parts.at("sh.keyID");
    let minimum_list_end = first_key_at + MIN_KEY_ID_ITEM_LEN;
    if cut >= first_key_at && cut < minimum_list_end {
        return error(ErrorLabel::Malformed, "sh.keyIDs", key_count_at);
    }

    let mut start = 0usize;
    for (field, bytes) in &parts.0 {
        let field: &'static str = field;
        let end = start + bytes.len();
        if cut < end {
            if field == "tag"
                || matches!(
                    field,
                    "sh.keyIDs" | "ctx.policyEpoch" | "method" | "expiresMs"
                )
            {
                return error(ErrorLabel::Truncated, field, cut);
            }
            let content = start + 4;
            if cut < content {
                return error(ErrorLabel::Truncated, field, cut);
            }
            return error(ErrorLabel::Malformed, field, start);
        }
        start = end;
    }
    panic!("cut {cut} is outside the valid vector");
}

#[test]
fn positive_vector_decodes_and_reencodes_byte_for_byte() {
    let p = parts();
    let bytes = p.bytes();
    const TAG_HEX: [u8; 22] = [
        0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x68, 0x74, 0x74, 0x70, 0x2d, 0x72, 0x65, 0x71, 0x75,
        0x65, 0x73, 0x74, 0x2f, 0x76, 0x31, 0x00,
    ];
    assert_eq!(TAG.len(), 22);
    assert_eq!(&bytes[..TAG.len()], &TAG_HEX);
    assert_eq!(bytes.len(), 344);

    let record = HttpRequest::decode(&bytes, &pins()).unwrap();
    assert_eq!(record, expected_record());
    assert_eq!(record.encode().unwrap(), bytes);
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );

    let root_parts = p.with("route", test_b(b"/"));
    let mut root_pins = pins();
    root_pins.route = b"/".to_vec();
    let root = HttpRequest::decode(&root_parts.bytes(), &root_pins).unwrap();
    assert_eq!(root.encode().unwrap(), root_parts.bytes());

    let domain_parts = p.with("ctx.repo", test_b(&[]));
    let mut domain_pins = pins();
    domain_pins.ctx.repo = None;
    let domain = HttpRequest::decode(&domain_parts.bytes(), &domain_pins).unwrap();
    assert_eq!(domain.encode().unwrap(), domain_parts.bytes());

    let sha512_parts = p
        .with("body.alg", test_b(b"sha512"))
        .with("body.digest", test_b(&[9; 64]));
    let mut sha512_pins = pins();
    sha512_pins.body = BodyId {
        algorithm: HashAlgorithm::Sha512,
        digest: vec![9; 64],
    };
    let wide = HttpRequest::decode(&sha512_parts.bytes(), &sha512_pins).unwrap();
    assert_eq!(wide.encode().unwrap(), sha512_parts.bytes());
}

#[test]
fn composite_signed_header_roundtrips_and_duplicate_key_ids_are_invalid() {
    let p = composite_parts();
    let bytes = p.bytes();
    let record = HttpRequest::decode(&bytes, &pins()).unwrap();
    assert_eq!(record.signed_header.profile, Profile::Default);
    assert_eq!(
        record.signed_header.algorithm,
        SignatureAlgorithm::CompositeMlDsa87EcdsaP384
    );
    assert_eq!(
        record.signed_header.key_ids,
        vec![[0x21; KEY_ID_LEN], [0x22; KEY_ID_LEN]]
    );
    assert_eq!(record.encode().unwrap(), bytes);
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Default)),
        Ok(())
    );

    let (duplicate, second_content) = duplicate_composite_key_parts();
    assert_error(
        &duplicate,
        ErrorLabel::InvalidValue,
        "sh.keyID",
        second_content,
    );

    let mut duplicate_record = record;
    duplicate_record.signed_header.key_ids[1] = [0x21; KEY_ID_LEN];
    assert_eq!(
        duplicate_record.encode(),
        Err(error(ErrorLabel::InvalidValue, "sh.keyID", second_content,))
    );
}

#[test]
fn near_miss_tags_are_unknown_record_at_zero() {
    for tag in [
        &b"pqvcs/http-request/v2\0"[..],
        b"pqvcs/Http-request/v1\0",
        b"pqvcs/http-request/v1x",
    ] {
        assert_eq!(tag.len(), TAG.len());
        assert_error(
            &parts().with("tag", tag.to_vec()),
            ErrorLabel::UnknownRecord,
            "tag",
            0,
        );
    }
}

#[test]
fn signed_header_field_negatives_have_exact_positions() {
    let p = parts();
    assert_error(
        &p.with("sh.profile", test_b(b"pqvcs-profile-unknown")),
        ErrorLabel::InvalidValue,
        "sh.profile",
        p.at("sh.profile") + 4,
    );
    assert_error(
        &p.with("sh.algorithm", test_b(b"ML-DSA-88")),
        ErrorLabel::InvalidValue,
        "sh.algorithm",
        p.at("sh.algorithm") + 4,
    );
    assert_error(
        &p.with("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512")),
        ErrorLabel::InvalidValue,
        "sh.algorithm",
        p.at("sh.algorithm") + 4,
    );
    assert_error(
        &p.with("sh.keyIDs", test_n(2)),
        ErrorLabel::InvalidValue,
        "sh.keyIDs",
        p.at("sh.keyIDs"),
    );
    assert_error(
        &p.with("sh.keyID", test_b(&[0x11; 47])),
        ErrorLabel::Malformed,
        "sh.keyID",
        p.at("sh.keyID"),
    );
}

#[test]
fn ctx_field_negatives_have_exact_positions() {
    let p = parts();
    for (part, field) in [
        ("ctx.domain", "ctx.domain"),
        ("ctx.journal", "ctx.journal"),
        ("ctx.repo", "ctx.repo"),
        ("ctx.targetLog", "ctx.targetLog"),
    ] {
        assert_error(
            &p.with(part, test_d(9)),
            ErrorLabel::ScopeMismatch,
            field,
            p.at(part) + 4,
        );
        assert_error(
            &p.with(part, test_b(&[7; 15])),
            ErrorLabel::Malformed,
            field,
            p.at(part),
        );
    }
    assert_error(
        &p.with("ctx.policyEpoch", test_u(8)),
        ErrorLabel::ScopeMismatch,
        "ctx.policyEpoch",
        p.at("ctx.policyEpoch") + 7,
    );
    assert_error(
        &p.with("ctx.repo", test_b(&[])),
        ErrorLabel::ScopeMismatch,
        "ctx.repo",
        p.at("ctx.repo") + 4,
    );
}

#[test]
fn method_and_route_negatives_have_exact_positions() {
    let p = parts();
    for method in [0u64, 4] {
        assert_error(
            &p.with("method", test_u(method)),
            ErrorLabel::InvalidValue,
            "method",
            p.at("method") + 7,
        );
    }
    assert_error(
        &p.with("method", test_u(2)),
        ErrorLabel::ScopeMismatch,
        "method",
        p.at("method") + 7,
    );

    for route in [
        &b""[..],
        b"v1/repos/change",
        b"/v1//repos/change",
        b"/v1/repos/change/",
        b"/v1/./repos/change",
        b"/v1/../repos/change",
        b"/v1/repos/change?x=1",
        b"/v1/repos/change%20x",
        b"/v1/repos/change#x",
        b"\\v1\\repos\\change",
        b"/v1/repos/ch ange",
        b"/v1/repos/\xff",
    ] {
        assert_error(
            &p.with("route", test_b(route)),
            ErrorLabel::InvalidValue,
            "route",
            p.at("route"),
        );
    }
    assert_error(
        &p.with("route", test_b(b"/v1/repos/other")),
        ErrorLabel::ScopeMismatch,
        "route",
        p.at("route") + 4,
    );
}

#[test]
fn body_token_nonce_and_expiry_negatives_have_exact_positions() {
    let p = parts();
    assert_error(
        &p.with("body.alg", test_b(b"sha1")),
        ErrorLabel::InvalidValue,
        "body.alg",
        p.at("body.alg") + 4,
    );
    assert_error(
        &p.with("body.digest", test_b(&[6; 47])),
        ErrorLabel::Malformed,
        "body.digest",
        p.at("body.digest"),
    );
    assert_error(
        &p.with("body.digest", test_b(&[9; 48])),
        ErrorLabel::ScopeMismatch,
        "body.digest",
        p.at("body.digest") + 4,
    );
    let wide = p
        .with("body.alg", test_b(b"sha512"))
        .with("body.digest", test_b(&[6; 64]));
    assert_error(
        &wide,
        ErrorLabel::ScopeMismatch,
        "body.alg",
        p.at("body.alg") + 4,
    );

    assert_error(
        &p.with("token", test_b(&[7; 15])),
        ErrorLabel::Malformed,
        "token",
        p.at("token"),
    );
    assert_error(
        &p.with("token", test_d(9)),
        ErrorLabel::ScopeMismatch,
        "token",
        p.at("token") + 4,
    );
    let consumed = pins();
    let consumed = Expect {
        token_consumed: true,
        ..consumed
    };
    assert_eq!(
        HttpRequest::decode(&p.bytes(), &consumed),
        Err(error(ErrorLabel::StaleNonce, "token", p.at("token") + 4,))
    );

    assert_error(
        &p.with("nonce", test_b(&[8; 15])),
        ErrorLabel::Malformed,
        "nonce",
        p.at("nonce"),
    );
    let reused = Expect {
        nonce_redeemed: true,
        ..pins()
    };
    assert_eq!(
        HttpRequest::decode(&p.bytes(), &reused),
        Err(error(ErrorLabel::StaleNonce, "nonce", p.at("nonce") + 4,))
    );

    for expires in [999u64, 1_000] {
        assert_error(
            &p.with("expiresMs", test_u(expires)),
            ErrorLabel::StaleNonce,
            "expiresMs",
            p.at("expiresMs") + 7,
        );
    }
}

#[test]
fn zero_rtt_is_never_admitted_as_a_transport() {
    let zero = Expect {
        zero_rtt: true,
        ..pins()
    };
    assert_eq!(
        HttpRequest::decode(&parts().bytes(), &zero),
        Err(error(ErrorLabel::NotEnabled, "tag", 0))
    );
}

#[test]
fn inactive_profile_is_never_admitted() {
    let record = HttpRequest::decode(&parts().bytes(), &pins()).unwrap();
    let inactive = ProfileSet::singleton(Profile::Default);
    let refusal = error(
        ErrorLabel::NotEnabled,
        "sh.profile",
        SH_PROFILE_CONTENT_OFFSET,
    );
    assert_eq!(record.admit(&inactive), Err(refusal.clone()));
    assert_eq!(record.admit(&inactive), Err(refusal));
    assert_eq!(
        record.admit(&ProfileSet::singleton(Profile::Strict)),
        Ok(())
    );
}

#[test]
fn encoder_refuses_noncanonical_public_fields() {
    let p = parts();
    let mut bad_route = expected_record();
    bad_route.route = b"/v1/./x".to_vec();
    assert_eq!(
        bad_route.encode(),
        Err(error(ErrorLabel::InvalidValue, "route", p.at("route")))
    );

    let mut bad_digest = expected_record();
    bad_digest.body.digest = vec![6; 47];
    assert_eq!(
        bad_digest.encode(),
        Err(error(
            ErrorLabel::Malformed,
            "body.digest",
            p.at("body.digest"),
        ))
    );

    let mut bad_header = expected_record();
    bad_header.signed_header.key_ids.push([0x12; 48]);
    assert_eq!(
        bad_header.encode(),
        Err(error(
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            p.at("sh.keyIDs"),
        ))
    );
}

#[test]
fn domain_error_mapping_uses_the_nearest_refusal_reason() {
    assert_eq!(
        DomainError::from(error(ErrorLabel::UnknownRecord, "tag", 0)),
        DomainError::refused(RefusalReason::MalformedInput)
    );
    assert_eq!(
        DomainError::from(error(ErrorLabel::ScopeMismatch, "ctx.domain", 0)),
        DomainError::refused(RefusalReason::AuthorityDomainMismatch)
    );
    assert_eq!(
        DomainError::from(error(ErrorLabel::ScopeMismatch, "ctx.repo", 0)),
        DomainError::refused(RefusalReason::RepoLogMismatch)
    );
    assert_eq!(
        DomainError::from(error(ErrorLabel::NotEnabled, "sh.profile", 26)),
        DomainError::refused(RefusalReason::CapabilityUnavailable)
    );
}

#[test]
fn refusals_are_deterministic_and_do_not_change_inputs_or_records() {
    let good = parts().bytes();
    let expect = pins();
    let good_before = good.clone();
    let expect_before = expect.clone();
    assert_eq!(
        HttpRequest::decode(&good, &expect),
        HttpRequest::decode(&good, &expect)
    );
    assert_eq!(good, good_before);
    assert_eq!(expect, expect_before);

    let bad = parts().with("method", test_u(0)).bytes();
    let bad_before = bad.clone();
    let first = HttpRequest::decode(&bad, &expect).unwrap_err();
    let second = HttpRequest::decode(&bad, &expect).unwrap_err();
    assert_eq!(first, second);
    assert_eq!(bad, bad_before);
    assert_eq!(expect, expect_before);

    let record = expected_record();
    let record_before = record.clone();
    let inactive = ProfileSet::singleton(Profile::Default);
    let first_refusal = record.admit(&inactive).unwrap_err();
    let second_refusal = record.admit(&inactive).unwrap_err();
    assert_eq!(first_refusal, second_refusal);
    assert_eq!(record, record_before);
}

#[test]
fn every_truncation_length_has_the_exact_prescribed_error() {
    let p = parts();
    let good = p.bytes();
    for cut in 0..good.len() {
        assert_eq!(
            HttpRequest::decode(&good[..cut], &pins()),
            Err(expected_truncation_error(&p, cut)),
            "cut {cut}"
        );
    }
}

#[test]
fn huge_counts_and_lengths_are_refused_before_allocation() {
    let p = parts();
    let count_at = p.at("sh.keyIDs");
    let mut tiny = Vec::new();
    tiny.extend_from_slice(TAG);
    tiny.extend_from_slice(&test_b(b"pqvcs-profile-strict-v1"));
    tiny.extend_from_slice(&test_b(b"ML-DSA-87"));
    tiny.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        HttpRequest::decode(&tiny, &pins()),
        Err(error(ErrorLabel::Malformed, "sh.keyIDs", count_at))
    );

    for part in [
        "sh.profile",
        "sh.algorithm",
        "sh.keyID",
        "ctx.domain",
        "ctx.journal",
        "ctx.repo",
        "ctx.targetLog",
        "route",
        "body.alg",
        "body.digest",
        "token",
        "nonce",
    ] {
        let mut huge_length = p.bytes();
        write_u32(&mut huge_length, p.at(part), u32::MAX);
        assert_eq!(
            HttpRequest::decode(&huge_length, &pins()),
            Err(error(ErrorLabel::Malformed, part, p.at(part))),
            "part {part}"
        );
    }
}

#[test]
fn trailing_byte_is_refused_at_first_unconsumed_byte() {
    let mut trailing = parts().bytes();
    let total = trailing.len();
    trailing.push(0);
    assert_eq!(
        HttpRequest::decode(&trailing, &pins()),
        Err(error(ErrorLabel::TrailingBytes, "trailing", total))
    );
}

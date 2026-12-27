use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{HashAlg, MAX_RECORD_BYTES};
use pqvcs_server_ops_workflows::evidence_manifest::{EvidenceManifest, StatementBinding, TAG};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: evidencemanifest/v1 positive and single-field negatives

fn enc_id512(fill: u8) -> Vec<u8> {
    [e::b(b"sha512"), e::b(&[fill; 64])].concat()
}

fn typed384(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn typed512(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha512,
        digest: vec![fill; 64],
    }
}

fn list_count(count: u32, items: &[Vec<u8>]) -> Vec<u8> {
    [count.to_be_bytes().to_vec(), items.concat()].concat()
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("ctx", e::ctx(3)),
        ("candidate", e::id384(6)),
        ("policy", e::id384(7)),
        ("requiredCount", e::u(2)),
        ("statements", e::list(&[e::id384(8), enc_id512(9)])),
    ])
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<EvidenceManifest, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn dec(p: &Parts) -> Result<EvidenceManifest, RecordError> {
    EvidenceManifest::decode(&p.bytes())
}

fn valid() -> EvidenceManifest {
    dec(&parts()).unwrap()
}

fn binding(statement: TypedId) -> StatementBinding {
    StatementBinding {
        id: statement,
        candidate: typed384(6),
        policy: typed384(7),
    }
}

fn good_bindings() -> Vec<StatementBinding> {
    // Deliberately not in statement order: lookup is by statement ID.
    vec![binding(typed512(9)), binding(typed384(8))]
}

fn first_statement_at(p: &Parts) -> usize {
    p.at("statements") + 4
}

fn second_statement_at(p: &Parts) -> usize {
    first_statement_at(p) + e::id384(8).len()
}

#[test]
fn positive_cases_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 26);
    let manifest = dec(&p).unwrap();
    assert_eq!(manifest.encode().unwrap(), p.bytes());
    assert_eq!(manifest.required_count, 2);
    assert_eq!(manifest.statements.len(), 2);
    assert_eq!(
        manifest.statement_offsets,
        vec![first_statement_at(&p), second_statement_at(&p)]
    );
    assert_eq!(manifest.check_statements(&good_bindings()), Ok(()));

    // An empty list with requiredCount 0 is valid.
    let empty = p
        .with("requiredCount", e::u(0))
        .with("statements", e::list(&[]));
    let manifest = dec(&empty).unwrap();
    assert_eq!(manifest.encode().unwrap(), empty.bytes());
    assert_eq!(manifest.required_count, 0);
    assert!(manifest.statements.is_empty());
    assert!(manifest.statement_offsets.is_empty());
    assert_eq!(manifest.check_statements(&[]), Ok(()));

    // The same payload is valid under the default profile header.
    let default_header = p.with("sh", e::sh_default());
    let manifest = dec(&default_header).unwrap();
    assert_eq!(manifest.encode().unwrap(), default_header.bytes());
}

#[test]
fn admission_is_companion_gated_for_active_and_inactive_profiles() {
    let manifest = valid();
    for active in [
        ProfileSet::singleton(Profile::Strict),
        ProfileSet::singleton(Profile::Default),
        ProfileSet::all(),
    ] {
        assert_eq!(
            manifest.admit(&active),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
    }
}

#[test]
fn statement_binding_negatives_hit_the_exact_item_offset() {
    let p = parts();
    let manifest = dec(&p).unwrap();

    // The first statement is bound to another candidate.
    let wrong_candidate = vec![
        StatementBinding {
            id: typed384(8),
            candidate: typed384(90),
            policy: typed384(7),
        },
        binding(typed512(9)),
    ];
    assert_eq!(
        manifest.check_statements(&wrong_candidate),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            first_statement_at(&p)
        ))
    );

    // The second statement is bound to another policy.
    let wrong_policy = vec![
        binding(typed384(8)),
        StatementBinding {
            id: typed512(9),
            candidate: typed384(6),
            policy: typed384(70),
        },
    ];
    assert_eq!(
        manifest.check_statements(&wrong_policy),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            second_statement_at(&p)
        ))
    );

    // No binding at all names the second statement.
    let missing = vec![binding(typed384(8))];
    assert_eq!(
        manifest.check_statements(&missing),
        Err(RecordError::new(
            RecordErrorKind::ScopeMismatch,
            second_statement_at(&p)
        ))
    );
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();

    // tag
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/evidencemanifest/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );

    // SH: unknown profile and a short Key_ID.
    let mut unknown_profile = e::sh_strict();
    unknown_profile[4] ^= 1;
    assert_eq!(
        dec(&p.with("sh", unknown_profile)),
        fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
    );
    let profile = e::b(b"pqvcs-profile-strict-v1");
    let algorithm = e::b(b"ML-DSA-87");
    let short_key = e::b(&[0x4e; 47]);
    let short_key_sh = [profile.clone(), algorithm.clone(), e::list(&[short_key])].concat();
    let key_content_at = p.at("sh") + profile.len() + algorithm.len() + 4 + 4;
    assert_eq!(
        dec(&p.with("sh", short_key_sh)),
        fail(RecordErrorKind::InvalidValue, key_content_at)
    );

    // CTX: a repository ID of 15 bytes.
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_ctx)),
        fail(RecordErrorKind::Malformed, p.at("ctx") + 40)
    );

    // candidate: unknown algorithm; policy: digest width of the other algorithm.
    let bad_alg = [e::b(b"md5"), e::b(&[6; 48])].concat();
    assert_eq!(
        dec(&p.with("candidate", bad_alg)),
        fail(RecordErrorKind::InvalidValue, p.at("candidate") + 4)
    );
    let bad_width = [e::b(b"sha512"), e::b(&[7; 48])].concat();
    assert_eq!(
        dec(&p.with("policy", bad_width)),
        fail(RecordErrorKind::Malformed, p.at("policy") + 10)
    );

    // requiredCount one too low and one too high: last byte of the U field.
    for count in [1, 3] {
        assert_eq!(
            dec(&p.with("requiredCount", e::u(count))),
            fail(RecordErrorKind::InvalidValue, p.at("requiredCount") + 7)
        );
    }

    // A statement digest of the wrong width.
    let bad_statement = [e::b(b"sha512"), e::b(&[8; 48])].concat();
    let statements = e::list(&[bad_statement, enc_id512(9)]);
    let digest_prefix_at = first_statement_at(&p) + e::b(b"sha512").len();
    assert_eq!(
        dec(&p.with("statements", statements)),
        fail(RecordErrorKind::Malformed, digest_prefix_at)
    );

    // Unsorted and duplicate statement lists fail at the second item.
    let first = enc_id512(9);
    let second = e::id384(8);
    let unsorted = e::list(&[first.clone(), second]);
    assert_eq!(
        dec(&p.with("statements", unsorted)),
        fail(
            RecordErrorKind::InvalidValue,
            first_statement_at(&p) + first.len()
        )
    );
    let duplicate_item = e::id384(8);
    let duplicate = e::list(&[duplicate_item.clone(), duplicate_item.clone()]);
    assert_eq!(
        dec(&p.with("statements", duplicate)),
        fail(
            RecordErrorKind::InvalidValue,
            first_statement_at(&p) + duplicate_item.len()
        )
    );

    // A list count of three with only two items is malformed at the count.
    let count_too_high = list_count(3, &[e::id384(8), enc_id512(9)]);
    assert_eq!(
        dec(&p.with("statements", count_too_high)),
        fail(RecordErrorKind::Malformed, p.at("statements"))
    );

    // A count of 2^32-1 with no items is refused before allocation.
    let huge_count = list_count(u32::MAX, &[]);
    assert_eq!(
        dec(&p.with("statements", huge_count)),
        fail(RecordErrorKind::Malformed, p.at("statements"))
    );

    // trailing bytes
    let mut trailing = p.bytes();
    trailing.push(0);
    assert_eq!(
        EvidenceManifest::decode(&trailing),
        fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
    );
}

#[test]
fn unknown_sh_algorithm_is_refused_before_the_payload_fields() {
    let p = parts();
    let bad = [
        e::b(b"pqvcs-profile-strict-v1"),
        e::b(b"id-MLDSA87-ECDSA-P384-SHA512"),
        e::list(&[e::k(0x4e)]),
    ]
    .concat();
    let algorithm_content_at = p.at("sh") + e::b(b"pqvcs-profile-strict-v1").len() + 4;
    assert_eq!(
        dec(&p.with("sh", bad)),
        fail(RecordErrorKind::InvalidValue, algorithm_content_at)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = EvidenceManifest::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn an_oversized_record_is_malformed_at_zero() {
    let mut bytes = parts().bytes();
    bytes.resize(MAX_RECORD_BYTES + 1, 0);
    assert_eq!(
        EvidenceManifest::decode(&bytes),
        fail(RecordErrorKind::Malformed, 0)
    );
}

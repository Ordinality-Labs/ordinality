use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, RecordError, RecordErrorKind, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;
use pqvcs_server_ops_core::merge_conflict::{
    result_list_is_canonical_order, ConflictMode, ConflictSide, ConflictTerm, MergeConflict,
    MergeConflictHash, MAX_PATH_BYTES, TAG,
};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: merge-conflict/v1 positive and single-field negatives

const TOTAL_LEN: usize = 708;
const SHA384_FINGERPRINT: [u8; 48] = [
    0xe6, 0x5e, 0xf6, 0xa5, 0x01, 0x01, 0x3f, 0x48, 0x0a, 0x63, 0x57, 0x68, 0x5d, 0xe9, 0x54, 0xa0,
    0xf3, 0xcb, 0xe2, 0x17, 0xcc, 0xa2, 0xe2, 0xae, 0x30, 0x92, 0xe4, 0x4d, 0xc0, 0x89, 0xa1, 0x12,
    0x97, 0xb2, 0x1f, 0x8b, 0x4e, 0x52, 0x54, 0x0f, 0x88, 0xba, 0x3b, 0xce, 0x8e, 0xab, 0xf1, 0x64,
];

fn term(side: u64, ordinal: u64, mode: u64, digest: &[u8]) -> Vec<u8> {
    [e::u(side), e::u(ordinal), e::u(mode), e::b(digest)].concat()
}

fn base1_term() -> Vec<u8> {
    term(1, 1, 1, &[0x41; 48])
}

fn base2_term() -> Vec<u8> {
    term(1, 2, 0, b"")
}

fn main_term() -> Vec<u8> {
    term(2, 0, 2, &[0x43; 48])
}

fn source_term() -> Vec<u8> {
    term(3, 0, 3, &[0x44; 48])
}

fn terms() -> Vec<Vec<u8>> {
    vec![base1_term(), base2_term(), main_term(), source_term()]
}

fn id512(fill: u8) -> Vec<u8> {
    [e::b(b"sha512"), e::b(&[fill; 64])].concat()
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("ctx", e::ctx(3)),
        ("main", e::id384(6)),
        ("source", e::id384(7)),
        ("bases", e::list(&[e::id384(0x30), e::id384(0x31)])),
        ("path", e::b(b"src/conflicted.txt")),
        ("terms", e::list(&terms())),
        ("policy", e::id384(9)),
    ])
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<MergeConflict, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn dec(p: &Parts) -> Result<MergeConflict, RecordError> {
    MergeConflict::decode(&p.bytes())
}

fn first_term_at(p: &Parts) -> usize {
    p.at("terms") + 4
}

fn max_w3_path() -> Vec<u8> {
    let segment = vec![b'a'; 240];
    let mut path = Vec::new();
    for index in 0..17 {
        if index != 0 {
            path.push(b'/');
        }
        path.extend_from_slice(&segment);
    }
    assert_eq!(path.len(), MAX_PATH_BYTES);
    path
}

fn object_id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn expected_record() -> MergeConflict {
    MergeConflict {
        ctx: Ctx {
            domain: [1; 16],
            journal: [2; 16],
            repo: Some([3; 16]),
            target_log: [4; 16],
            policy_epoch: 3,
        },
        main: object_id(6),
        source: object_id(7),
        bases: vec![object_id(0x30), object_id(0x31)],
        path: b"src/conflicted.txt".to_vec(),
        terms: vec![
            ConflictTerm {
                side: ConflictSide::Base,
                base_ordinal: 1,
                mode: ConflictMode::Blob,
                object_digest: vec![0x41; 48],
            },
            ConflictTerm {
                side: ConflictSide::Base,
                base_ordinal: 2,
                mode: ConflictMode::AbsentOrEmpty,
                object_digest: Vec::new(),
            },
            ConflictTerm {
                side: ConflictSide::Main,
                base_ordinal: 0,
                mode: ConflictMode::Executable,
                object_digest: vec![0x43; 48],
            },
            ConflictTerm {
                side: ConflictSide::Source,
                base_ordinal: 0,
                mode: ConflictMode::Symlink,
                object_digest: vec![0x44; 48],
            },
        ],
        policy: object_id(9),
    }
}

#[test]
fn positive_vector_decodes_and_reencodes_byte_for_byte() {
    let p = parts();
    let bytes = p.bytes();
    assert_eq!(TAG.len(), 24);
    assert_eq!(bytes.len(), TOTAL_LEN);
    assert_eq!(
        ["tag", "ctx", "main", "source", "bases", "path", "terms", "policy"]
            .iter()
            .map(|name| p.at(name))
            .collect::<Vec<_>>(),
        [0, 24, 112, 174, 236, 364, 386, 646]
    );

    let conflict = dec(&p).unwrap();
    assert_eq!(conflict, expected_record());
    assert_eq!(conflict.encode().unwrap(), bytes);

    // Every mode is accepted in its correct side row.
    let mode_terms = vec![
        term(1, 1, 4, &[0x45; 48]),
        term(1, 2, 5, &[0x46; 48]),
        main_term(),
        source_term(),
    ];
    let modes = p.with("terms", e::list(&mode_terms));
    assert_eq!(dec(&modes).unwrap().encode().unwrap(), modes.bytes());

    // A zero-base conflict is structurally representable with only main and source rows.
    let zero_base = p
        .with("bases", e::list(&[]))
        .with("terms", e::list(&[main_term(), source_term()]));
    let conflict = dec(&zero_base).unwrap();
    assert_eq!(conflict.encode().unwrap(), zero_base.bytes());
    assert!(conflict.bases.is_empty());
    assert_eq!(conflict.terms.len(), 2);

    // Mode 0 may distinguish an empty object by carrying its digest; the
    // nonempty-digest requirement applies only to modes 1 through 5.
    let empty_object = term(1, 2, 0, &[0x42; 48]);
    let mode0_digest = p.with(
        "terms",
        e::list(&[base1_term(), empty_object, main_term(), source_term()]),
    );
    let conflict = dec(&mode0_digest).unwrap();
    assert_eq!(conflict.encode().unwrap(), mode0_digest.bytes());
    assert_eq!(conflict.terms[1].object_digest, vec![0x42; 48]);

    // The maximum path boundary is accepted.
    let max_path = p.with("path", e::b(&max_w3_path()));
    let conflict = dec(&max_path).unwrap();
    assert_eq!(conflict.encode().unwrap(), max_path.bytes());
    assert_eq!(conflict.path.len(), MAX_PATH_BYTES);
}

#[test]
fn sha512_identifiers_roundtrip_byte_for_byte() {
    let p = parts()
        .with("main", id512(6))
        .with("source", id512(7))
        .with("policy", id512(9));
    let conflict = dec(&p).unwrap();
    assert_eq!(conflict.main.alg, HashAlg::Sha512);
    assert_eq!(conflict.main.digest, vec![6; 64]);
    assert_eq!(conflict.encode().unwrap(), p.bytes());
}

struct VectorHash {
    input: Vec<u8>,
}

impl MergeConflictHash for VectorHash {
    fn sha384(&self, bytes: &[u8]) -> [u8; 48] {
        assert_eq!(bytes, self.input.as_slice());
        SHA384_FINGERPRINT
    }

    fn sha512(&self, bytes: &[u8]) -> [u8; 64] {
        assert_eq!(bytes, self.input.as_slice());
        [0x52; 64]
    }
}

#[test]
fn fingerprint_is_the_id_of_the_exact_entire_conflict() {
    let p = parts();
    let conflict = dec(&p).unwrap();
    let hash = VectorHash { input: p.bytes() };
    let fingerprint = conflict.fingerprint(HashAlg::Sha384, &hash).unwrap();
    // Independently computed SHA-384 of the 708-byte positive vector:
    // e65ef6a501013f480a6357685de954a0f3cbe217cca2e2ae3092e44dc089a11297b21f8b4e52540f88ba3bce8eabf164
    assert_eq!(fingerprint.alg, HashAlg::Sha384);
    assert_eq!(fingerprint.digest, SHA384_FINGERPRINT.to_vec());

    let sha512 = conflict.fingerprint(HashAlg::Sha512, &hash).unwrap();
    assert_eq!(sha512.alg, HashAlg::Sha512);
    assert_eq!(sha512.digest, vec![0x52; 64]);
}

#[test]
fn no_profile_admits_merge_conflict_as_authority() {
    let conflict = dec(&parts()).unwrap();
    for active in [
        ProfileSet::singleton(Profile::Default),
        ProfileSet::singleton(Profile::Strict),
        ProfileSet::all(),
    ] {
        assert_eq!(
            conflict.admit(&active),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
    }
}

#[test]
fn result_list_order_is_strictly_by_encoded_bytes() {
    let a = parts().bytes();
    let mut b = parts().bytes();
    let last = b.len() - 1;
    b[last] ^= 1;
    let (small, large) = if a < b { (a, b) } else { (b, a) };
    assert!(result_list_is_canonical_order(&[
        small.clone(),
        large.clone()
    ]));
    assert!(!result_list_is_canonical_order(&[
        large.clone(),
        small.clone()
    ]));
    assert!(!result_list_is_canonical_order(&[
        small.clone(),
        small.clone()
    ]));
    assert!(result_list_is_canonical_order(&[small]));
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/merge-conflict/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );

    let bad_width_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
    assert_eq!(
        dec(&p.with("ctx", bad_width_ctx)),
        fail(RecordErrorKind::Malformed, p.at("ctx") + 40)
    );
    let domain_ctx = [e::d(1), e::d(2), e::b(&[]), e::d(4), e::u(3)].concat();
    assert_eq!(
        dec(&p.with("ctx", domain_ctx)),
        fail(RecordErrorKind::InvalidValue, TAG.len() + 44)
    );

    // Each ID field refuses an unknown algorithm at the first algorithm content
    // byte and a wrong digest width at the digest length prefix.
    for name in ["main", "source", "policy"] {
        let at = p.at(name);
        let bad_alg = [e::b(b"sha256"), e::b(&[1; 48])].concat();
        assert_eq!(
            dec(&p.with(name, bad_alg)),
            fail(RecordErrorKind::InvalidValue, at + 4),
            "{name}"
        );
        let bad_width = [e::b(b"sha384"), e::b(&[1; 47])].concat();
        assert_eq!(
            dec(&p.with(name, bad_width)),
            fail(RecordErrorKind::Malformed, at + 10),
            "{name}"
        );
    }

    // Base IDs are sorted by exact encoded bytes and unique; a count that cannot
    // fit the remaining input is malformed at its N prefix.
    let id_len = e::id384(0x30).len();
    let second_base_at = p.at("bases") + 4 + id_len;
    for list in [
        vec![e::id384(0x31), e::id384(0x30)],
        vec![e::id384(0x30), e::id384(0x30)],
    ] {
        assert_eq!(
            dec(&p.with("bases", e::list(&list))),
            fail(RecordErrorKind::InvalidValue, second_base_at)
        );
    }
    assert_eq!(
        dec(&p.with("bases", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, p.at("bases"))
    );

    // Exact path structure and length.
    for path in [
        &b""[..],
        b"/absolute",
        b"double//slash",
        b"dot/./x",
        b"dotdot/../x",
        b"my file.txt",
        b"line\nbreak",
        b"control/\x01",
        &[0xff][..],
        b"bad\0name",
    ] {
        assert_eq!(
            dec(&p.with("path", e::b(path))),
            fail(RecordErrorKind::InvalidValue, p.at("path") + 4),
            "path {path:?}"
        );
    }
    assert_eq!(
        dec(&p.with("path", e::b(&vec![b'a'; MAX_PATH_BYTES + 1]))),
        fail(RecordErrorKind::Malformed, p.at("path"))
    );
    assert_eq!(
        dec(&p.with("path", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, p.at("path"))
    );

    // The exact term count is len(bases)+2.
    let missing_source = e::list(&[base1_term(), base2_term(), main_term()]);
    assert_eq!(
        dec(&p.with("terms", missing_source)),
        fail(RecordErrorKind::InvalidValue, p.at("terms"))
    );
    assert_eq!(
        dec(&p.with("terms", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, p.at("terms"))
    );

    let first = first_term_at(&p);
    for (bad_term, offset) in [
        (term(0, 1, 1, &[0x41; 48]), first + 7),
        (term(4, 1, 1, &[0x41; 48]), first + 7),
        (term(1, 0, 1, &[0x41; 48]), first + 15),
        (term(1, 3, 1, &[0x41; 48]), first + 15),
        (term(1, 1, 6, &[0x41; 48]), first + 23),
        (term(1, 1, 1, b""), first + 28),
    ] {
        let list = e::list(&[bad_term, base2_term(), main_term(), source_term()]);
        assert_eq!(
            dec(&p.with("terms", list)),
            fail(RecordErrorKind::InvalidValue, offset)
        );
    }

    // Main and source rows must use ordinal zero.
    let bad_main = term(2, 1, 2, &[0x43; 48]);
    let main_at = first + base1_term().len() + base2_term().len();
    let list = e::list(&[base1_term(), base2_term(), bad_main, source_term()]);
    assert_eq!(
        dec(&p.with("terms", list)),
        fail(RecordErrorKind::InvalidValue, main_at + 15)
    );
    let bad_source = term(3, 1, 3, &[0x44; 48]);
    let source_at = main_at + main_term().len();
    let list = e::list(&[base1_term(), base2_term(), main_term(), bad_source]);
    assert_eq!(
        dec(&p.with("terms", list)),
        fail(RecordErrorKind::InvalidValue, source_at + 15)
    );

    // Terms are strictly byte-sorted. An exact duplicate is refused at the item
    // start; a repeated side/ordinal pair is refused at the repeated ordinal.
    let swapped = e::list(&[base2_term(), base1_term(), main_term(), source_term()]);
    assert_eq!(
        dec(&p.with("terms", swapped)),
        fail(RecordErrorKind::InvalidValue, first + base2_term().len())
    );
    let duplicate = e::list(&[base1_term(), base1_term(), main_term(), source_term()]);
    assert_eq!(
        dec(&p.with("terms", duplicate)),
        fail(RecordErrorKind::InvalidValue, first + base1_term().len())
    );
    let duplicate_pair = e::list(&[
        base1_term(),
        term(1, 1, 1, &[0x42; 48]),
        main_term(),
        source_term(),
    ]);
    let second_at = first + base1_term().len();
    assert_eq!(
        dec(&p.with("terms", duplicate_pair)),
        fail(RecordErrorKind::InvalidValue, second_at + 15)
    );

    let mut trailing = p.bytes();
    trailing.push(0);
    assert_eq!(
        MergeConflict::decode(&trailing),
        fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
    );
}

#[test]
fn every_truncation_is_refused_at_or_before_the_cut() {
    let ok = parts().bytes();
    for cut in 0..ok.len() {
        let err = MergeConflict::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn oversized_input_and_counts_are_malformed_before_allocation() {
    let oversized = vec![0; MAX_RECORD_BYTES + 1];
    assert_eq!(
        MergeConflict::decode(&oversized),
        fail(RecordErrorKind::Malformed, 0)
    );

    let p = parts();
    assert_eq!(
        dec(&p.with("terms", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, p.at("terms"))
    );
    assert_eq!(
        dec(&p.with("bases", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, p.at("bases"))
    );
}

#[test]
fn constructed_noncanonical_values_are_not_encoded() {
    let conflict = dec(&parts()).unwrap();

    let mut bad_path = conflict.clone();
    bad_path.path = b"bad\0name".to_vec();
    assert_eq!(
        bad_path.encode().unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );
    for path in [b"my file.txt".as_slice(), b"line\nbreak", &[0xff][..]] {
        let mut bad = conflict.clone();
        bad.path = path.to_vec();
        assert_eq!(
            bad.encode().unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );
    }

    let mut wrong_width = conflict.clone();
    wrong_width.main.digest.pop();
    assert_eq!(
        wrong_width.encode().unwrap_err().kind,
        RecordErrorKind::Malformed
    );

    let mut missing = conflict.clone();
    missing.terms.remove(0);
    let err = missing.encode().unwrap_err();
    assert_eq!(err.kind, RecordErrorKind::InvalidValue);
}

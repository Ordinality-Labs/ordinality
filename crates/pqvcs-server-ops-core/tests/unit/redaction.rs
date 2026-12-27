use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_ops_core::redaction::{Redaction, TAG};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: redaction/v1 positive and single-field negatives

fn row_raw(copy: Vec<u8>, key: Vec<u8>, outcome: u64, ack: &[u8]) -> Vec<u8> {
    [copy, key, e::u(outcome), e::b(ack)].concat()
}

fn row(copy: u8, outcome: u64, ack: &[u8]) -> Vec<u8> {
    row_raw(e::d(copy), e::k(copy), outcome, ack)
}

fn rows() -> [Vec<u8>; 2] {
    [row(0x10, 0, b""), row(0x20, 2, b"x")]
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("sh", e::sh_strict()),
        ("ctx", e::ctx(3)),
        ("original", e::id384(6)),
        ("originalSeq", e::u(42)),
        ("generation", e::u(7)),
        ("phase", e::u(2)),
        ("reason", e::u(0)),
        ("region", e::b(b"eu-west-1")),
        ("prevStatusDigest", e::b(&[8; 48])),
        ("authDigestRef", e::b(&[9; 48])),
        ("observedCut", e::u(99)),
        ("copyRows", e::list(&rows())),
    ])
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<Redaction, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn dec(p: &Parts) -> Result<Redaction, RecordError> {
    Redaction::decode(&p.bytes())
}

#[test]
fn positive_cases_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 19);
    let redaction = dec(&p).unwrap();
    assert_eq!(redaction.phase_offset, p.at("phase"));
    assert_eq!(redaction.encode().unwrap(), p.bytes());

    // phase 1 is the first authorization: both digest references are empty.
    let first = p
        .with("phase", e::u(1))
        .with("prevStatusDigest", e::b(b""))
        .with("authDigestRef", e::b(b""));
    let r = dec(&first).unwrap();
    assert_eq!(r.encode().unwrap(), first.bytes());

    // every reason and every outcome shape is accepted.
    for reason in 0..=5 {
        assert!(dec(&p.with("reason", e::u(reason))).is_ok());
    }
    let all_rows = [
        row(0x10, 0, b""),
        row(0x20, 1, b""),
        row(0x30, 2, b"x"),
        row(0x40, 3, b"x"),
        row(0x50, 4, b"x"),
        row(0x60, 5, b"x"),
    ];
    let q = p.with("copyRows", e::list(&all_rows));
    assert_eq!(dec(&q).unwrap().encode().unwrap(), q.bytes());
    // an empty copy-rows list is grammatical.
    assert!(dec(&p.with("copyRows", e::list(&[]))).is_ok());
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    // tag
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/redaction/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );
    // SH: unknown profile at its first content byte.
    let mut bad_sh = e::sh_strict();
    bad_sh[4] ^= 1;
    assert_eq!(
        dec(&p.with("sh", bad_sh)),
        fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
    );
    // CTX repo of 15 bytes: after D(domain) + D(journal).
    let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
    let q = p.with("ctx", bad_ctx);
    assert_eq!(dec(&q), fail(RecordErrorKind::Malformed, q.at("ctx") + 40));
    // original: unknown algorithm and digest width of the other algorithm.
    let bad_alg = [e::b(b"md5"), e::b(&[6; 48])].concat();
    let q = p.with("original", bad_alg);
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::InvalidValue, q.at("original") + 4)
    );
    let bad_width = [e::b(b"sha512"), e::b(&[6; 48])].concat();
    let q = p.with("original", bad_width);
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::Malformed, q.at("original") + 10)
    );
    // phase and reason out of range, at the last byte of the U.
    for phase in [0u64, 8] {
        let q = p.with("phase", e::u(phase));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("phase") + 7)
        );
    }
    let q = p.with("reason", e::u(6));
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::InvalidValue, q.at("reason") + 7)
    );
    // region: empty, one byte, too long or a bad character.
    for bad_region in [
        e::b(b""),
        e::b(b"x"),
        e::b(&[b'a'; 33]),
        e::b(b"Bad-region"),
    ] {
        let q = p.with("region", bad_region);
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("region") + 4)
        );
    }
    // prevStatusDigest: empty outside phase 1, or a nonempty wrong width.
    let q = p.with("prevStatusDigest", e::b(b""));
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::InvalidValue, q.at("prevStatusDigest"))
    );
    let q = p.with("prevStatusDigest", e::b(&[8; 47]));
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::Malformed, q.at("prevStatusDigest"))
    );
    // authDigestRef: empty outside phase 1, wrong width, or nonempty in phase 1.
    let q = p.with("authDigestRef", e::b(b""));
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::InvalidValue, q.at("authDigestRef"))
    );
    let q = p.with("authDigestRef", e::b(&[9; 47]));
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::Malformed, q.at("authDigestRef"))
    );
    let q = p
        .with("phase", e::u(1))
        .with("prevStatusDigest", e::b(b""))
        .with("authDigestRef", e::b(&[9; 48]));
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::InvalidValue, q.at("authDigestRef") + 4)
    );
    // In phase 1 every nonempty authDigestRef is invalid, even one whose
    // length would also be the wrong digest width in a later phase.
    let q = p
        .with("phase", e::u(1))
        .with("prevStatusDigest", e::b(b""))
        .with("authDigestRef", e::b(&[9; 47]));
    assert_eq!(
        dec(&q),
        fail(RecordErrorKind::InvalidValue, q.at("authDigestRef") + 4)
    );
}

#[test]
fn copy_row_negatives_assert_the_exact_error() {
    let p = parts();
    let rows_at = p.at("copyRows");
    let row_at = rows_at + 4;
    // copyID width (D) and ackKey width (K) are malformed at their N prefixes.
    let bad_d = e::list(&[row_raw(e::b(&[0x10; 15]), e::k(0x10), 0, b"x")]);
    assert_eq!(
        dec(&p.with("copyRows", bad_d)),
        fail(RecordErrorKind::Malformed, row_at)
    );
    let bad_k = e::list(&[row_raw(e::d(0x10), e::b(&[0x10; 47]), 0, b"x")]);
    assert_eq!(
        dec(&p.with("copyRows", bad_k)),
        fail(RecordErrorKind::Malformed, row_at + 20)
    );
    // outcome outside 0..=5, at the last byte of the U.
    let bad_outcome = e::list(&[row(0x10, 6, b"x")]);
    assert_eq!(
        dec(&p.with("copyRows", bad_outcome)),
        fail(RecordErrorKind::InvalidValue, row_at + 79)
    );
    // outcomes 0/1 must have empty acks; outcomes 2..5 must not.
    let nonempty = e::list(&[row(0x10, 0, b"x")]);
    assert_eq!(
        dec(&p.with("copyRows", nonempty)),
        fail(RecordErrorKind::InvalidValue, row_at + 84)
    );
    let empty = e::list(&[row(0x10, 2, b"")]);
    assert_eq!(
        dec(&p.with("copyRows", empty)),
        fail(RecordErrorKind::InvalidValue, row_at + 80)
    );
    // an ack length beyond the row/input is malformed at its N prefix.
    let mut bad_ack_len = row(0x10, 2, b"");
    let n = bad_ack_len.len();
    bad_ack_len[n - 4..].copy_from_slice(&9u32.to_be_bytes());
    assert_eq!(
        dec(&p.with("copyRows", e::list(&[bad_ack_len]))),
        fail(RecordErrorKind::Malformed, row_at + 80)
    );
    // rows must be strictly sorted and unique; error at the second row's first byte.
    let high = row(0x20, 2, b"x");
    let low = row(0x10, 0, b"");
    let unsorted = e::list(&[high.clone(), low]);
    assert_eq!(
        dec(&p.with("copyRows", unsorted)),
        fail(RecordErrorKind::InvalidValue, row_at + high.len())
    );
    let dup_row = row(0x10, 0, b"");
    let duplicate = e::list(&[dup_row.clone(), dup_row.clone()]);
    assert_eq!(
        dec(&p.with("copyRows", duplicate)),
        fail(RecordErrorKind::InvalidValue, row_at + dup_row.len())
    );
    // count 0xffffffff with no items is malformed at the count prefix.
    assert_eq!(
        dec(&p.with("copyRows", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, rows_at)
    );
    // a count too high for the bytes present is malformed; too low leaves trailing bytes.
    let rs = rows();
    let mut too_high = 3u32.to_be_bytes().to_vec();
    too_high.extend(rs.concat());
    assert_eq!(
        dec(&p.with("copyRows", too_high)),
        fail(RecordErrorKind::Malformed, rows_at)
    );
    let mut too_low = 1u32.to_be_bytes().to_vec();
    too_low.extend(rs.concat());
    assert_eq!(
        dec(&p.with("copyRows", too_low)),
        fail(RecordErrorKind::TrailingBytes, row_at + rs[0].len())
    );
}

#[test]
fn trailing_bytes_and_every_truncation_are_refused() {
    let p = parts();
    let mut trailing = p.bytes();
    trailing.push(0);
    assert_eq!(
        Redaction::decode(&trailing),
        fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
    );

    let ok = p.bytes();
    for cut in 0..ok.len() {
        let err = Redaction::decode(&ok[..cut]).unwrap_err();
        match err.kind {
            RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
            RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
            other => panic!("cut {cut}: {other:?}"),
        }
    }
}

#[test]
fn admission_checks_profile_then_always_refuses_execution() {
    let p = parts();
    let redaction = dec(&p).unwrap();
    assert_eq!(
        redaction.admit(&ProfileSet::singleton(Profile::Default)),
        Err(RecordError::new(
            RecordErrorKind::NotEnabled,
            p.at("sh") + 4
        ))
    );
    assert_eq!(
        redaction.admit(&ProfileSet::singleton(Profile::Strict)),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
    assert_eq!(
        redaction.admit(&ProfileSet::all()),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
}

#[test]
fn every_transition_pair_matches_the_allowed_graph() {
    let mut redaction = dec(&parts()).unwrap();
    for prev in [
        None,
        Some(1u64),
        Some(2),
        Some(3),
        Some(4),
        Some(5),
        Some(6),
        Some(7),
    ] {
        for next in 1..=7u64 {
            redaction.phase = next;
            let allowed = matches!(
                (prev, next),
                (None, 1)
                    | (Some(1), 2 | 4 | 6 | 7)
                    | (Some(2), 3..=5)
                    | (Some(3), 2 | 4 | 5 | 6 | 7)
                    | (Some(4), 3 | 6 | 7)
            );
            let expected = if allowed {
                Ok(())
            } else {
                Err(RecordError::new(
                    RecordErrorKind::InvalidValue,
                    redaction.phase_offset + 7,
                ))
            };
            assert_eq!(
                redaction.check_transition(prev),
                expected,
                "prev {prev:?} next {next}"
            );
        }
    }
}

#[test]
fn ack_input_is_the_exact_copy_signing_input() {
    let redaction = dec(&parts()).unwrap();
    let intent = TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0x51; 48],
    };
    for (row_index, copy, outcome) in [(0usize, 0x10u8, 0u64), (1, 0x20, 2)] {
        let expected = [
            b"ord/copy/1\0".to_vec(),
            e::sh_strict(),
            e::ctx(3),
            e::id384(6),
            e::u(7),
            e::d(copy),
            e::id384(0x51),
            e::u(99),
            e::u(outcome),
            e::b(b"eu-west-1"),
        ]
        .concat();
        assert_eq!(redaction.ack_input(row_index, &intent).unwrap(), expected);
    }
    assert_eq!(
        redaction.ack_input(2, &intent),
        Err(RecordError::new(RecordErrorKind::InvalidValue, 0))
    );
}

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::WireErrorKind;

// Feature: m4-server-core, Property AT-13/AT-C11: authority-event/v1 strict grammar
//
// The encoder here builds bytes field by field straight from the wire table
// (pqvcs_wire_test_support::wire), never through `Reader`. Each negative starts from a
// valid record and changes exactly one field, then asserts the exact error
// kind and byte offset.

use pqvcs_server_identity::authority_event::{
    decode, Body, EventType, MAX_PAYLOAD_BYTES, SEQ_DECISIVE_OFFSET, TAG, TYPE_DECISIVE_OFFSET,
};
use pqvcs_wire_test_support::wire as e;

/// An ordered list of named encoded fields.
#[derive(Clone)]
struct Rec(Vec<(&'static str, Vec<u8>)>);

impl Rec {
    fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(_, v)| v.clone()).collect()
    }
    fn off(&self, name: &str) -> usize {
        let mut at = 0;
        for (n, v) in &self.0 {
            if *n == name {
                return at;
            }
            at += v.len();
        }
        panic!("no field {name}");
    }
    fn with(&self, name: &str, value: Vec<u8>) -> Rec {
        let mut out = self.clone();
        let slot = out.0.iter_mut().find(|(n, _)| *n == name).expect("field");
        slot.1 = value;
        out
    }
    /// Offset of the last byte of a U field.
    fn u_at(&self, name: &str) -> usize {
        self.off(name) + 7
    }
    /// Offset of the first content byte of a B/D/K field.
    fn b_at(&self, name: &str) -> usize {
        self.off(name) + 4
    }
}

fn all() -> ProfileSet {
    ProfileSet::all()
}

fn prefix(ty: u64, seq: u64, prev: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("tag", TAG.to_vec()),
        ("type", e::u(ty)),
        ("domain", e::d(0xd0)),
        ("seq", e::u(seq)),
        ("prevHeaderHash", e::b(prev)),
    ]
}

fn recovery() -> Rec {
    let admin = |a: u8| {
        let mut v = e::d(a);
        v.extend(e::b(&[a; 8]));
        v
    };
    Rec(vec![
        ("mode", e::u(2)),
        ("threshold", e::u(2)),
        ("adminRequiredAtEnroll", e::u(1)),
        ("admins", e::list(&[admin(1), admin(2)])),
        ("personal", e::b(b"")),
        ("notice", e::b(b"notice-pk")),
    ])
}

fn roster() -> Rec {
    let op = |a: u8| {
        let mut v = e::d(a);
        v.extend(e::list(&[e::b(b"note-a"), e::b(b"note-b")]));
        v.extend(e::b(b"strict-pk"));
        v.extend(e::b(b"monitor-pk"));
        v
    };
    Rec(vec![
        ("publicationLog", e::d(0x50)),
        ("origin", e::b(b"example.org/log")),
        ("epoch", e::u(0)),
        ("f", e::u(1)),
        ("q", e::u(2)),
        ("operators", e::list(&[op(1), op(2), op(3)])),
    ])
}

fn cut(kind: u64, log: u8) -> Vec<u8> {
    let mut v = e::u(kind);
    v.extend(e::d(log));
    v.extend(e::u(10));
    v.extend(e::id384(0x11));
    v.extend(e::k(0x12));
    v.extend(e::k(0x13));
    v.extend(e::k(0x14));
    v
}

fn genesis() -> Rec {
    let mut f = prefix(0, 0, b"");
    let mut typed = e::b(b"ML-DSA-87");
    typed.extend(e::b(&[0x77; 32]));
    f.extend(vec![
        ("journalLog", e::d(0x01)),
        ("identityLog", e::d(0x02)),
        ("logProfile", e::b(b"pqvcs-profile-strict-v1")),
        ("nativeHash", e::b(b"sha384")),
        ("rootProfile", e::b(b"pqvcs-profile-strict-v1")),
        ("rootAlgorithm", e::b(b"HSS-LMS-SHA256-H15-W4")),
        ("rootKeyBytes", e::b(&[0x60; 60])),
        ("rootKeyID", e::k(0x61)),
        ("regionTag", e::b(b"us-east-1")),
        ("recoveryPolicy", e::b(&recovery().bytes())),
        ("initialRepoPolicy", e::b(b"policy-v1-bytes")),
        ("bootstrapCerts", e::list(&[e::k(0x21), e::k(0x22)])),
        ("publicationOrigin", e::b(b"origin")),
        ("witnessPolicyDigest", e::k(0x30)),
        ("minAuthWriteVersion", e::u(2)),
        ("legacyCuts", e::list(&[cut(1, 5), cut(2, 3)])),
        ("closedAtMs", e::u(1_700_000_000_000)),
        ("initialOwner", e::d(0x40)),
        ("proposerKey", e::k(0x41)),
        ("proposerTypedPK", e::b(&typed)),
        ("rosterEpoch", e::u(0)),
        ("roster", e::b(&roster().bytes())),
        ("storageRole", e::u(1)),
    ]);
    Rec(f)
}

fn pb(head_change: bool) -> Vec<(&'static str, Vec<u8>)> {
    let head = if head_change { [0x33; 48] } else { [0; 48] };
    vec![
        ("journalLog", e::d(0x01)),
        ("request", e::d(0x02)),
        ("actor", e::k(0x03)),
        ("candidate", e::b(&[0x04; 48])),
        ("repo", e::d(0x05)),
        ("expectedHead", e::b(&head)),
        (
            "newHead",
            e::b(&if head_change { [0x34; 48] } else { head }),
        ),
        ("repoIndex", e::u(7)),
        ("envelopeDigest", e::b(&[0x08; 48])),
        ("identitySize", e::u(9)),
        ("identityRoot", e::b(&[0x0a; 48])),
        ("policy", e::b(&[0x0b; 48])),
        ("decision", e::b(&[0x0c; 48])),
        ("evidenceSet", e::b(&[0x0d; 48])),
        ("objectClosure", e::b(&[0x0e; 48])),
        ("witnessPolicy", e::k(0x0f)),
        ("stamp", e::u(16)),
    ]
}

const PREV: [u8; 48] = [0xaa; 48];

fn projection_event(ty: u64) -> Rec {
    let mut f = prefix(ty, 4, &PREV);
    f.extend(pb(ty == 2));
    Rec(f)
}

fn lifecycle(op: u64, log: u8) -> Rec {
    let mut f = prefix(7, 4, &PREV);
    f.extend(vec![
        ("J", e::d(0x01)),
        ("op", e::u(op)),
        ("log", e::d(log)),
        ("kind", e::u(1)),
        ("cert", e::k(0x02)),
        ("epoch", e::u(1)),
        ("prevCert", e::b(&[0x03; 48])),
        ("authDigest", e::k(0x04)),
    ]);
    Rec(f)
}

fn sealed(seq: u64, land: u64) -> Rec {
    let mut f = prefix(10, seq, &PREV);
    f.extend(vec![
        ("landSeq", e::u(land)),
        ("receiptEnvelope", e::b(b"pqvcs/envelope/v2\0...")),
    ]);
    Rec(f)
}

fn root_r(domain: u8) -> Rec {
    Rec(vec![
        ("domain", e::d(domain)),
        ("oldRoot", e::k(0x01)),
        ("newAlg", e::b(b"HSS-LMS")),
        ("newKey", e::b(&[0x02; 60])),
        ("newRoot", e::k(0x03)),
        ("nextEpoch", e::u(1)),
        ("lastWitnessedJ", e::id384(0x04)),
        ("region", e::b(b"eu-west")),
    ])
}

fn package() -> Vec<u8> {
    let mut v = e::b(b"HSS-LMS");
    v.extend(e::b(&[0, 0, 0, 5]));
    v.extend(e::b(&[0x55; 40]));
    v
}

fn root_activated() -> Rec {
    let mut f = prefix(11, 4, &PREV);
    f.extend(vec![
        ("J", e::d(0x01)),
        ("R", e::b(&root_r(0xd0).bytes())),
        ("oldRootPackage", e::b(&package())),
        ("newRootPackage", e::b(&package())),
        ("authDigest", e::k(0x09)),
    ]);
    Rec(f)
}

fn stop() -> Rec {
    let mut f = prefix(12, 4, &PREV);
    f.extend(vec![
        ("J", e::d(0x01)),
        ("account", e::d(0x02)),
        ("lineage", e::d(0x03)),
        ("stopPayload", e::id384(0x04)),
        ("issueJHead", e::id384(0x05)),
        ("issueCut", e::u(6)),
        ("expected", e::u(7)),
        ("outcome", e::u(2)),
        ("causeSeq", e::u(3)),
        ("causeHeader", e::id384(0x08)),
        ("policy", e::id384(0x09)),
    ]);
    Rec(f)
}

fn domain_policy() -> Rec {
    let mut f = prefix(4, 4, &PREV);
    f.extend(vec![
        ("scope", e::u(0)),
        ("J", e::d(0x01)),
        ("policyPayload", e::b(b"policy")),
        ("authDigest", e::k(0x02)),
    ]);
    Rec(f)
}

fn repo_bound() -> Rec {
    let mut f = prefix(8, 4, &PREV);
    f.extend(vec![
        ("J", e::d(0x01)),
        ("bindingPayload", e::b(b"repo-binding")),
        ("authDigest", e::k(0x02)),
    ]);
    Rec(f)
}

fn valid_records() -> Vec<Rec> {
    let mut repo_policy = prefix(4, 4, &PREV);
    repo_policy.push(("scope", e::u(1)));
    repo_policy.extend(pb(false));
    vec![
        genesis(),
        projection_event(1),
        projection_event(2),
        projection_event(3),
        Rec(repo_policy),
        domain_policy(),
        projection_event(5),
        projection_event(6),
        lifecycle(1, 0x09),
        lifecycle(3, 0x00),
        repo_bound(),
        sealed(5, 4),
        root_activated(),
        stop(),
    ]
}

fn err(rec: &Rec) -> (WireErrorKind, usize) {
    err_bytes(&rec.bytes())
}

fn err_bytes(bytes: &[u8]) -> (WireErrorKind, usize) {
    let e = decode(bytes, &all()).expect_err("must refuse");
    (e.kind, e.offset)
}

const INV: WireErrorKind = WireErrorKind::InvalidValue;

#[test]
fn genesis_positive_decodes_every_field() {
    let ev = decode(&genesis().bytes(), &all()).expect("valid genesis");
    assert_eq!(ev.event_type, EventType::AuthorityGenesis);
    assert_eq!(ev.seq, 0);
    assert!(ev.prev_header_hash.is_empty());
    let Body::Genesis(g) = ev.body else {
        panic!("genesis body")
    };
    assert_eq!(g.log_profile, Profile::Strict);
    assert_eq!(g.native_hash, b"sha384");
    assert_eq!(g.recovery.admins.len(), 2);
    assert_eq!(g.recovery.threshold, 2);
    assert_eq!(g.bootstrap_certs, vec![[0x21; 48], [0x22; 48]]);
    assert_eq!(g.legacy_cuts.len(), 2);
    assert_eq!(g.roster.operators.len(), 3);
    assert_eq!(g.proposer_alg, b"ML-DSA-87");
    assert_eq!(g.storage_role, 1);
}

#[test]
fn every_body_type_positive_decodes() {
    for rec in valid_records() {
        let bytes = rec.bytes();
        decode(&bytes, &all()).unwrap_or_else(|e| panic!("{e} for {:?}", &bytes[25..33]));
    }
}

#[test]
fn prefix_offsets_match_the_table() {
    let g = genesis();
    assert_eq!(TAG.len(), 25);
    assert_eq!(g.off("type"), 25);
    assert_eq!(g.off("domain"), 33);
    assert_eq!(g.off("seq"), 53);
    assert_eq!(g.off("prevHeaderHash"), 61);
    assert_eq!(g.off("journalLog"), 65);
}

#[test]
fn every_truncation_is_refused_without_panic() {
    for rec in valid_records() {
        let bytes = rec.bytes();
        for len in 0..bytes.len() {
            let (kind, _) = err_bytes(&bytes[..len]);
            assert!(
                matches!(
                    kind,
                    WireErrorKind::Truncated
                        | WireErrorKind::Malformed
                        | WireErrorKind::UnknownRecord
                ),
                "len {len}: {kind:?}"
            );
        }
    }
}

#[test]
fn trailing_byte_is_refused_at_old_length() {
    for rec in valid_records() {
        let mut bytes = rec.bytes();
        let len = bytes.len();
        bytes.push(0);
        assert_eq!(err_bytes(&bytes), (WireErrorKind::TrailingBytes, len));
    }
}

#[test]
fn wrong_tag_is_unknown_record() {
    let g = genesis();
    for tag in [
        b"pqvcs/authority-event/v2\0".to_vec(),
        b"pqvcs/Authority-event/v1\0".to_vec(),
        b"pqvcs/authorityevent/v1\0\0".to_vec(),
    ] {
        assert_eq!(err(&g.with("tag", tag)), (WireErrorKind::UnknownRecord, 0));
    }
}

#[test]
fn oversize_payload_is_malformed() {
    let mut bytes = genesis().bytes();
    bytes.resize(MAX_PAYLOAD_BYTES + 1, 0);
    assert_eq!(err_bytes(&bytes), (WireErrorKind::Malformed, 0));
}

#[test]
fn type_discriminant_is_closed_and_nine_is_reserved() {
    let g = genesis();
    for ty in [9, 13, u64::MAX] {
        assert_eq!(err(&g.with("type", e::u(ty))), (INV, TYPE_DECISIVE_OFFSET));
    }
}

#[test]
fn nonzero_genesis_and_zero_seq_non_genesis_are_refused() {
    let g = genesis();
    assert_eq!(err(&g.with("seq", e::u(1))), (INV, SEQ_DECISIVE_OFFSET));
    let p = projection_event(1).with("seq", e::u(0));
    assert_eq!(err(&p), (INV, SEQ_DECISIVE_OFFSET));
}

#[test]
fn prev_header_hash_shape() {
    let g = genesis().with("prevHeaderHash", e::b(&PREV));
    assert_eq!(err(&g), (INV, 65));
    let p = projection_event(1);
    assert_eq!(err(&p.with("prevHeaderHash", e::b(b""))), (INV, 65));
    assert_eq!(err(&p.with("prevHeaderHash", e::b(&[1; 47]))), (INV, 65));
    let wide = p.with("prevHeaderHash", e::b(&[1; 64]));
    assert!(decode(&wide.bytes(), &all()).is_ok());
}

#[test]
fn inactive_profile_is_never_admitted() {
    let g = genesis();
    let only_default = ProfileSet::singleton(Profile::Default);
    let e = decode(&g.bytes(), &only_default).expect_err("strict is inactive");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::NotEnabled, g.b_at("logProfile"))
    );
    let g2 = g.with("logProfile", e::b(b"pqvcs-profile-default-v1"));
    let e = decode(&g2.bytes(), &only_default).expect_err("root strict inactive");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::NotEnabled, g2.b_at("rootProfile"))
    );
}

#[test]
fn genesis_single_field_negatives() {
    let g = genesis();
    let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
        ("identityLog", e::d(0x01), INV, g.b_at("identityLog")),
        (
            "logProfile",
            e::b(b"pqvcs-profile-strict-v2"),
            INV,
            g.b_at("logProfile"),
        ),
        ("nativeHash", e::b(b"sha256"), INV, g.b_at("nativeHash")),
        ("rootProfile", e::b(b"strict"), INV, g.b_at("rootProfile")),
        ("rootAlgorithm", e::b(b""), INV, g.b_at("rootAlgorithm")),
        ("rootKeyBytes", e::b(b""), INV, g.b_at("rootKeyBytes")),
        (
            "rootKeyID",
            e::b(&[0; 47]),
            WireErrorKind::Malformed,
            g.off("rootKeyID"),
        ),
        ("regionTag", e::b(b"US-east"), INV, g.b_at("regionTag")),
        ("regionTag", e::b(b"x"), INV, g.b_at("regionTag")),
        (
            "bootstrapCerts",
            e::list(&[e::k(0x22), e::k(0x21)]),
            INV,
            g.b_at("bootstrapCerts") + 52 + 4,
        ),
        (
            "bootstrapCerts",
            e::list(&[e::k(0x21), e::k(0x21)]),
            INV,
            g.b_at("bootstrapCerts") + 52 + 4,
        ),
        (
            "minAuthWriteVersion",
            e::u(1),
            INV,
            g.u_at("minAuthWriteVersion"),
        ),
        (
            "legacyCuts",
            e::list(&[cut(2, 3), cut(1, 5)]),
            INV,
            g.b_at("legacyCuts") + 254 + 7,
        ),
        (
            "legacyCuts",
            e::list(&[cut(5, 3)]),
            INV,
            g.b_at("legacyCuts") + 7,
        ),
        ("rosterEpoch", e::u(1), INV, g.u_at("rosterEpoch")),
        ("storageRole", e::u(3), INV, g.u_at("storageRole")),
        ("storageRole", e::u(0), INV, g.u_at("storageRole")),
    ];
    for (field, value, kind, at) in cases {
        assert_eq!(err(&g.with(field, value)), (kind, at), "field {field}");
    }
}

#[test]
fn list_count_overrun_is_malformed_at_count() {
    let g = genesis();
    let mut huge = e::list(&[e::k(0x21)]);
    huge[..4].copy_from_slice(&1000u32.to_be_bytes());
    assert_eq!(
        err(&g.with("bootstrapCerts", huge)),
        (WireErrorKind::Malformed, g.off("bootstrapCerts"))
    );
    let mut len = e::b(b"origin");
    len[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        err(&g.with("publicationOrigin", len)),
        (WireErrorKind::Malformed, g.off("publicationOrigin"))
    );
}

#[test]
fn nested_recovery_negatives_report_record_offsets() {
    let g = genesis();
    let base = g.b_at("recoveryPolicy");
    let rec = recovery();
    let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
        ("mode", e::u(3), INV, rec.u_at("mode")),
        ("threshold", e::u(3), INV, rec.u_at("threshold")),
        ("threshold", e::u(1), INV, rec.u_at("threshold")),
        (
            "adminRequiredAtEnroll",
            e::u(0),
            INV,
            rec.u_at("adminRequiredAtEnroll"),
        ),
        ("personal", e::b(b"pk"), INV, rec.b_at("personal")),
    ];
    for (field, value, kind, at) in cases {
        let bad = g.with("recoveryPolicy", e::b(&rec.with(field, value).bytes()));
        assert_eq!(err(&bad), (kind, base + at), "field {field}");
    }
    let mut extra = rec.bytes();
    let inner_len = extra.len();
    extra.push(0);
    let bad = g.with("recoveryPolicy", e::b(&extra));
    assert_eq!(err(&bad), (WireErrorKind::TrailingBytes, base + inner_len));
    // Duplicate admin account.
    let admin = |a: u8, k: u8| {
        let mut v = e::d(a);
        v.extend(e::b(&[k; 8]));
        v
    };
    let dup = rec.with("admins", e::list(&[admin(1, 1), admin(1, 2)]));
    let at = dup.b_at("admins") + 32 + 4;
    let bad = g.with("recoveryPolicy", e::b(&dup.bytes()));
    assert_eq!(err(&bad), (INV, base + at));
}

#[test]
fn personal_recovery_threshold_rule() {
    let g = genesis();
    let personal = recovery()
        .with("mode", e::u(1))
        .with("threshold", e::u(0))
        .with("adminRequiredAtEnroll", e::u(0))
        .with("admins", e::list(&[]))
        .with("personal", e::b(b"personal-pk"));
    let ok = g.with("recoveryPolicy", e::b(&personal.bytes()));
    assert!(decode(&ok.bytes(), &all()).is_ok());
    let bad = personal.with("threshold", e::u(1));
    let at = g.b_at("recoveryPolicy") + bad.u_at("threshold");
    assert_eq!(
        err(&g.with("recoveryPolicy", e::b(&bad.bytes()))),
        (INV, at)
    );
}

#[test]
fn nested_roster_negatives() {
    let g = genesis();
    let base = g.b_at("roster");
    let ros = roster();
    let op = |a: u8, keys: &[Vec<u8>]| {
        let mut v = e::d(a);
        v.extend(e::list(keys));
        v.extend(e::b(b"s"));
        v.extend(e::b(b"m"));
        v
    };
    let unsorted = ros.with("operators", e::list(&[op(2, &[]), op(1, &[])]));
    let first_len = op(2, &[]).len();
    let at = base + unsorted.off("operators") + 4 + first_len + 4;
    assert_eq!(err(&g.with("roster", e::b(&unsorted.bytes()))), (INV, at));
    let dup_keys = ros.with("operators", e::list(&[op(1, &[e::b(b"k"), e::b(b"k")])]));
    let at = base + dup_keys.off("operators") + 4 + 20 + 4 + 5 + 4;
    assert_eq!(err(&g.with("roster", e::b(&dup_keys.bytes()))), (INV, at));
}

#[test]
fn projection_negatives() {
    let p = projection_event(1);
    assert_eq!(
        err(&p.with("expectedHead", e::b(&[1; 48]))),
        (INV, p.b_at("expectedHead"))
    );
    assert_eq!(
        err(&p.with("newHead", e::b(&[1; 48]))),
        (INV, p.b_at("newHead"))
    );
    assert_eq!(
        err(&p.with("candidate", e::b(&[1; 32]))),
        (INV, p.b_at("candidate"))
    );
    assert_eq!(err(&p.with("policy", e::b(b""))), (INV, p.b_at("policy")));
    // Type 2 may change the head.
    assert!(decode(&projection_event(2).bytes(), &all()).is_ok());
}

#[test]
fn policy_scope_is_closed() {
    let p = domain_policy();
    assert_eq!(err(&p.with("scope", e::u(2))), (INV, p.u_at("scope")));
}

#[test]
fn lifecycle_negatives() {
    let l = lifecycle(1, 0x09);
    assert_eq!(err(&l.with("op", e::u(5))), (INV, l.u_at("op")));
    assert_eq!(err(&l.with("op", e::u(0))), (INV, l.u_at("op")));
    assert_eq!(err(&l.with("log", e::d(0))), (INV, l.b_at("log")));
    assert_eq!(err(&lifecycle(3, 0x09)), (INV, l.b_at("log")));
    assert_eq!(err(&l.with("kind", e::u(5))), (INV, l.u_at("kind")));
    assert_eq!(
        err(&l.with("prevCert", e::b(b""))),
        (INV, l.b_at("prevCert"))
    );
    let genesis_epoch = l.with("epoch", e::u(0));
    assert_eq!(err(&genesis_epoch), (INV, l.b_at("prevCert")));
    assert!(decode(&genesis_epoch.with("prevCert", e::b(b"")).bytes(), &all()).is_ok());
}

#[test]
fn issuance_seal_must_be_adjacent() {
    let s = sealed(5, 3);
    assert_eq!(err(&s), (WireErrorKind::NonAdjacentSeal, s.u_at("landSeq")));
    let s = sealed(5, 5);
    assert_eq!(err(&s), (WireErrorKind::NonAdjacentSeal, s.u_at("landSeq")));
    let s = sealed(5, 4).with("receiptEnvelope", e::b(b""));
    assert_eq!(err(&s), (INV, s.b_at("receiptEnvelope")));
}

#[test]
fn root_activation_negatives() {
    let a = root_activated();
    let base = a.b_at("R");
    let foreign = root_r(0xd1);
    assert_eq!(
        err(&a.with("R", e::b(&foreign.bytes()))),
        (WireErrorKind::ScopeMismatch, base + foreign.b_at("domain"))
    );
    let same = root_r(0xd0).with("newRoot", e::k(0x01));
    assert_eq!(
        err(&a.with("R", e::b(&same.bytes()))),
        (INV, base + same.b_at("newRoot"))
    );
    let mut pkg = e::b(b"HSS-LMS");
    pkg.extend(e::b(b""));
    pkg.extend(e::b(b""));
    let at = a.b_at("oldRootPackage") + 11 + 4 + 4;
    assert_eq!(err(&a.with("oldRootPackage", e::b(&pkg))), (INV, at));
}

#[test]
fn stop_disposition_negatives() {
    let s = stop();
    assert_eq!(err(&s.with("outcome", e::u(4))), (INV, s.u_at("outcome")));
    assert_eq!(err(&s.with("outcome", e::u(0))), (INV, s.u_at("outcome")));
    let mut bad_id = e::b(b"sha256");
    bad_id.extend(e::b(&[0; 32]));
    assert_eq!(err(&s.with("policy", bad_id)), (INV, s.b_at("policy")));
}

#[test]
fn refusal_is_pure() {
    // decode takes no state; the same refused bytes give the same answer.
    let bad = genesis().with("storageRole", e::u(9)).bytes();
    assert_eq!(err_bytes(&bad), err_bytes(&bad));
}

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::WireErrorKind;

// Feature: m4-server-core, Property AT-13/AT-C11: checkpoint/v2 strict grammar
use pqvcs_server_identity::checkpoint_v2::{
    check_cert_kind, check_successor, decode, CheckpointKind, CheckpointPin, CheckpointV2, TAG,
};
use pqvcs_wire_test_support::wire as e;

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
        out.0.iter_mut().find(|(n, _)| *n == name).expect("field").1 = value;
        out
    }
    fn u_at(&self, name: &str) -> usize {
        self.off(name) + 7
    }
    fn b_at(&self, name: &str) -> usize {
        self.off(name) + 4
    }
}

const STRICT: &[u8] = b"pqvcs-profile-strict-v1";

fn repo() -> Rec {
    Rec(vec![
        ("tag", TAG.to_vec()),
        ("SH", e::sh_strict(0x01)),
        ("domain", e::d(0xd0)),
        ("log", e::d(0x10)),
        ("kind", e::u(1)),
        ("profile", e::b(STRICT)),
        ("nativeHash", e::b(b"sha384")),
        ("cert", e::k(0x20)),
        ("epoch", e::u(0)),
        ("size", e::u(100)),
        ("nativeRoot", e::id384(0x30)),
        ("cutSize", e::u(40)),
        ("cutRoot", e::id384(0x31)),
        ("identitySize", e::u(7)),
        ("identityRoot", e::id384(0x32)),
        ("heartbeatSerial", e::u(5)),
        ("publicationPosition", e::u(9)),
        ("origin", e::b(b"example.org/pub")),
        ("anchorIndex", e::u(8)),
        ("anchorPayloadHash", e::b(&[0x40; 48])),
        ("checkpointMs", e::u(2_000)),
        ("coveredThroughMs", e::u(1_900)),
    ])
}

fn identity() -> Rec {
    repo()
        .with("log", e::d(0x11))
        .with("kind", e::u(2))
        .with("anchorIndex", e::u(0))
        .with("anchorPayloadHash", e::b(b""))
}

fn pin(log: u8, kind: CheckpointKind) -> CheckpointPin {
    CheckpointPin {
        domain: [0xd0; 16],
        log: [log; 16],
        kind,
    }
}

fn repo_pin() -> CheckpointPin {
    pin(0x10, CheckpointKind::Repo)
}

fn err(rec: &Rec, p: &CheckpointPin) -> (WireErrorKind, usize) {
    let e = decode(&rec.bytes(), &ProfileSet::all(), p).expect_err("must refuse");
    (e.kind, e.offset)
}

fn ok(rec: &Rec, p: &CheckpointPin) -> CheckpointV2 {
    decode(&rec.bytes(), &ProfileSet::all(), p).expect("valid")
}

const INV: WireErrorKind = WireErrorKind::InvalidValue;
const SCOPE: WireErrorKind = WireErrorKind::ScopeMismatch;

#[test]
fn positives_decode_every_field() {
    let c = ok(&repo(), &repo_pin());
    assert_eq!(c.kind, CheckpointKind::Repo);
    assert_eq!(c.header.profile, Profile::Strict);
    assert_eq!(c.size, 100);
    assert_eq!(c.native_root, (b"sha384".to_vec(), vec![0x30; 48]));
    assert_eq!(c.cut_size, 40);
    assert_eq!(c.publication_position, 9);
    assert_eq!(c.anchor_index, 8);
    assert_eq!(c.covered_through_ms, 1_900);
    let i = ok(&identity(), &pin(0x11, CheckpointKind::Identity));
    assert!(i.anchor_payload_hash.is_empty());
    // A composite header with the default profile.
    let d = repo()
        .with("SH", e::sh_composite(0x02))
        .with("profile", e::b(b"pqvcs-profile-default-v1"));
    assert_eq!(ok(&d, &repo_pin()).header.key_ids.len(), 2);
}

#[test]
fn single_field_negatives() {
    let r = repo();
    let p = repo_pin();
    let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
        ("domain", e::d(0xd1), SCOPE, r.b_at("domain")),
        ("log", e::d(0x11), SCOPE, r.b_at("log")),
        ("kind", e::u(0), INV, r.u_at("kind")),
        ("kind", e::u(5), INV, r.u_at("kind")),
        ("kind", e::u(3), SCOPE, r.u_at("kind")),
        (
            "profile",
            e::b(b"pqvcs-profile-default-v1"),
            SCOPE,
            r.b_at("profile"),
        ),
        ("profile", e::b(b"strict"), INV, r.b_at("profile")),
        ("nativeHash", e::b(b"sha256"), INV, r.b_at("nativeHash")),
        (
            "cert",
            e::b(&[0; 16]),
            WireErrorKind::Malformed,
            r.off("cert"),
        ),
        ("origin", e::b(b""), INV, r.b_at("origin")),
        ("anchorIndex", e::u(9), INV, r.u_at("anchorIndex")),
        ("anchorIndex", e::u(7), INV, r.u_at("anchorIndex")),
        (
            "anchorPayloadHash",
            e::b(b""),
            INV,
            r.b_at("anchorPayloadHash"),
        ),
        (
            "anchorPayloadHash",
            e::b(&[1; 64]),
            INV,
            r.b_at("anchorPayloadHash"),
        ),
    ];
    for (field, value, kind, at) in cases {
        assert_eq!(err(&r.with(field, value), &p), (kind, at), "field {field}");
    }
    let mut sha512_root = e::b(b"sha512");
    sha512_root.extend(e::b(&[0; 64]));
    assert_eq!(
        err(&r.with("nativeRoot", sha512_root), &p),
        (INV, r.b_at("nativeRoot"))
    );
    let mut bad_alg = e::b(b"md5");
    bad_alg.extend(e::b(&[0; 16]));
    assert_eq!(
        err(&r.with("cutRoot", bad_alg), &p),
        (INV, r.b_at("cutRoot"))
    );
}

#[test]
fn dependent_checkpoint_cannot_sit_at_position_zero() {
    let r = repo()
        .with("publicationPosition", e::u(0))
        .with("anchorIndex", e::u(0));
    assert_eq!(err(&r, &repo_pin()), (INV, r.u_at("anchorIndex")));
}

#[test]
fn identity_variant_sentinels() {
    let i = identity();
    let p = pin(0x11, CheckpointKind::Identity);
    assert_eq!(
        err(&i.with("anchorIndex", e::u(8)), &p),
        (INV, i.u_at("anchorIndex"))
    );
    let bad = i.with("anchorPayloadHash", e::b(&[1; 48]));
    assert_eq!(err(&bad, &p), (INV, i.b_at("anchorPayloadHash")));
}

#[test]
fn signed_header_negatives() {
    let r = repo();
    let p = repo_pin();
    let only_default = ProfileSet::singleton(Profile::Default);
    let e = decode(&r.bytes(), &only_default, &p).expect_err("inactive");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::NotEnabled, r.b_at("SH"))
    );
    let mut sh = e::b(STRICT);
    sh.extend(e::b(b"id-MLDSA87-ECDSA-P384-SHA512"));
    sh.extend(e::list(&[e::k(1)]));
    let at = r.off("SH") + 4 + STRICT.len() + 4;
    assert_eq!(err(&r.with("SH", sh), &p), (INV, at));
    let mut sh = e::b(STRICT);
    sh.extend(e::b(b"ML-DSA-87"));
    sh.extend(e::list(&[e::k(1), e::k(2)]));
    let at = r.off("SH") + 4 + STRICT.len() + 4 + 9;
    assert_eq!(err(&r.with("SH", sh), &p), (INV, at));
}

#[test]
fn truncation_trailing_and_tag() {
    let p = repo_pin();
    let bytes = repo().bytes();
    for len in 0..bytes.len() {
        let e = decode(&bytes[..len], &ProfileSet::all(), &p).expect_err("truncated");
        assert!(
            matches!(
                e.kind,
                WireErrorKind::Truncated | WireErrorKind::Malformed | WireErrorKind::UnknownRecord
            ),
            "len {len}: {e}"
        );
    }
    let mut extra = bytes.clone();
    extra.push(0);
    let e = decode(&extra, &ProfileSet::all(), &p).expect_err("trailing");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::TrailingBytes, bytes.len())
    );
    let r = repo().with("tag", b"pqvcs/checkpoint/v1\0".to_vec());
    assert_eq!(err(&r, &p), (WireErrorKind::UnknownRecord, 0));
}

#[test]
fn cert_kind_mask() {
    let c = ok(&repo(), &repo_pin());
    assert_eq!(check_cert_kind(&c, 0b0001), Ok(()));
    assert_eq!(check_cert_kind(&c, 0b1111), Ok(()));
    let e = check_cert_kind(&c, 0b0010).expect_err("not in mask");
    assert_eq!(e.kind, SCOPE);
}

#[test]
fn successor_rules() {
    let p = repo_pin();
    let prev = ok(&repo(), &p);
    assert_eq!(check_successor(&prev, &prev), Ok(()));
    let grown = repo()
        .with("size", e::u(101))
        .with("nativeRoot", e::id384(0x35))
        .with("heartbeatSerial", e::u(6));
    assert_eq!(check_successor(&prev, &ok(&grown, &p)), Ok(()));
    let heartbeat = repo()
        .with("heartbeatSerial", e::u(6))
        .with("cutSize", e::u(41))
        .with("cutRoot", e::id384(0x36));
    assert_eq!(check_successor(&prev, &ok(&heartbeat, &p)), Ok(()));
    let cases: Vec<(Rec, WireErrorKind, &str)> = vec![
        (
            repo()
                .with("nativeRoot", e::id384(0x35))
                .with("heartbeatSerial", e::u(6)),
            SCOPE,
            "nativeRoot",
        ),
        (
            repo()
                .with("size", e::u(99))
                .with("heartbeatSerial", e::u(6)),
            WireErrorKind::MonotonicityViolation,
            "size",
        ),
        (
            repo()
                .with("cutSize", e::u(39))
                .with("heartbeatSerial", e::u(6)),
            WireErrorKind::MonotonicityViolation,
            "cutSize",
        ),
        (
            repo()
                .with("cutRoot", e::id384(0x39))
                .with("heartbeatSerial", e::u(6)),
            SCOPE,
            "cutRoot",
        ),
        (
            repo()
                .with("heartbeatSerial", e::u(5))
                .with("checkpointMs", e::u(2_001)),
            WireErrorKind::MonotonicityViolation,
            "heartbeatSerial",
        ),
        (
            repo().with("heartbeatSerial", e::u(4)),
            WireErrorKind::MonotonicityViolation,
            "heartbeatSerial",
        ),
    ];
    for (rec, kind, field) in cases {
        let e = check_successor(&prev, &ok(&rec, &p)).expect_err(field);
        assert_eq!((e.kind, e.field), (kind, field));
    }
}

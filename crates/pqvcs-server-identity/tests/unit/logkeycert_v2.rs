use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{WireErrorKind, ALG_COMPOSITE_RFC, ALG_STRICT};

// Feature: m4-server-core, Property AT-13/AT-C11: logkeycert/v2 strict grammar
use pqvcs_server_identity::logkeycert_v2::{
    decode, decode_package, CertScope, RotationMode, HSS_LMS_TYPE_OFFSET, HSS_SIGNATURE_LEN,
    KIND_IDENTITY, KIND_JOURNAL, KIND_REPO, ROOT_ALG_HSS, TAG, USAGE_CHECKPOINT,
    USAGE_LAND_RECEIPT, USAGE_REDACTED_MARKER,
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
const DEFAULT: &[u8] = b"pqvcs-profile-default-v1";

fn exact_strict() -> Rec {
    Rec(vec![
        ("tag", TAG.to_vec()),
        ("domain", e::d(0xd0)),
        ("scope", e::u(1)),
        ("log", e::b(&[0x10; 16])),
        ("kindMask", e::u(KIND_REPO)),
        ("logProfile", e::b(STRICT)),
        ("root", e::k(0x20)),
        ("rootProfile", e::b(STRICT)),
        ("usage", e::u(USAGE_CHECKPOINT | USAGE_LAND_RECEIPT)),
        ("hashAlg", e::b(b"sha384")),
        ("logKeyID", e::k(0x30)),
        ("logKey.alg", e::b(ALG_STRICT)),
        ("logKey.key", e::b(&[0x31; 2592])),
        ("notBeforeMs", e::u(1_000)),
        ("notAfterMs", e::u(2_000)),
        ("epoch", e::u(0)),
        ("previousCertificateID", e::b(b"")),
        ("rotationMode", e::u(0)),
    ])
}

fn domain_composite() -> Rec {
    exact_strict()
        .with("scope", e::u(2))
        .with("log", e::b(b""))
        .with("kindMask", e::u(KIND_IDENTITY | KIND_JOURNAL))
        .with("logProfile", e::b(DEFAULT))
        .with("rootProfile", e::b(DEFAULT))
        .with("usage", e::u(USAGE_CHECKPOINT))
        .with("hashAlg", e::b(b"sha512"))
        .with("logKey.alg", e::b(ALG_COMPOSITE_RFC))
        .with("epoch", e::u(3))
        .with("previousCertificateID", e::b(&[0x40; 48]))
        .with("rotationMode", e::u(2))
}

fn hss_sig(q: u32) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend(0u32.to_be_bytes());
    s.extend(q.to_be_bytes());
    s.extend(4u32.to_be_bytes());
    s.extend([0x5a; 32]);
    s.extend([0x5b; 34 * 32]);
    s.extend(7u32.to_be_bytes());
    s.extend([0x5c; 15 * 32]);
    assert_eq!(s.len(), HSS_SIGNATURE_LEN);
    s
}

fn strict_package(q: u32, sig: Vec<u8>) -> Rec {
    Rec(vec![
        ("C", e::b(&exact_strict().bytes())),
        ("rootAlgorithm", e::b(ROOT_ALG_HSS)),
        ("index", e::b(&q.to_be_bytes())),
        ("rootSignature", e::b(&sig)),
    ])
}

fn all() -> ProfileSet {
    ProfileSet::all()
}

fn err(rec: &Rec) -> (WireErrorKind, usize) {
    let e = decode(&rec.bytes(), &all()).expect_err("must refuse");
    (e.kind, e.offset)
}

fn perr(rec: &Rec) -> (WireErrorKind, usize) {
    let e = decode_package(&rec.bytes(), &all()).expect_err("must refuse");
    (e.kind, e.offset)
}

const INV: WireErrorKind = WireErrorKind::InvalidValue;

#[test]
fn positives_decode_every_field() {
    let c = decode(&exact_strict().bytes(), &all()).expect("exact strict");
    assert_eq!(c.scope, CertScope::ExactLog([0x10; 16]));
    assert_eq!(c.log_profile, Profile::Strict);
    assert_eq!(c.usage, USAGE_CHECKPOINT | USAGE_LAND_RECEIPT);
    assert_eq!(c.rotation_mode, RotationMode::First);
    assert_eq!(c.log_key.len(), 2592);
    let d = decode(&domain_composite().bytes(), &all()).expect("domain composite");
    assert_eq!(d.scope, CertScope::Domain);
    assert_eq!(d.rotation_mode, RotationMode::Emergency);
    assert_eq!(d.previous_certificate_id, vec![0x40; 48]);
}

#[test]
fn table_offsets() {
    let r = exact_strict();
    assert_eq!(TAG.len(), 20);
    assert_eq!(r.off("domain"), 20);
    assert_eq!(r.off("scope"), 40);
    assert_eq!(r.off("log"), 48);
}

#[test]
fn single_field_negatives() {
    let r = exact_strict();
    let cases: Vec<(&str, Vec<u8>, usize)> = vec![
        ("scope", e::u(0), r.u_at("scope")),
        ("scope", e::u(3), r.u_at("scope")),
        ("log", e::b(b""), r.b_at("log")),
        ("log", e::b(&[1; 15]), r.b_at("log")),
        ("kindMask", e::u(0), r.u_at("kindMask")),
        ("kindMask", e::u(1 << 4), r.u_at("kindMask")),
        (
            "kindMask",
            e::u(KIND_REPO | KIND_IDENTITY),
            r.u_at("kindMask"),
        ),
        (
            "logProfile",
            e::b(b"pqvcs-profile-strict-v2"),
            r.b_at("logProfile"),
        ),
        ("rootProfile", e::b(b""), r.b_at("rootProfile")),
        ("usage", e::u(0), r.u_at("usage")),
        ("usage", e::u(1 << 3), r.u_at("usage")),
        ("hashAlg", e::b(b"sha256"), r.b_at("hashAlg")),
        ("logKey.alg", e::b(ALG_COMPOSITE_RFC), r.b_at("logKey.alg")),
        ("logKey.key", e::b(b""), r.b_at("logKey.key")),
        ("notAfterMs", e::u(1_000), r.u_at("notAfterMs")),
        ("notAfterMs", e::u(999), r.u_at("notAfterMs")),
        (
            "previousCertificateID",
            e::b(&[1; 48]),
            r.b_at("previousCertificateID"),
        ),
        ("rotationMode", e::u(1), r.u_at("rotationMode")),
        ("rotationMode", e::u(3), r.u_at("rotationMode")),
    ];
    for (field, value, at) in cases {
        assert_eq!(err(&r.with(field, value)), (INV, at), "field {field}");
    }
    let d = domain_composite();
    assert_eq!(err(&d.with("log", e::b(&[1; 16]))), (INV, d.b_at("log")));
    assert_eq!(
        err(&d.with("rotationMode", e::u(0))),
        (INV, d.u_at("rotationMode"))
    );
    assert_eq!(
        err(&d.with("previousCertificateID", e::b(b""))),
        (INV, d.b_at("previousCertificateID"))
    );
    assert_eq!(
        err(&d.with("previousCertificateID", e::b(&[1; 64]))),
        (INV, d.b_at("previousCertificateID"))
    );
    // Receipt and marker usage are Repo only.
    for usage in [USAGE_LAND_RECEIPT, USAGE_REDACTED_MARKER] {
        assert_eq!(err(&d.with("usage", e::u(usage))), (INV, d.u_at("usage")));
    }
    assert_eq!(
        err(&d.with("logKey.alg", e::b(ALG_STRICT))),
        (INV, d.b_at("logKey.alg"))
    );
    assert_eq!(
        err(&r.with("root", e::b(&[0; 47]))),
        (WireErrorKind::Malformed, r.off("root"))
    );
}

#[test]
fn inactive_profile_is_never_admitted() {
    let r = exact_strict();
    let only_default = ProfileSet::singleton(Profile::Default);
    let e = decode(&r.bytes(), &only_default).expect_err("strict inactive");
    assert_eq!(
        (e.kind, e.offset),
        (WireErrorKind::NotEnabled, r.b_at("logProfile"))
    );
    let e = decode_package(&strict_package(5, hss_sig(5)).bytes(), &only_default)
        .expect_err("inactive");
    assert_eq!(e.kind, WireErrorKind::NotEnabled);
}

#[test]
fn truncation_trailing_and_tag() {
    for rec in [exact_strict(), domain_composite()] {
        let bytes = rec.bytes();
        for len in 0..bytes.len() {
            let e = decode(&bytes[..len], &all()).expect_err("truncated");
            assert!(
                matches!(
                    e.kind,
                    WireErrorKind::Truncated
                        | WireErrorKind::Malformed
                        | WireErrorKind::UnknownRecord
                ),
                "len {len}: {e}"
            );
        }
        let mut extra = bytes.clone();
        extra.push(0);
        let e = decode(&extra, &all()).expect_err("trailing");
        assert_eq!(
            (e.kind, e.offset),
            (WireErrorKind::TrailingBytes, bytes.len())
        );
    }
    let r = exact_strict().with("tag", b"pqvcs/logkeycert/v1\0".to_vec());
    assert_eq!(err(&r), (WireErrorKind::UnknownRecord, 0));
}

#[test]
fn strict_package_positive() {
    let p = decode_package(&strict_package(12, hss_sig(12)).bytes(), &all()).expect("package");
    assert_eq!(p.q, Some(12));
    assert_eq!(p.root_signature.len(), HSS_SIGNATURE_LEN);
    assert_eq!(p.payload, exact_strict().bytes());
    let last = decode_package(&strict_package(32_767, hss_sig(32_767)).bytes(), &all());
    assert!(last.is_ok());
}

#[test]
fn composite_package_positive_and_index_rule() {
    let pkg = Rec(vec![
        ("C", e::b(&domain_composite().bytes())),
        ("rootAlgorithm", e::b(ALG_COMPOSITE_RFC)),
        ("index", e::b(b"")),
        ("rootSignature", e::b(&[0x77; 100])),
    ]);
    let p = decode_package(&pkg.bytes(), &all()).expect("composite");
    assert_eq!(p.q, None);
    assert_eq!(
        perr(&pkg.with("index", e::b(&[0, 0, 0, 1]))),
        (INV, pkg.b_at("index"))
    );
    assert_eq!(
        perr(&pkg.with("rootAlgorithm", e::b(ROOT_ALG_HSS))),
        (INV, pkg.b_at("rootAlgorithm"))
    );
    assert_eq!(
        perr(&pkg.with("rootSignature", e::b(b""))),
        (INV, pkg.b_at("rootSignature"))
    );
}

#[test]
fn strict_package_negatives() {
    let p = strict_package(12, hss_sig(12));
    let sig_at = p.b_at("rootSignature");
    assert_eq!(
        perr(&p.with("rootAlgorithm", e::b(ALG_STRICT))),
        (INV, p.b_at("rootAlgorithm"))
    );
    assert_eq!(
        perr(&p.with("index", e::b(&[0, 0, 12]))),
        (INV, p.b_at("index"))
    );
    // Package index differs from the signed q.
    assert_eq!(
        perr(&p.with("index", e::b(&13u32.to_be_bytes()))),
        (INV, p.b_at("index"))
    );
    // q out of range.
    let r = strict_package(32_768, hss_sig(32_768));
    assert_eq!(perr(&r), (INV, sig_at + 4));
    let mut s = hss_sig(12);
    s[3] = 1;
    assert_eq!(perr(&p.with("rootSignature", e::b(&s))), (INV, sig_at));
    let mut s = hss_sig(12);
    s[11] = 3;
    assert_eq!(perr(&p.with("rootSignature", e::b(&s))), (INV, sig_at + 8));
    let mut s = hss_sig(12);
    s[HSS_LMS_TYPE_OFFSET + 3] = 6;
    assert_eq!(
        perr(&p.with("rootSignature", e::b(&s))),
        (INV, sig_at + HSS_LMS_TYPE_OFFSET)
    );
    let mut s = hss_sig(12);
    s.push(0);
    assert_eq!(
        perr(&p.with("rootSignature", e::b(&s))),
        (INV, sig_at + HSS_SIGNATURE_LEN)
    );
    let mut s = hss_sig(12);
    s.truncate(1615);
    assert_eq!(
        perr(&p.with("rootSignature", e::b(&s))),
        (WireErrorKind::Truncated, sig_at + 1615)
    );
    // A bad field inside C reports a package-absolute offset.
    let bad_c = exact_strict().with("scope", e::u(9));
    let at = p.b_at("C") + bad_c.u_at("scope");
    assert_eq!(perr(&p.with("C", e::b(&bad_c.bytes()))), (INV, at));
    let mut extra = p.bytes();
    let len = extra.len();
    extra.push(0);
    let e = decode_package(&extra, &all()).expect_err("trailing");
    assert_eq!((e.kind, e.offset), (WireErrorKind::TrailingBytes, len));
}

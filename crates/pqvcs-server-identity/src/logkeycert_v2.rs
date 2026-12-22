//! `pqvcs/logkeycert/v2`: scoped log key certificate and its root package
//! (task 1.12).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.12 and design.md
//! "Strict root, certificates and scope". The certificate payload `C` is
//! unsigned; `certificate_id = SHA-384(C)` and the package is never hashed to
//! name it. The detached package is `B(C) || B(rootAlgorithm) || B(index) ||
//! B(rootSignature)`.
//!
//! What this module checks and what it leaves to the verifier:
//! - Checked here: every field's grammar, closed scope/kind/usage/rotation
//!   values, `nb < na`, the epoch/previous/rotation-mode shape, the log key
//!   algorithm against the log profile, and for a strict root the exact HSS
//!   framing (`nspk = 0`, `q < 32768`, LM-OTS type 4, LMS type 7, exact
//!   length 1616, package `index` equal to the signature's `q`).
//! - Left to the verifier (it needs hashing or state): recomputing Key_IDs,
//!   the LMS signature itself, epoch contiguity against the prior
//!   certificate, and interval containment against the issuing state.
//! - A profile outside the enabled set is `NotEnabled`, so an inactive
//!   profile never gets authoritative admission.
//!
//! The decoder is pure: it computes no hashes and touches no state.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{
    profile_from_id, Reader, WireError, WireErrorKind, ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC,
    ALG_STRICT,
};

/// Exact tag including its NUL (20 bytes).
pub const TAG: &[u8] = b"pqvcs/logkeycert/v2\0";
/// Largest accepted certificate or package (rule W2).
pub const MAX_BYTES: usize = 262_144;
/// Root-only strict algorithm identifier.
pub const ROOT_ALG_HSS: &[u8] = b"HSS-L1-LMS-SHA256-M32-H15-W8";
/// Exact length of an admitted HSS L=1 H15/W8 signature.
pub const HSS_SIGNATURE_LEN: usize = 1616;
/// Number of one-time leaves in the H15 tree.
pub const HSS_LEAVES: u32 = 32_768;
/// Offset of the LMS tree type inside the HSS signature.
pub const HSS_LMS_TYPE_OFFSET: usize = 1132;

/// Kind mask bit: Repo.
pub const KIND_REPO: u64 = 1;
/// Kind mask bit: Identity.
pub const KIND_IDENTITY: u64 = 1 << 1;
/// Kind mask bit: AuthorityJournal.
pub const KIND_JOURNAL: u64 = 1 << 2;
/// Kind mask bit: Artifact.
pub const KIND_ARTIFACT: u64 = 1 << 3;
/// Usage bit: checkpoint.
pub const USAGE_CHECKPOINT: u64 = 1;
/// Usage bit: land receipt (Repo only).
pub const USAGE_LAND_RECEIPT: u64 = 1 << 1;
/// Usage bit: redacted marker (Repo only).
pub const USAGE_REDACTED_MARKER: u64 = 1 << 2;

const KIND_ALL: u64 = KIND_REPO | KIND_IDENTITY | KIND_JOURNAL | KIND_ARTIFACT;
const USAGE_ALL: u64 = USAGE_CHECKPOINT | USAGE_LAND_RECEIPT | USAGE_REDACTED_MARKER;

/// Certificate scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertScope {
    /// 1: one exact log.
    ExactLog([u8; 16]),
    /// 2: the whole domain, by allowed kind.
    Domain,
}

/// Rotation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationMode {
    /// 0: first certificate.
    First,
    /// 1: normal rotation.
    Normal,
    /// 2: emergency rotation.
    Emergency,
}

/// A decoded certificate payload `C`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogKeyCertV2 {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Scope.
    pub scope: CertScope,
    /// Allowed kind mask.
    pub kind_mask: u64,
    /// Log profile.
    pub log_profile: Profile,
    /// Root Key_ID.
    pub root: [u8; 48],
    /// Root profile.
    pub root_profile: Profile,
    /// Usage bits.
    pub usage: u64,
    /// Hash algorithm name.
    pub hash_alg: Vec<u8>,
    /// Log Key_ID.
    pub log_key_id: [u8; 48],
    /// Log key algorithm.
    pub log_key_alg: Vec<u8>,
    /// Log public key.
    pub log_key: Vec<u8>,
    /// Not before (ms).
    pub not_before_ms: u64,
    /// Not after (ms).
    pub not_after_ms: u64,
    /// Certificate epoch.
    pub epoch: u64,
    /// Previous certificate ID; empty at epoch 0.
    pub previous_certificate_id: Vec<u8>,
    /// Rotation mode.
    pub rotation_mode: RotationMode,
}

/// A decoded detached root package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPackage {
    /// The exact certificate payload bytes.
    pub payload: Vec<u8>,
    /// The decoded certificate.
    pub cert: LogKeyCertV2,
    /// Root signature algorithm.
    pub root_algorithm: Vec<u8>,
    /// HSS leaf index `q` for a strict root; `None` for composite.
    pub q: Option<u32>,
    /// Root signature bytes.
    pub root_signature: Vec<u8>,
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

fn profile(
    r: &mut Reader<'_>,
    enabled: &ProfileSet,
    field: &'static str,
) -> Result<Profile, WireError> {
    let id = r.b(field)?;
    let profile = profile_from_id(id).ok_or_else(|| invalid(r, field))?;
    if enabled.contains(profile) {
        Ok(profile)
    } else {
        Err(r.bad(WireErrorKind::NotEnabled, field))
    }
}

/// Decodes a certificate payload `C`.
pub fn decode(bytes: &[u8], enabled: &ProfileSet) -> Result<LogKeyCertV2, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "payload", 0));
    }
    let mut r = Reader::new(bytes);
    let cert = read_cert(&mut r, enabled)?;
    r.finish()?;
    Ok(cert)
}

fn read_cert(r: &mut Reader<'_>, enabled: &ProfileSet) -> Result<LogKeyCertV2, WireError> {
    r.tag(TAG)?;
    let domain = r.d("domain")?;
    let scope_raw = r.u("scope")?;
    if scope_raw != 1 && scope_raw != 2 {
        return Err(invalid(r, "scope"));
    }
    let log = r.b("log")?;
    let scope = match (scope_raw, log.len()) {
        (2, 0) => CertScope::Domain,
        (1, 16) => {
            let mut id = [0u8; 16];
            id.copy_from_slice(log);
            CertScope::ExactLog(id)
        }
        _ => return Err(invalid(r, "log")),
    };
    let kind_mask = r.u("kindMask")?;
    let one_bit = kind_mask.count_ones() == 1;
    if kind_mask == 0 || kind_mask & !KIND_ALL != 0 || (scope_raw == 1 && !one_bit) {
        return Err(invalid(r, "kindMask"));
    }
    let log_profile = profile(r, enabled, "logProfile")?;
    let root = r.k("root")?;
    let root_profile = profile(r, enabled, "rootProfile")?;
    let usage = r.u("usage")?;
    let repo_only = USAGE_LAND_RECEIPT | USAGE_REDACTED_MARKER;
    if usage == 0 || usage & !USAGE_ALL != 0 || (usage & repo_only != 0 && kind_mask != KIND_REPO) {
        return Err(invalid(r, "usage"));
    }
    let hash_alg = r.b("hashAlg")?;
    if hash_alg != b"sha384" && hash_alg != b"sha512" {
        return Err(invalid(r, "hashAlg"));
    }
    let hash_alg = hash_alg.to_vec();
    let log_key_id = r.k("logKeyID")?;
    let log_key_alg = r.b("logKey.alg")?;
    let alg_ok = match log_profile {
        Profile::Strict => log_key_alg == ALG_STRICT,
        Profile::Default => {
            log_key_alg == ALG_COMPOSITE_RFC || log_key_alg == ALG_COMPOSITE_INTERIM
        }
    };
    if !alg_ok {
        return Err(invalid(r, "logKey.alg"));
    }
    let log_key_alg = log_key_alg.to_vec();
    let log_key = r.b("logKey.key")?;
    if log_key.is_empty() {
        return Err(invalid(r, "logKey.key"));
    }
    let log_key = log_key.to_vec();
    let not_before_ms = r.u("notBeforeMs")?;
    let not_after_ms = r.u("notAfterMs")?;
    if not_before_ms >= not_after_ms {
        return Err(invalid(r, "notAfterMs"));
    }
    let epoch = r.u("epoch")?;
    let previous = r.b("previousCertificateID")?;
    let previous_ok = if epoch == 0 {
        previous.is_empty()
    } else {
        previous.len() == 48
    };
    if !previous_ok {
        return Err(invalid(r, "previousCertificateID"));
    }
    let previous_certificate_id = previous.to_vec();
    let rotation_mode = match (epoch, r.u("rotationMode")?) {
        (0, 0) => RotationMode::First,
        (1.., 1) => RotationMode::Normal,
        (1.., 2) => RotationMode::Emergency,
        _ => return Err(invalid(r, "rotationMode")),
    };
    Ok(LogKeyCertV2 {
        domain,
        scope,
        kind_mask,
        log_profile,
        root,
        root_profile,
        usage,
        hash_alg,
        log_key_id,
        log_key_alg,
        log_key,
        not_before_ms,
        not_after_ms,
        epoch,
        previous_certificate_id,
        rotation_mode,
    })
}

/// Decodes a detached package `B(C) || B(rootAlgorithm) || B(index) ||
/// B(rootSignature)`. Offsets are from the start of the package.
pub fn decode_package(bytes: &[u8], enabled: &ProfileSet) -> Result<CertPackage, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "package", 0));
    }
    let mut r = Reader::new(bytes);
    let payload = r.b("C")?;
    let mut inner = Reader::nested(payload, r.last_content());
    let cert = read_cert(&mut inner, enabled)?;
    inner.finish()?;
    let payload = payload.to_vec();
    let root_algorithm = r.b("rootAlgorithm")?;
    let strict = cert.root_profile == Profile::Strict;
    let alg_ok = if strict {
        root_algorithm == ROOT_ALG_HSS
    } else {
        root_algorithm == ALG_COMPOSITE_RFC || root_algorithm == ALG_COMPOSITE_INTERIM
    };
    if !alg_ok {
        return Err(invalid(&r, "rootAlgorithm"));
    }
    let root_algorithm = root_algorithm.to_vec();
    let index = r.b("index")?;
    let index_offset = r.last_content();
    let package_q = if strict {
        let mut raw = [0u8; 4];
        if index.len() != 4 {
            return Err(invalid(&r, "index"));
        }
        raw.copy_from_slice(index);
        Some(u32::from_be_bytes(raw))
    } else if index.is_empty() {
        None
    } else {
        return Err(invalid(&r, "index"));
    };
    let signature = r.b("rootSignature")?;
    if signature.is_empty() {
        return Err(invalid(&r, "rootSignature"));
    }
    if let Some(q) = package_q {
        check_hss(signature, r.last_content(), q, index_offset)?;
    }
    let root_signature = signature.to_vec();
    r.finish()?;
    Ok(CertPackage {
        payload,
        cert,
        root_algorithm,
        q: package_q,
        root_signature,
    })
}

/// Checks HSS L=1 framing before any hash work. `base` is the absolute
/// offset of the signature's first byte.
fn check_hss(
    sig: &[u8],
    base: usize,
    package_q: u32,
    index_offset: usize,
) -> Result<(), WireError> {
    let mut s = Reader::nested(sig, base);
    if s.n("hss.nspk")? != 0 {
        return Err(invalid(&s, "hss.nspk"));
    }
    let q = s.n("hss.q")?;
    if q >= HSS_LEAVES {
        return Err(invalid(&s, "hss.q"));
    }
    if q != package_q {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "index",
            index_offset,
        ));
    }
    if s.n("hss.lmotsType")? != 4 {
        return Err(invalid(&s, "hss.lmotsType"));
    }
    if sig.len() < HSS_SIGNATURE_LEN {
        return Err(Reader::err_at(
            WireErrorKind::Truncated,
            "hss",
            base.saturating_add(sig.len()),
        ));
    }
    let lms_type = sig
        .get(HSS_LMS_TYPE_OFFSET..HSS_LMS_TYPE_OFFSET.saturating_add(4))
        .ok_or(Reader::err_at(
            WireErrorKind::Truncated,
            "hss.lmsType",
            base,
        ))?;
    let lms_at = base.saturating_add(HSS_LMS_TYPE_OFFSET);
    if lms_type != [0, 0, 0, 7] {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "hss.lmsType",
            lms_at,
        ));
    }
    if sig.len() > HSS_SIGNATURE_LEN {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "hss.trailing",
            base.saturating_add(HSS_SIGNATURE_LEN),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C11: logkeycert/v2 strict grammar
    use super::*;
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
}

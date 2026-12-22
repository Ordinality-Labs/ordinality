//! `pqvcs/checkpoint/v2`: the signed log checkpoint (task 1.14).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.14 and design.md
//! "Checkpoint, merge and E5 evidence" / one-position window (4.3(c)). The
//! payload is the publication leaf and is signed by a log key with usage
//! bit 0 as `S(payload)`; signatures are outside the payload.
//!
//! Checked here: the signed header (profile enabled, algorithm and Key_ID
//! count), the closed `kind`, the external pin (domain, log, kind), the
//! `profile` field against the header, the native hash name and the native
//! root's algorithm, and the exact leaf positions: an Identity anchor uses
//! index 0 and an empty anchor hash; a dependent checkpoint at publication
//! position `i` needs `i > 0`, `anchorIndex = i - 1` and a native-width anchor
//! hash. [`check_cert_kind`] applies `1 << (kind - 1)` to a certificate's
//! kind mask and [`check_successor`] refuses forks and regressions.
//!
//! Left to the verifier: the signature, the time blob, and proofs.
//! The decoder is pure: it computes no hashes and touches no state.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{
    profile_from_id, Reader, SignedHeader, WireError, WireErrorKind,
};

/// Exact tag including its NUL (20 bytes).
pub const TAG: &[u8] = b"pqvcs/checkpoint/v2\0";
/// Largest accepted payload (rule W2).
pub const MAX_BYTES: usize = 262_144;

/// Log kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckpointKind {
    /// 1.
    Repo,
    /// 2.
    Identity,
    /// 3.
    AuthorityJournal,
    /// 4.
    Artifact,
}

impl CheckpointKind {
    /// Maps a wire value.
    pub const fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Repo),
            2 => Some(Self::Identity),
            3 => Some(Self::AuthorityJournal),
            4 => Some(Self::Artifact),
            _ => None,
        }
    }

    /// The certificate kind-mask bit, `1 << (kind - 1)`.
    pub const fn cert_bit(self) -> u64 {
        match self {
            Self::Repo => 1,
            Self::Identity => 1 << 1,
            Self::AuthorityJournal => 1 << 2,
            Self::Artifact => 1 << 3,
        }
    }
}

/// The externally pinned identity of the log being checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointPin {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Log ID.
    pub log: [u8; 16],
    /// Log kind.
    pub kind: CheckpointKind,
}

/// A decoded checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointV2 {
    /// Signed header.
    pub header: SignedHeader,
    /// Domain.
    pub domain: [u8; 16],
    /// Log.
    pub log: [u8; 16],
    /// Kind.
    pub kind: CheckpointKind,
    /// Log profile.
    pub profile: Profile,
    /// Native hash name.
    pub native_hash: Vec<u8>,
    /// Certificate payload ID.
    pub cert: [u8; 48],
    /// Certificate epoch.
    pub epoch: u64,
    /// Tree size.
    pub size: u64,
    /// Native root `ID`.
    pub native_root: (Vec<u8>, Vec<u8>),
    /// Journal cut size.
    pub cut_size: u64,
    /// Journal cut root.
    pub cut_root: (Vec<u8>, Vec<u8>),
    /// Identity size.
    pub identity_size: u64,
    /// Identity root.
    pub identity_root: (Vec<u8>, Vec<u8>),
    /// Heartbeat serial.
    pub heartbeat_serial: u64,
    /// Publication position.
    pub publication_position: u64,
    /// Publication origin.
    pub origin: Vec<u8>,
    /// Anchor index; 0 for the Identity variant.
    pub anchor_index: u64,
    /// Anchor payload hash; empty for the Identity variant.
    pub anchor_payload_hash: Vec<u8>,
    /// Checkpoint time.
    pub checkpoint_ms: u64,
    /// Watermark over the journal prefix `[0, cutSize)`.
    pub covered_through_ms: u64,
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

fn scope(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::ScopeMismatch, field)
}

/// Decodes a checkpoint payload for the pinned log.
pub fn decode(
    bytes: &[u8],
    enabled: &ProfileSet,
    pin: &CheckpointPin,
) -> Result<CheckpointV2, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "payload", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let header = r.signed_header(enabled)?;
    let domain = r.d("domain")?;
    if domain != pin.domain {
        return Err(scope(&r, "domain"));
    }
    let log = r.d("log")?;
    if log != pin.log {
        return Err(scope(&r, "log"));
    }
    let kind = r.u("kind")?;
    let kind = CheckpointKind::from_u64(kind).ok_or_else(|| invalid(&r, "kind"))?;
    if kind != pin.kind {
        return Err(scope(&r, "kind"));
    }
    let profile_id = r.b("profile")?;
    let profile = profile_from_id(profile_id).ok_or_else(|| invalid(&r, "profile"))?;
    if profile != header.profile {
        return Err(scope(&r, "profile"));
    }
    let native_hash = r.b("nativeHash")?;
    let width = match native_hash {
        b"sha384" => 48,
        b"sha512" => 64,
        _ => return Err(invalid(&r, "nativeHash")),
    };
    let native_hash = native_hash.to_vec();
    let cert = r.k("cert")?;
    let epoch = r.u("epoch")?;
    let size = r.u("size")?;
    let alg_start = r.pos();
    let native_root = r.id("nativeRoot")?;
    if native_root.0 != native_hash {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "nativeRoot",
            alg_start.saturating_add(4),
        ));
    }
    let cut_size = r.u("cutSize")?;
    let cut_root = r.id("cutRoot")?;
    let identity_size = r.u("identitySize")?;
    let identity_root = r.id("identityRoot")?;
    let heartbeat_serial = r.u("heartbeatSerial")?;
    let publication_position = r.u("publicationPosition")?;
    let origin = r.b("origin")?;
    if origin.is_empty() {
        return Err(invalid(&r, "origin"));
    }
    let origin = origin.to_vec();
    let anchor_index = r.u("anchorIndex")?;
    let index_ok = if kind == CheckpointKind::Identity {
        anchor_index == 0
    } else {
        publication_position.checked_sub(1) == Some(anchor_index)
    };
    if !index_ok {
        return Err(invalid(&r, "anchorIndex"));
    }
    let anchor = r.b("anchorPayloadHash")?;
    let anchor_ok = if kind == CheckpointKind::Identity {
        anchor.is_empty()
    } else {
        anchor.len() == width
    };
    if !anchor_ok {
        return Err(invalid(&r, "anchorPayloadHash"));
    }
    let anchor_payload_hash = anchor.to_vec();
    let checkpoint_ms = r.u("checkpointMs")?;
    let covered_through_ms = r.u("coveredThroughMs")?;
    r.finish()?;
    Ok(CheckpointV2 {
        header,
        domain,
        log,
        kind,
        profile,
        native_hash,
        cert,
        epoch,
        size,
        native_root,
        cut_size,
        cut_root,
        identity_size,
        identity_root,
        heartbeat_serial,
        publication_position,
        origin,
        anchor_index,
        anchor_payload_hash,
        checkpoint_ms,
        covered_through_ms,
    })
}

/// Refuses a checkpoint whose kind is not in the certificate's kind mask
/// (`ScopeMismatch`). Offset 0: this compares two decoded values.
pub fn check_cert_kind(checkpoint: &CheckpointV2, cert_kind_mask: u64) -> Result<(), WireError> {
    if cert_kind_mask & checkpoint.kind.cert_bit() == 0 {
        return Err(Reader::err_at(WireErrorKind::ScopeMismatch, "kind", 0));
    }
    Ok(())
}

/// Checks that `next` may follow `prev` for the same log. An identical
/// checkpoint is idempotent. A different root at the same size is a fork
/// (`ScopeMismatch`); a smaller size or cut, or a serial that does not
/// increase, is a `MonotonicityViolation`. Offsets are 0.
pub fn check_successor(prev: &CheckpointV2, next: &CheckpointV2) -> Result<(), WireError> {
    if prev == next {
        return Ok(());
    }
    let at = |kind, field| Reader::err_at(kind, field, 0);
    if prev.domain != next.domain || prev.log != next.log || prev.kind != next.kind {
        return Err(at(WireErrorKind::ScopeMismatch, "log"));
    }
    if next.size < prev.size {
        return Err(at(WireErrorKind::MonotonicityViolation, "size"));
    }
    if next.size == prev.size && next.native_root != prev.native_root {
        return Err(at(WireErrorKind::ScopeMismatch, "nativeRoot"));
    }
    if next.cut_size < prev.cut_size {
        return Err(at(WireErrorKind::MonotonicityViolation, "cutSize"));
    }
    if next.cut_size == prev.cut_size && next.cut_root != prev.cut_root {
        return Err(at(WireErrorKind::ScopeMismatch, "cutRoot"));
    }
    if next.heartbeat_serial <= prev.heartbeat_serial {
        return Err(at(WireErrorKind::MonotonicityViolation, "heartbeatSerial"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C11: checkpoint/v2 strict grammar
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
                    WireErrorKind::Truncated
                        | WireErrorKind::Malformed
                        | WireErrorKind::UnknownRecord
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
}

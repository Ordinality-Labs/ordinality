//! `pqvcs/strict-witness/v1`: an independent strict witness statement over a
//! native log head (task 1.15).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.15. The statement
//! is a detached object carried in capsule section 11; it never becomes an
//! entry. Its signer is an independent witness operator's ML-DSA-87 purpose
//! key, so the signed header must be the strict profile with exactly one
//! component Key_ID. A strict requirement is never downgraded: a composite
//! header is `ScopeMismatch`, never an ordinary note signature.
//!
//! The operator binding is independent of the log: the caller pins the roster
//! (epoch and each operator's strict Key_ID). An operator outside the roster,
//! a Key_ID that is not that operator's strict key, or a roster epoch other
//! than the pinned one is `ScopeMismatch`. The domain, log and kind are pinned
//! the same way, and the native root's algorithm must be the pinned native
//! hash. If the strict profile is not enabled the statement is `NotEnabled`.
//!
//! Left to the verifier: the signature, and comparing the head against a
//! verified checkpoint. The decoder is pure and touches no state.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{Reader, SignedHeader, WireError, WireErrorKind};

/// Exact tag including its NUL (24 bytes).
pub const TAG: &[u8] = b"pqvcs/strict-witness/v1\0";
/// Largest accepted statement (rule W2).
pub const MAX_BYTES: usize = 262_144;

/// The pinned witness roster and head this statement must match.
#[derive(Debug, Clone, Copy)]
pub struct WitnessPin<'a> {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Witnessed log.
    pub log: [u8; 16],
    /// Log kind, 1..4 as checkpoint/v2.
    pub kind: u64,
    /// Native hash name of the log (`sha384` or `sha512`).
    pub native_hash: &'a [u8],
    /// Pinned roster epoch.
    pub roster_epoch: u64,
    /// Roster operators as `(operator ID, strict Key_ID)`.
    pub operators: &'a [([u8; 16], [u8; 48])],
}

/// A decoded statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictWitnessV1 {
    /// Signed header (strict, one Key_ID).
    pub header: SignedHeader,
    /// Operator ID.
    pub operator: [u8; 16],
    /// Roster epoch.
    pub roster_epoch: u64,
    /// Domain.
    pub domain: [u8; 16],
    /// Log.
    pub log: [u8; 16],
    /// Kind.
    pub kind: u64,
    /// Tree size.
    pub size: u64,
    /// Native root `ID`.
    pub native_root: (Vec<u8>, Vec<u8>),
    /// Journal cut size.
    pub cut_size: u64,
    /// Journal cut root `ID`.
    pub cut_root: (Vec<u8>, Vec<u8>),
    /// `ID` of the native head (checkpoint) payload.
    pub native_head_payload: (Vec<u8>, Vec<u8>),
    /// Publication origin.
    pub origin: Vec<u8>,
    /// Publication position.
    pub publication_position: u64,
    /// Digest of the note body.
    pub note_body_digest: Vec<u8>,
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

/// Byte offsets needed to report pin-validation failures at the same fields
/// as the original intertwined decoder.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StrictWitnessOffsets {
    key_id: usize,
    operator: usize,
    roster_epoch: usize,
    domain: usize,
    log: usize,
    kind: usize,
    native_root: usize,
}

/// A structurally decoded statement whose scope pins have not yet been checked.
#[derive(Debug)]
#[doc(hidden)]
pub struct UnpinnedStrictWitness {
    /// Decoded statement.
    #[doc(hidden)]
    pub statement: StrictWitnessV1,
    /// Field offsets for pin validation.
    pub(crate) offsets: StrictWitnessOffsets,
}

fn scope_at(field: &'static str, offset: usize) -> WireError {
    Reader::err_at(WireErrorKind::ScopeMismatch, field, offset)
}

/// Decodes the complete statement grammar without validating caller-pinned
/// scope.  Structural errors therefore cannot be hidden by an unrelated pin.
#[doc(hidden)]
pub fn decode_unpinned(
    bytes: &[u8],
    enabled: &ProfileSet,
) -> Result<UnpinnedStrictWitness, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "statement", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let profile_at = r.pos().saturating_add(4);
    let header = r.signed_header(enabled)?;
    if header.profile != Profile::Strict {
        return Err(Reader::err_at(
            WireErrorKind::ScopeMismatch,
            "sh.profile",
            profile_at,
        ));
    }
    let key_id_at = r.last_content();
    let operator = r.d("operator")?;
    let operator_at = r.last_content();
    let roster_epoch = r.u("rosterEpoch")?;
    let roster_epoch_at = r.last_content();
    let domain = r.d("domain")?;
    let domain_at = r.last_content();
    let log = r.d("log")?;
    let log_at = r.last_content();
    let kind = r.u("kind")?;
    let kind_at = r.last_content();
    if !(1..=4).contains(&kind) {
        return Err(invalid(&r, "kind"));
    }
    let size = r.u("size")?;
    let root_at = r.pos().saturating_add(4);
    let native_root = r.id("nativeRoot")?;
    let cut_size = r.u("cutSize")?;
    let cut_root = r.id("cutRoot")?;
    let native_head_payload = r.id("nativeHeadPayload")?;
    let origin = r.b("origin")?;
    if origin.is_empty() {
        return Err(invalid(&r, "origin"));
    }
    let origin = origin.to_vec();
    let publication_position = r.u("publicationPosition")?;
    let note_body_digest = r.digest("noteBodyDigest")?.to_vec();
    r.finish()?;
    Ok(UnpinnedStrictWitness {
        statement: StrictWitnessV1 {
            header,
            operator,
            roster_epoch,
            domain,
            log,
            kind,
            size,
            native_root,
            cut_size,
            cut_root,
            native_head_payload,
            origin,
            publication_position,
            note_body_digest,
        },
        offsets: StrictWitnessOffsets {
            key_id: key_id_at,
            operator: operator_at,
            roster_epoch: roster_epoch_at,
            domain: domain_at,
            log: log_at,
            kind: kind_at,
            native_root: root_at,
        },
    })
}

/// Validates a structurally decoded statement against the pinned roster and head.
#[doc(hidden)]
pub fn validate_unpinned(
    decoded: &UnpinnedStrictWitness,
    pin: &WitnessPin<'_>,
) -> Result<(), WireError> {
    let statement = &decoded.statement;
    let offsets = decoded.offsets;
    let strict_key = pin
        .operators
        .iter()
        .find(|(id, _)| *id == statement.operator)
        .map(|(_, key)| key)
        .ok_or_else(|| scope_at("operator", offsets.operator))?;
    if statement.header.key_ids.first() != Some(strict_key) {
        return Err(scope_at("sh.keyId", offsets.key_id));
    }
    if statement.roster_epoch != pin.roster_epoch {
        return Err(scope_at("rosterEpoch", offsets.roster_epoch));
    }
    if statement.domain != pin.domain {
        return Err(scope_at("domain", offsets.domain));
    }
    if statement.log != pin.log {
        return Err(scope_at("log", offsets.log));
    }
    if statement.kind != pin.kind {
        return Err(scope_at("kind", offsets.kind));
    }
    if statement.native_root.0 != pin.native_hash {
        return Err(scope_at("nativeRoot", offsets.native_root));
    }
    Ok(())
}

/// Decodes a statement against the pinned roster and head.
pub fn decode(
    bytes: &[u8],
    enabled: &ProfileSet,
    pin: &WitnessPin<'_>,
) -> Result<StrictWitnessV1, WireError> {
    let decoded = decode_unpinned(bytes, enabled)?;
    validate_unpinned(&decoded, pin)?;
    Ok(decoded.statement)
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C11: strict-witness/v1 strict grammar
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

    const OPS: [([u8; 16], [u8; 48]); 2] = [([0x0a; 16], [0x01; 48]), ([0x0b; 16], [0x02; 48])];

    fn pin() -> WitnessPin<'static> {
        WitnessPin {
            domain: [0xd0; 16],
            log: [0x10; 16],
            kind: 1,
            native_hash: b"sha384",
            roster_epoch: 3,
            operators: &OPS,
        }
    }

    fn stmt() -> Rec {
        Rec(vec![
            ("tag", TAG.to_vec()),
            ("SH", e::sh_strict(0x01)),
            ("operator", e::d(0x0a)),
            ("rosterEpoch", e::u(3)),
            ("domain", e::d(0xd0)),
            ("log", e::d(0x10)),
            ("kind", e::u(1)),
            ("size", e::u(100)),
            ("nativeRoot", e::id384(0x30)),
            ("cutSize", e::u(40)),
            ("cutRoot", e::id384(0x31)),
            ("nativeHeadPayload", e::id384(0x32)),
            ("origin", e::b(b"example.org/pub")),
            ("publicationPosition", e::u(9)),
            ("noteBodyDigest", e::b(&[0x40; 48])),
        ])
    }

    fn err(rec: &Rec) -> (WireErrorKind, usize) {
        let e = decode(&rec.bytes(), &ProfileSet::all(), &pin()).expect_err("must refuse");
        (e.kind, e.offset)
    }

    const SCOPE: WireErrorKind = WireErrorKind::ScopeMismatch;
    const INV: WireErrorKind = WireErrorKind::InvalidValue;

    #[test]
    fn positive_decodes_every_field() {
        let w = decode(&stmt().bytes(), &ProfileSet::all(), &pin()).expect("valid");
        assert_eq!(w.header.key_ids, vec![[0x01; 48]]);
        assert_eq!(w.operator, [0x0a; 16]);
        assert_eq!(w.roster_epoch, 3);
        assert_eq!(w.size, 100);
        assert_eq!(w.native_head_payload, (b"sha384".to_vec(), vec![0x32; 48]));
        assert_eq!(w.publication_position, 9);
        // The second operator with its own key.
        let other = stmt()
            .with("SH", e::sh_strict(0x02))
            .with("operator", e::d(0x0b));
        assert!(decode(&other.bytes(), &ProfileSet::all(), &pin()).is_ok());
        assert_eq!(TAG.len(), 24);
    }

    #[test]
    fn composite_header_is_never_a_strict_witness() {
        let r = stmt().with("SH", e::sh_composite(0x01));
        assert_eq!(err(&r), (SCOPE, r.b_at("SH")));
    }

    #[test]
    fn inactive_strict_profile_is_not_enabled() {
        let r = stmt();
        let e = decode(&r.bytes(), &ProfileSet::singleton(Profile::Default), &pin())
            .expect_err("inactive");
        assert_eq!(
            (e.kind, e.offset),
            (WireErrorKind::NotEnabled, r.b_at("SH"))
        );
    }

    #[test]
    fn operator_binding_is_independent() {
        let r = stmt();
        assert_eq!(
            err(&r.with("operator", e::d(0x0c))),
            (SCOPE, r.b_at("operator"))
        );
        // Operator B with operator A's key.
        let key_at = r.off("SH") + e::sh_strict(0).len() - 48;
        assert_eq!(err(&r.with("operator", e::d(0x0b))), (SCOPE, key_at));
        assert_eq!(err(&r.with("SH", e::sh_strict(0x09))), (SCOPE, key_at));
    }

    #[test]
    fn single_field_negatives() {
        let r = stmt();
        let cases: Vec<(&str, Vec<u8>, WireErrorKind, usize)> = vec![
            ("rosterEpoch", e::u(2), SCOPE, r.u_at("rosterEpoch")),
            ("domain", e::d(0xd1), SCOPE, r.b_at("domain")),
            ("log", e::d(0x11), SCOPE, r.b_at("log")),
            ("kind", e::u(0), INV, r.u_at("kind")),
            ("kind", e::u(5), INV, r.u_at("kind")),
            ("kind", e::u(2), SCOPE, r.u_at("kind")),
            ("origin", e::b(b""), INV, r.b_at("origin")),
            (
                "noteBodyDigest",
                e::b(&[1; 32]),
                INV,
                r.b_at("noteBodyDigest"),
            ),
            (
                "operator",
                e::b(&[0; 17]),
                WireErrorKind::Malformed,
                r.off("operator"),
            ),
        ];
        for (field, value, kind, at) in cases {
            assert_eq!(err(&r.with(field, value)), (kind, at), "field {field}");
        }
        let mut wide = e::b(b"sha512");
        wide.extend(e::b(&[0; 64]));
        assert_eq!(
            err(&r.with("nativeRoot", wide)),
            (SCOPE, r.b_at("nativeRoot"))
        );
        let mut bad = e::b(b"sha1");
        bad.extend(e::b(&[0; 20]));
        assert_eq!(
            err(&r.with("nativeHeadPayload", bad)),
            (INV, r.b_at("nativeHeadPayload"))
        );
    }

    #[test]
    fn truncation_trailing_and_tag() {
        let bytes = stmt().bytes();
        for len in 0..bytes.len() {
            let e = decode(&bytes[..len], &ProfileSet::all(), &pin()).expect_err("truncated");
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
        let e = decode(&extra, &ProfileSet::all(), &pin()).expect_err("trailing");
        assert_eq!(
            (e.kind, e.offset),
            (WireErrorKind::TrailingBytes, bytes.len())
        );
        let r = stmt().with("tag", b"pqvcs/strict-witness/v2\0".to_vec());
        assert_eq!(err(&r), (WireErrorKind::UnknownRecord, 0));
    }
}

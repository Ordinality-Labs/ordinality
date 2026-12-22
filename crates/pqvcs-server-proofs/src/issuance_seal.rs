//! Issuance seal binding (task 1.64): the type 10 `IssuanceSealed` event, the
//! receipt envelope it carries and the land receipt, checked against the land
//! event they seal.
//!
//! Wire grammar lives elsewhere: the event in [`pqvcs_server_identity::authority_event`]
//! (`U(landSeq) || B(receiptEnvelope)`), the envelope in
//! [`pqvcs_server_ops::envelope_v2`] and the receipt in [`pqvcs_server_ops::land_receipt`]. This
//! module joins them (design "Sealed groups"):
//!
//! - the land event is a `RepoAccepted` (type 2); an artifact has no seal;
//! - the seal is present and sits at `landSeq + 1`, in the same domain;
//! - the receipt envelope decodes, and [`envelope_v2::check_receipt`] holds
//!   against the land envelope: index, `prev = hash(land)`, seq, scope, empty
//!   merge slot and the same evidence, policy and time references;
//! - the signed receipt names the same land (`land_receipt::check_land`) and
//!   the exact journal prefix: size `a + 1` and the caller-computed prefix
//!   root through the land, which excludes the receipt and the seal;
//! - the envelope commits to the receipt payload (`entryID`) and to the exact
//!   signature (`signatureHash`), both hashed by the caller.
//!
//! A missing seal and a seal at another position are both `NonAdjacentSeal`.
//! The check borrows every input and returns the decoded receipt envelope, so
//! a refusal cannot change a payload ID or any stored state. The core has no
//! hash function: every hash is supplied by the caller.

use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};
use pqvcs_server_identity::authority_event::{
    AuthorityEvent, Body, EventType, TYPE_DECISIVE_OFFSET,
};
use pqvcs_server_ops::envelope_v2::{self, EnvelopeV2, NativeHash};
use pqvcs_server_ops::land_receipt::{self, LandReceiptV1};

/// Offset of the first content byte of `domain` in every authority event.
const DOMAIN_CONTENT_OFFSET: usize = 37;
/// Offset of the `N` prefix of `prevHeaderHash`.
const PREV_PREFIX_OFFSET: usize = 61;

/// Everything the seal check compares. All hashes are caller-computed.
#[derive(Debug, Clone, Copy)]
pub struct SealCheck<'a> {
    /// The land event at journal position `a`.
    pub land_event: &'a AuthorityEvent,
    /// The land's envelope.
    pub land_envelope: &'a EnvelopeV2,
    /// Hash of the encoded land envelope.
    pub land_hash: &'a [u8],
    /// The event found at `a + 1`, or `None` when the journal ends at the land.
    pub seal: Option<&'a AuthorityEvent>,
    /// The decoded signed receipt payload.
    pub receipt: &'a LandReceiptV1,
    /// Native hash of the log.
    pub native: NativeHash,
    /// H(receipt payload): must equal the receipt envelope's `entryID`.
    pub receipt_payload_hash: &'a [u8],
    /// H(exact receipt signature bytes): must equal `signatureHash`.
    pub receipt_signature_hash: &'a [u8],
    /// Journal prefix root through the land: must equal the receipt's `root`.
    pub prefix_root: &'a [u8],
}

fn at(kind: WireErrorKind, field: &'static str, offset: usize) -> WireError {
    Reader::err_at(kind, field, offset)
}

/// Checks the seal and returns the decoded receipt envelope.
pub fn check_seal(c: &SealCheck<'_>) -> Result<EnvelopeV2, WireError> {
    let land = c.land_event;
    if land.event_type != EventType::RepoAccepted {
        return Err(at(
            WireErrorKind::InvalidValue,
            "land",
            TYPE_DECISIVE_OFFSET,
        ));
    }
    let Some(seal) = c.seal else {
        return Err(at(WireErrorKind::NonAdjacentSeal, "seal", 0));
    };
    let Body::IssuanceSealed {
        land_seq,
        receipt_envelope,
    } = &seal.body
    else {
        return Err(at(
            WireErrorKind::NonAdjacentSeal,
            "seal",
            TYPE_DECISIVE_OFFSET,
        ));
    };
    let prefix_len = seal.prev_header_hash.len();
    let land_seq_at = PREV_PREFIX_OFFSET
        .saturating_add(4)
        .saturating_add(prefix_len)
        .saturating_add(7);
    if seal.domain != land.domain {
        return Err(at(
            WireErrorKind::ScopeMismatch,
            "domain",
            DOMAIN_CONTENT_OFFSET,
        ));
    }
    if land.seq.checked_add(1) != Some(seal.seq) || *land_seq != land.seq {
        return Err(at(WireErrorKind::NonAdjacentSeal, "landSeq", land_seq_at));
    }
    // The envelope bytes start after the landSeq `U` and the `N` prefix.
    let envelope_at = land_seq_at.saturating_add(1).saturating_add(4);
    let envelope = envelope_v2::decode(receipt_envelope, c.native).map_err(|mut e| {
        e.offset = e.offset.saturating_add(envelope_at);
        e
    })?;
    if c.land_envelope.seq != land.seq || c.land_envelope.domain != land.domain {
        return Err(at(WireErrorKind::ScopeMismatch, "landEnvelope", 0));
    }
    envelope_v2::check_receipt(c.land_envelope, &envelope, c.land_hash)?;
    land_receipt::check_land(c.receipt, c.land_envelope, c.land_hash)?;
    if c.receipt.prefix_size != seal.seq || c.receipt.prefix_root.1 != c.prefix_root {
        return Err(at(WireErrorKind::ScopeMismatch, "root", 0));
    }
    if envelope.entry_id != c.receipt_payload_hash {
        return Err(at(WireErrorKind::ScopeMismatch, "entryID", 0));
    }
    if envelope.signature_hash.is_empty() || envelope.signature_hash != c.receipt_signature_hash {
        return Err(at(WireErrorKind::ScopeMismatch, "signatureHash", 0));
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-08/AT-13: issuance seal binds the adjacent receipt
    use super::*;
    use pqvcs_server_foundation::config::ProfileSet;
    use pqvcs_server_foundation::wire::SignedHeader;
    use pqvcs_server_identity::authority_event::{self, TAG as EVENT_TAG};
    use pqvcs_wire_test_support::wire as e;

    const LAND_HASH: [u8; 48] = [0x22; 48];
    const PAYLOAD_HASH: [u8; 48] = [0x50; 48];
    const SIG_HASH: [u8; 48] = [0x51; 48];
    const ROOT: [u8; 48] = [0x23; 48];

    fn land_envelope() -> EnvelopeV2 {
        EnvelopeV2 {
            index: 6,
            prev_entry_hash: vec![0; 48],
            entry_id: vec![0x20; 48],
            signature_hash: vec![0x40; 48],
            server_time_ms: 1_000,
            identity_position: 1,
            domain: [0xd0; 16],
            journal: [0x10; 16],
            seq: 41,
            repo: [0xa0; 16],
            merge_record: Vec::new(),
            evidence_ref: vec![1; 48],
            policy_ref: vec![2; 48],
            time_ref: vec![3; 48],
            identity_size: 2,
            identity_root: vec![4; 48],
        }
    }

    fn receipt_envelope_bytes(sig: &[u8; 48], seq: u64) -> Vec<u8> {
        let mut v = envelope_v2::TAG.to_vec();
        v.extend(e::u(7));
        v.extend(e::b(&LAND_HASH));
        v.extend(e::b(&PAYLOAD_HASH));
        v.extend(e::b(sig));
        v.extend(e::u(1_000));
        v.extend(e::u(1));
        v.extend(e::b(b""));
        v.extend(e::d(0xd0));
        v.extend(e::d(0x10));
        v.extend(e::u(seq));
        v.extend(e::d(0xa0));
        v.extend(e::b(b""));
        v.extend(e::b(&[1; 48]));
        v.extend(e::b(&[2; 48]));
        v.extend(e::b(&[3; 48]));
        v.extend(e::u(2));
        v.extend(e::b(&[4; 48]));
        v
    }

    fn event_bytes(ty: u64, seq: u64, land_seq: u64, envelope: &[u8]) -> Vec<u8> {
        let mut v = EVENT_TAG.to_vec();
        v.extend(e::u(ty));
        v.extend(e::d(0xd0));
        v.extend(e::u(seq));
        v.extend(e::b(&[0x30; 48]));
        v.extend(e::u(land_seq));
        v.extend(e::b(envelope));
        v
    }

    fn seal_event(seq: u64, land_seq: u64) -> AuthorityEvent {
        let bytes = event_bytes(10, seq, land_seq, &receipt_envelope_bytes(&SIG_HASH, 42));
        authority_event::decode(&bytes, &ProfileSet::all()).expect("seal decodes")
    }

    fn land_event(ty: EventType, seq: u64) -> AuthorityEvent {
        // Only type, domain and seq are read; the body is a placeholder.
        AuthorityEvent {
            event_type: ty,
            domain: [0xd0; 16],
            seq,
            prev_header_hash: vec![0x30; 48],
            body: Body::RepoBound {
                journal: [0x10; 16],
                binding_payload: Vec::new(),
                auth_digest: [0; 48],
            },
        }
    }

    fn receipt() -> LandReceiptV1 {
        LandReceiptV1 {
            header: SignedHeader {
                profile: pqvcs_server_foundation::config::Profile::Strict,
                algorithm: b"ML-DSA-87".to_vec(),
                key_ids: vec![[1; 48]],
            },
            domain: [0xd0; 16],
            repo: [0xa0; 16],
            journal_log: [0x10; 16],
            repo_log: [0x11; 16],
            seq: 41,
            index: 6,
            entry: (b"sha384".to_vec(), vec![0x20; 48]),
            tree: (b"sha384".to_vec(), vec![0x21; 48]),
            envelope: (b"sha384".to_vec(), LAND_HASH.to_vec()),
            prefix_size: 42,
            prefix_root: (b"sha384".to_vec(), ROOT.to_vec()),
            cert: [0x30; 48],
            epoch: 3,
            commit_ms: 1_000,
            max_delay_ms: 500,
            tier: 1,
            state: 1,
        }
    }

    struct Fixture {
        land: AuthorityEvent,
        env: EnvelopeV2,
        seal: Option<AuthorityEvent>,
        receipt: LandReceiptV1,
        payload: Vec<u8>,
        sig: Vec<u8>,
        root: Vec<u8>,
    }

    fn fixture() -> Fixture {
        Fixture {
            land: land_event(EventType::RepoAccepted, 41),
            env: land_envelope(),
            seal: Some(seal_event(42, 41)),
            receipt: receipt(),
            payload: PAYLOAD_HASH.to_vec(),
            sig: SIG_HASH.to_vec(),
            root: ROOT.to_vec(),
        }
    }

    fn run(f: &Fixture) -> Result<EnvelopeV2, WireError> {
        check_seal(&SealCheck {
            land_event: &f.land,
            land_envelope: &f.env,
            land_hash: &LAND_HASH,
            seal: f.seal.as_ref(),
            receipt: &f.receipt,
            native: NativeHash::Sha384,
            receipt_payload_hash: &f.payload,
            receipt_signature_hash: &f.sig,
            prefix_root: &f.root,
        })
    }

    fn refused(f: &Fixture) -> (WireErrorKind, usize) {
        let e = run(f).expect_err("must refuse");
        (e.kind, e.offset)
    }

    #[test]
    fn adjacent_seal_binds_and_returns_the_receipt_envelope() {
        let f = fixture();
        let env = run(&f).expect("valid");
        assert_eq!((env.index, env.seq), (7, 42));
        assert_eq!(env.entry_id, PAYLOAD_HASH.to_vec());
        // Landing offsets used below: landSeq decisive byte.
        assert_eq!(61 + 4 + 48 + 7, 120);
    }

    #[test]
    fn missing_seal_and_wrong_position_are_non_adjacent() {
        let mut f = fixture();
        f.seal = None;
        assert_eq!(refused(&f), (WireErrorKind::NonAdjacentSeal, 0));
        // Seal at land+2: the event decoder allows landSeq = seq-1, so the
        // check refuses at the landSeq byte.
        f.seal = Some(seal_event(43, 42));
        assert_eq!(refused(&f), (WireErrorKind::NonAdjacentSeal, 120));
        // A seal that sits below the land.
        f.seal = Some(seal_event(41, 40));
        assert_eq!(refused(&f), (WireErrorKind::NonAdjacentSeal, 120));
        // Another event type where the seal should be.
        let mut g = fixture();
        g.seal = Some(land_event(EventType::RepoAccepted, 42));
        assert_eq!(refused(&g), (WireErrorKind::NonAdjacentSeal, 32));
    }

    #[test]
    fn only_a_land_has_a_seal() {
        let mut f = fixture();
        f.land = land_event(EventType::ArtifactAccepted, 41);
        assert_eq!(refused(&f), (WireErrorKind::InvalidValue, 32));
    }

    #[test]
    fn scope_mutants_are_refused() {
        let mut f = fixture();
        f.root = vec![0x99; 48];
        assert_eq!(refused(&f).0, WireErrorKind::ScopeMismatch);
        let mut f = fixture();
        f.payload = vec![0x98; 48];
        assert_eq!(refused(&f).0, WireErrorKind::ScopeMismatch);
        let mut f = fixture();
        f.sig = vec![0x97; 48];
        assert_eq!(refused(&f).0, WireErrorKind::ScopeMismatch);
        let mut f = fixture();
        f.receipt.prefix_size = 43;
        assert_eq!(refused(&f).0, WireErrorKind::ScopeMismatch);
        let mut f = fixture();
        f.receipt.entry.1 = vec![0x01; 48];
        assert_eq!(refused(&f).0, WireErrorKind::ScopeMismatch);
        let mut f = fixture();
        f.env.repo = [0xa1; 16];
        f.receipt.repo = [0xa1; 16];
        assert_eq!(refused(&f).0, WireErrorKind::ScopeMismatch);
        let mut f = fixture();
        let mut other = seal_event(42, 41);
        other.domain = [0xd1; 16];
        f.seal = Some(other);
        assert_eq!(refused(&f), (WireErrorKind::ScopeMismatch, 37));
    }

    #[test]
    fn receipt_envelope_errors_report_seal_event_offsets() {
        // A receipt envelope for the wrong seq is refused by check_receipt.
        let bytes = event_bytes(10, 42, 41, &receipt_envelope_bytes(&SIG_HASH, 99));
        let mut f = fixture();
        f.seal = Some(authority_event::decode(&bytes, &ProfileSet::all()).expect("decodes"));
        assert_eq!(refused(&f).0, WireErrorKind::MonotonicityViolation);
        // A broken envelope tag is UnknownRecord at the envelope's first byte
        // inside the seal event: landSeq byte + 1 + the N prefix.
        let mut broken = receipt_envelope_bytes(&SIG_HASH, 42);
        broken[0] ^= 0xff;
        let bytes = event_bytes(10, 42, 41, &broken);
        f.seal = Some(authority_event::decode(&bytes, &ProfileSet::all()).expect("decodes"));
        assert_eq!(refused(&f), (WireErrorKind::UnknownRecord, 125));
    }

    #[test]
    fn an_unsigned_receipt_envelope_is_refused() {
        let mut env = receipt_envelope_bytes(&SIG_HASH, 42);
        // Replace the signature hash with an empty B: shrinks by 48 bytes.
        let at = envelope_v2::TAG.len() + 8 + 4 + 48 + 4 + 48;
        env.splice(at..at + 4 + 48, e::b(b""));
        let bytes = event_bytes(10, 42, 41, &env);
        let mut f = fixture();
        f.seal = Some(authority_event::decode(&bytes, &ProfileSet::all()).expect("decodes"));
        f.sig = Vec::new();
        assert_eq!(refused(&f).0, WireErrorKind::ScopeMismatch);
    }

    #[test]
    fn refusal_leaves_inputs_unchanged() {
        let mut f = fixture();
        f.root = vec![0x99; 48];
        let (land, env, receipt) = (f.land.clone(), f.env.clone(), f.receipt.clone());
        let seal = f.seal.clone();
        assert!(run(&f).is_err());
        assert_eq!(
            (f.land, f.env, f.receipt, f.seal),
            (land, env, receipt, seal)
        );
    }
}

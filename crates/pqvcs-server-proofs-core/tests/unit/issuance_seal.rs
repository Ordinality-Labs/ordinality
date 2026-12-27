use pqvcs_server_foundation::wire::{WireError, WireErrorKind};
use pqvcs_server_identity::authority_event::{AuthorityEvent, Body, EventType};
use pqvcs_server_ops_core::envelope_v2::{self, EnvelopeV2, NativeHash};
use pqvcs_server_ops_core::land_receipt::LandReceiptV1;

// Feature: m4-server-core, Property AT-08/AT-13: issuance seal binds the adjacent receipt
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::SignedHeader;
use pqvcs_server_identity::authority_event::{self, TAG as EVENT_TAG};
use pqvcs_server_proofs_core::issuance_seal::{check_seal, SealCheck};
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

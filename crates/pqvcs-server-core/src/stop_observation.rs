//! Independent stop observation (task 4.26).
//!
//! This is the monitor-side producer complementary to the verifier in
//! `intake_fence`. It keeps one append-only RFC 9162 intake tree per account,
//! persists the exact stop payload/packages and leaf before producing any
//! signed ticket, signs the ticket with the injected monitor key, and retains
//! the exact signed ticket. It also signs nonce-current exact-cut responses
//! using the unchanged current account tree.
//!
//! The monitor never treats its ticket as a server `Received`, never issues a
//! receipt for empty stop-proof material, and never evicts a paid ticket to
//! make room. Bounded retention is therefore a refusal before mutation, not
//! eviction. Restart recovery compares the durable monitor pin with the
//! caller's pin before trusting retained objects; a scope difference is
//! [`StopObservationError::ScopeMismatch`].
//!
//! Cryptography, clocks and authority validation remain outside this sans-I/O
//! core. Internal preimage/state records are private monitor journal objects;
//! exported tickets and intake responses use exactly the wire forms decoded by
//! `intake_fence`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::config::{Profile, ProfileSet};
use crate::error::StorageFailure;
use crate::identity_replay::{KeyIdDerivation, NativeDigest};
use crate::intake_fence::{IntakeLeaf, IntakeResponse, MonitorTicket, Signed};
use crate::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, SignedHeader, TypedId, MAX_RECORD_BYTES,
};
use crate::signer_roster::Roster;
use crate::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};

/// Largest stop payload admitted by this monitor (1 MiB).
pub const MAX_OBSERVED_STOP_PAYLOAD_BYTES: usize = 1_048_576;
/// Largest signed ticket object retained by this monitor (1 MiB).
pub const MAX_OBSERVED_TICKET_BYTES: usize = 1_048_576;
/// Default maximum outstanding tickets for one account tree.
pub const DEFAULT_MAX_OUTSTANDING_PER_ACCOUNT: usize = 64;
/// Default maximum outstanding tickets across the domain.
pub const DEFAULT_MAX_OUTSTANDING_PER_DOMAIN: usize = 1_024;
/// Maximum live nonce entries retained before a fresh response is refused.
pub const MAX_LIVE_NONCES: usize = 16;
/// Maximum number of signed stop packages retained with one payload.
pub const MAX_OBSERVED_STOP_PACKAGES: usize = 64;

const STATE_TAG: &[u8] = b"pqvcs/stop-observation/state/v1\0";
const PREIMAGE_TAG: &[u8] = b"pqvcs/stop-observation/preimage/v1\0";
const MAX_STATE_BYTES: usize = MAX_RECORD_BYTES;
const MAX_PREIMAGE_BYTES: usize = MAX_RECORD_BYTES;

fn inc_u64(v: u64) -> Result<u64, StopObservationError> {
    v.checked_add(1)
        .ok_or(StopObservationError::Malformed { offset: 0 })
}

fn write_d(out: &mut Vec<u8>, value: &[u8; 16]) -> Result<(), RecordError> {
    put_b(out, value)
}

fn write_k(out: &mut Vec<u8>, value: &[u8; 48]) -> Result<(), RecordError> {
    put_b(out, value)
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

fn child(dir: &StoragePath, name: &str) -> Result<StoragePath, StopObservationError> {
    let mut bytes = dir.as_bytes();
    if !bytes.is_empty() {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(name.as_bytes());
    StoragePath::parse(&bytes).map_err(|_| StopObservationError::Malformed { offset: 0 })
}

/// Injected monitor signing boundary.
pub trait StopObservationSigner {
    /// Signs `payload` using `algorithm`, or returns an opaque signer failure.
    fn sign_payload(
        &mut self,
        algorithm: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, StopObservationSignFailure>;
}

impl<F> StopObservationSigner for F
where
    F: FnMut(&[u8], &[u8]) -> Result<Vec<u8>, StopObservationSignFailure>,
{
    fn sign_payload(
        &mut self,
        algorithm: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, StopObservationSignFailure> {
        self(algorithm, payload)
    }
}

/// Opaque signing-backend failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopObservationSignFailure;

impl fmt::Display for StopObservationSignFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("monitor signer failed")
    }
}

impl std::error::Error for StopObservationSignFailure {}

/// Injected verifier used when retained monitor signatures are reopened.
pub trait StopObservationVerifier {
    /// Whether `signature` is valid for `payload` under `algorithm`.
    fn verify_signature(&self, algorithm: &[u8], payload: &[u8], signature: &[u8]) -> bool;
}

impl<F> StopObservationVerifier for F
where
    F: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    fn verify_signature(&self, algorithm: &[u8], payload: &[u8], signature: &[u8]) -> bool {
        self(algorithm, payload, signature)
    }
}

/// Exact monitor pin persisted in the state object and compared at restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopObservationPin {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Monitor/witness operator.
    pub operator: [u8; 16],
    /// Roster epoch in which this operator signs.
    pub roster_epoch: u64,
    /// SHA-384 roster pin digest supplied by enrollment/bootstrap.
    pub roster_digest: [u8; 48],
    /// Native hash used for leaf IDs and intake roots.
    pub native_hash: HashAlg,
    /// Signed header naming profile, algorithm and monitor Key_IDs.
    pub header: SignedHeader,
}

impl StopObservationPin {
    /// Validates roster membership, active profiles and exact monitor Key_IDs.
    pub fn validate_roster<K: KeyIdDerivation + ?Sized>(
        &self,
        roster: &Roster,
        active: &ProfileSet,
        keys: &K,
    ) -> Result<(), StopObservationError> {
        let mut header_bytes = Vec::new();
        self.header.encode(&mut header_bytes)?;
        let mut header_reader = Reader::new(&header_bytes);
        header_reader.signed_header()?;
        header_reader.finish()?;
        self.header
            .admit(active)
            .map_err(|e| StopObservationError::ScopeMismatch {
                field: "profile",
                offset: e.offset,
            })?;
        if roster.epoch != self.roster_epoch {
            return Err(StopObservationError::ScopeMismatch {
                field: "rosterEpoch",
                offset: 0,
            });
        }
        let Some(operator) = roster.operators.iter().find(|op| op.id == self.operator) else {
            return Err(StopObservationError::ScopeMismatch {
                field: "operator",
                offset: 0,
            });
        };
        let (profile, components) = typed_key_components(&operator.monitor_pk)
            .ok_or(StopObservationError::Malformed { offset: 0 })?;
        if profile != self.header.profile || components.len() != self.header.key_ids.len() {
            return Err(StopObservationError::ScopeMismatch {
                field: "monitorKey",
                offset: 0,
            });
        }
        for ((algorithm, public), want) in components.iter().zip(&self.header.key_ids) {
            let got = keys
                .key_id(algorithm, public)
                .ok_or(StopObservationError::Malformed { offset: 0 })?;
            if got != *want {
                return Err(StopObservationError::ScopeMismatch {
                    field: "monitorKey",
                    offset: 0,
                });
            }
        }
        Ok(())
    }
}
type KeyComponents<'a> = Vec<(&'static [u8], &'a [u8])>;

fn typed_key_components(typed: &[u8]) -> Option<(Profile, KeyComponents<'_>)> {
    let mut r = Reader::new(typed);
    let algorithm = r.b().ok()?;
    let public = r.b().ok()?;
    r.finish().ok()?;
    if algorithm.bytes == b"ML-DSA-87" && public.bytes.len() == 2_592 {
        return Some((
            Profile::Strict,
            vec![(b"ML-DSA-87".as_slice(), public.bytes)],
        ));
    }
    if (algorithm.bytes == b"id-MLDSA87-ECDSA-P384-SHA512"
        || algorithm.bytes == b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512")
        && public.bytes.len() == 2_689
    {
        let (pq, traditional) = public.bytes.split_at_checked(2_592)?;
        return Some((
            Profile::Default,
            vec![
                (b"ML-DSA-87".as_slice(), pq),
                (b"ECDSA-P384".as_slice(), traditional),
            ],
        ));
    }
    None
}

/// Portable outstanding-ticket and object-size limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopObservationLimits {
    /// Outstanding tickets retained for one account.
    pub max_outstanding_per_account: usize,
    /// Outstanding tickets retained across the domain.
    pub max_outstanding_per_domain: usize,
    /// Maximum admitted stop-payload bytes.
    pub max_stop_payload_bytes: usize,
}

impl Default for StopObservationLimits {
    fn default() -> Self {
        Self {
            max_outstanding_per_account: DEFAULT_MAX_OUTSTANDING_PER_ACCOUNT,
            max_outstanding_per_domain: DEFAULT_MAX_OUTSTANDING_PER_DOMAIN,
            max_stop_payload_bytes: MAX_OBSERVED_STOP_PAYLOAD_BYTES,
        }
    }
}

impl StopObservationLimits {
    /// Validates configured limits against the portable hard ceilings.
    pub fn validate(&self) -> Result<(), StopObservationError> {
        if self.max_outstanding_per_account == 0
            || self.max_outstanding_per_account > DEFAULT_MAX_OUTSTANDING_PER_ACCOUNT
            || self.max_outstanding_per_domain == 0
            || self.max_outstanding_per_domain > DEFAULT_MAX_OUTSTANDING_PER_DOMAIN
            || self.max_stop_payload_bytes == 0
            || self.max_stop_payload_bytes > MAX_OBSERVED_STOP_PAYLOAD_BYTES
        {
            Err(StopObservationError::Malformed { offset: 0 })
        } else {
            Ok(())
        }
    }
}

/// Storage locations used by one monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopObservationPaths {
    state: StoragePath,
    preimages: StoragePath,
    tickets: StoragePath,
    responses: StoragePath,
}

impl StopObservationPaths {
    /// Constructs paths. All object directories must be distinct and non-root.
    pub fn new(
        state: StoragePath,
        preimages: StoragePath,
        tickets: StoragePath,
        responses: StoragePath,
    ) -> Result<Self, StopObservationError> {
        if preimages.is_root()
            || tickets.is_root()
            || responses.is_root()
            || preimages == tickets
            || preimages == responses
            || tickets == responses
            || state == preimages
            || state == tickets
            || state == responses
        {
            return Err(StopObservationError::Malformed { offset: 0 });
        }
        Ok(Self {
            state,
            preimages,
            tickets,
            responses,
        })
    }

    /// State object path.
    pub fn state(&self) -> &StoragePath {
        &self.state
    }

    fn preimage(
        &self,
        account: &[u8; 16],
        serial: u64,
    ) -> Result<StoragePath, StopObservationError> {
        child(
            &child(&self.preimages, &hex_bytes(account))?,
            &format!("{serial:020}.preimage"),
        )
    }

    fn ticket(&self, account: &[u8; 16], serial: u64) -> Result<StoragePath, StopObservationError> {
        child(
            &child(&self.tickets, &hex_bytes(account))?,
            &format!("{serial:020}.ticket"),
        )
    }

    #[allow(dead_code)]
    fn response(
        &self,
        account: &[u8; 16],
        nonce: &[u8; 16],
        expires_ms: u64,
    ) -> Result<StoragePath, StopObservationError> {
        child(
            &child(&self.responses, &hex_bytes(account))?,
            &format!("{}-{expires_ms:020}.response", hex_bytes(nonce)),
        )
    }
}

/// Exact authenticated stop facts submitted for independent observation.
///
/// The caller has already validated authorization and signatures. This module
/// still refuses empty or oversized proof material before writing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedStopInput {
    /// Account owning the stopped lineage.
    pub account: [u8; 16],
    /// Stopped lineage.
    pub lineage: [u8; 16],
    /// Exact stop payload bytes.
    pub stop_payload: Vec<u8>,
    /// Exact package byte strings in validation order.
    pub packages: Vec<Vec<u8>>,
    /// Issuing journal head object ID.
    pub issue_j_head: TypedId,
    /// Governing policy object ID.
    pub policy: TypedId,
}

/// Exact-cut facts and one-use nonce for a monitor response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactCutRequest {
    /// Account whose intake tree is observed.
    pub account: [u8; 16],
    /// Stopped lineage named by the write challenge.
    pub lineage: [u8; 16],
    /// One-use nonce.
    pub nonce: [u8; 16],
    /// Exact 32-byte note digest.
    pub note_digest32: [u8; 32],
    /// Exact issuing journal head.
    pub j_head: TypedId,
    /// Exact issuing journal cut size.
    pub cut_size: u64,
    /// Exact issuing journal cut root.
    pub cut_root: TypedId,
    /// Exact governing policy.
    pub policy: TypedId,
    /// Observation interval lower bound.
    pub lo_ms: u64,
    /// Observation interval upper bound.
    pub hi_ms: u64,
    /// Nonce expiry in milliseconds.
    pub expires_ms: u64,
}

/// Ticket production result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopTicketReceipt {
    /// Decoded signed ticket.
    pub ticket: Signed<MonitorTicket>,
    /// Exact retained `S(ticket)` bytes.
    pub signed_bytes: Vec<u8>,
    /// True when this is an exact retry of an already retained ticket.
    pub replayed: bool,
}

/// Exact-cut response production result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeResponseReceipt {
    /// Decoded signed response.
    pub response: Signed<IntakeResponse>,
    /// Exact retained `S(response)` bytes.
    pub signed_bytes: Vec<u8>,
    /// True when this is an exact retry of a live retained response.
    pub replayed: bool,
}

/// Independent stop-observation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopObservationError {
    /// A durable pin or caller pin is outside the monitor scope.
    ScopeMismatch {
        /// Mismatched field.
        field: &'static str,
        /// Decisive byte offset where known.
        offset: usize,
    },
    /// Input or retained bytes are malformed.
    Malformed {
        /// Decisive byte offset where known.
        offset: usize,
    },
    /// Required durable evidence is absent or incomplete.
    Incomplete {
        /// Logical position, usually an intake serial.
        position: u64,
    },
    /// A retained object conflicts with the exact preimage or scope.
    Conflict {
        /// Logical position, usually an intake serial.
        position: u64,
    },
    /// Resource-refusal before mutation; semantically `NotReceived`.
    NotReceived {
        /// Logical position, usually an intake serial.
        position: u64,
    },
    /// Bounded outstanding-ticket retention is full; no ticket was evicted.
    RetentionExhausted {
        /// Account-level or domain-level retained outstanding count.
        count: usize,
    },
    /// The nonce is already live, expired, or otherwise cannot be used now.
    NonceNotCurrent {
        /// Logical retry/response position.
        position: u64,
    },
    /// Monitor signing backend failed.
    SignerUnavailable,
    /// Storage failed.
    Storage(StorageFailure),
}

impl StopObservationError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ScopeMismatch { .. } => "ERR_STOP_OBSERVATION_SCOPE_MISMATCH",
            Self::Malformed { .. } => "ERR_STOP_OBSERVATION_MALFORMED",
            Self::Incomplete { .. } => "ERR_STOP_OBSERVATION_INCOMPLETE",
            Self::Conflict { .. } => "ERR_STOP_OBSERVATION_CONFLICT",
            Self::NotReceived { .. } => "ERR_STOP_OBSERVATION_NOT_RECEIVED",
            Self::RetentionExhausted { .. } => "ERR_STOP_OBSERVATION_RETENTION_EXHAUSTED",
            Self::NonceNotCurrent { .. } => "ERR_STOP_OBSERVATION_NONCE_NOT_CURRENT",
            Self::SignerUnavailable => "ERR_STOP_OBSERVATION_SIGNER_UNAVAILABLE",
            Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for StopObservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for StopObservationError {}

impl From<StorageFailure> for StopObservationError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

impl From<RecordError> for StopObservationError {
    fn from(value: RecordError) -> Self {
        if value.kind == RecordErrorKind::Incomplete {
            Self::Incomplete { position: 0 }
        } else if value.kind == RecordErrorKind::ScopeMismatch {
            Self::ScopeMismatch {
                field: "record",
                offset: value.offset,
            }
        } else {
            Self::Malformed {
                offset: value.offset,
            }
        }
    }
}

fn scope(field: &'static str) -> StopObservationError {
    StopObservationError::ScopeMismatch { field, offset: 0 }
}

fn malformed(offset: usize) -> StopObservationError {
    StopObservationError::Malformed { offset }
}

fn hash_alg(name: &[u8]) -> Option<HashAlg> {
    if name == b"sha384" {
        Some(HashAlg::Sha384)
    } else if name == b"sha512" {
        Some(HashAlg::Sha512)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NonceState {
    account: [u8; 16],
    nonce: [u8; 16],
    expires_ms: u64,
    signed_bytes: Vec<u8>,
}

type NonceKey = ([u8; 16], [u8; 16]);
type RetainedResponse = (u64, Vec<u8>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct AccountState {
    account: [u8; 16],
    committed_serials: u64,
    root: TypedId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DurableState {
    pin: StopObservationPin,
    limits: StopObservationLimits,
    accounts: Vec<AccountState>,
    nonces: Vec<NonceState>,
}

impl DurableState {
    fn encode(&self) -> Result<Vec<u8>, StopObservationError> {
        let mut out = Vec::new();
        out.extend_from_slice(STATE_TAG);
        write_d(&mut out, &self.pin.domain)?;
        write_d(&mut out, &self.pin.operator)?;
        put_u64(&mut out, self.pin.roster_epoch);
        write_k(&mut out, &self.pin.roster_digest)?;
        put_b(&mut out, self.pin.native_hash.name())?;
        self.pin.header.encode(&mut out)?;
        put_u64(
            &mut out,
            u64::try_from(self.limits.max_outstanding_per_account).unwrap_or(u64::MAX),
        );
        put_u64(
            &mut out,
            u64::try_from(self.limits.max_outstanding_per_domain).unwrap_or(u64::MAX),
        );
        put_u64(
            &mut out,
            u64::try_from(self.limits.max_stop_payload_bytes).unwrap_or(u64::MAX),
        );
        put_n(&mut out, self.accounts.len())?;
        let mut previous: Option<[u8; 16]> = None;
        for account in &self.accounts {
            if previous.is_some_and(|p| p >= account.account) {
                return Err(malformed(0));
            }
            previous = Some(account.account);
            write_d(&mut out, &account.account)?;
            put_u64(&mut out, account.committed_serials);
            put_id(&mut out, &account.root)?;
        }
        put_n(&mut out, self.nonces.len())?;
        let mut last: Option<([u8; 16], [u8; 16])> = None;
        for nonce in &self.nonces {
            let key = (nonce.account, nonce.nonce);
            if last.is_some_and(|p| p >= key) {
                return Err(malformed(0));
            }
            last = Some(key);
            write_d(&mut out, &nonce.account)?;
            write_d(&mut out, &nonce.nonce)?;
            put_u64(&mut out, nonce.expires_ms);
            put_b(&mut out, &nonce.signed_bytes)?;
        }
        if out.len() > MAX_STATE_BYTES {
            return Err(malformed(out.len()));
        }
        Ok(out)
    }

    fn decode(input: &[u8]) -> Result<Self, StopObservationError> {
        check_record_size(input).map_err(StopObservationError::from)?;
        if input.len() > MAX_STATE_BYTES {
            return Err(malformed(0));
        }
        let mut r = Reader::new(input);
        r.tag(STATE_TAG)?;
        let domain = r.d()?;
        let operator = r.d()?;
        let roster_epoch = r.u64()?;
        let roster_digest = r.k()?;
        let native_span = r.b()?;
        let native_hash = hash_alg(native_span.bytes).ok_or(malformed(native_span.start))?;
        let header = r.signed_header()?;
        let max_outstanding_per_account = usize::try_from(r.u64()?).unwrap_or(usize::MAX);
        let max_outstanding_per_domain = usize::try_from(r.u64()?).unwrap_or(usize::MAX);
        let max_stop_payload_bytes = usize::try_from(r.u64()?).unwrap_or(usize::MAX);
        let limits = StopObservationLimits {
            max_outstanding_per_account,
            max_outstanding_per_domain,
            max_stop_payload_bytes,
        };
        limits.validate()?;
        let account_count = r.count(1)?;
        let mut accounts = Vec::new();
        let mut seen_accounts = BTreeSet::new();
        for _ in 0..account_count {
            let account = r.d()?;
            if !seen_accounts.insert(account) {
                return Err(malformed(r.pos()));
            }
            let committed_serials = r.u64()?;
            let root = r.id()?;
            if root.alg != native_hash {
                return Err(malformed(r.pos()));
            }
            accounts.push(AccountState {
                account,
                committed_serials,
                root,
            });
        }
        let nonce_count = r.count(1)?;
        if nonce_count > MAX_LIVE_NONCES {
            return Err(malformed(r.pos()));
        }
        let mut nonces = Vec::new();
        let mut seen_nonces = BTreeSet::new();
        for _ in 0..nonce_count {
            let account = r.d()?;
            let nonce = r.d()?;
            let expires_ms = r.u64()?;
            let signed_bytes = r.b()?.bytes.to_vec();
            if !seen_nonces.insert((account, nonce)) {
                return Err(malformed(r.pos()));
            }
            nonces.push(NonceState {
                account,
                nonce,
                expires_ms,
                signed_bytes,
            });
        }
        r.finish()?;
        Ok(Self {
            pin: StopObservationPin {
                domain,
                operator,
                roster_epoch,
                roster_digest,
                native_hash,
                header,
            },
            limits,
            accounts,
            nonces,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingStop {
    leaf_bytes: Vec<u8>,
    stop_payload: Vec<u8>,
    packages: Vec<Vec<u8>>,
    fingerprint: Vec<u8>,
}

impl PendingStop {
    fn encode(
        pin: &StopObservationPin,
        account: &[u8; 16],
        leaf_bytes: &[u8],
        stop_payload: &[u8],
        packages: &[Vec<u8>],
        fingerprint: &[u8],
    ) -> Result<Vec<u8>, StopObservationError> {
        let mut out = Vec::new();
        out.extend_from_slice(PREIMAGE_TAG);
        write_d(&mut out, &pin.domain)?;
        write_d(&mut out, account)?;
        write_d(&mut out, &pin.operator)?;
        put_u64(&mut out, pin.roster_epoch);
        put_b(&mut out, leaf_bytes)?;
        put_b(&mut out, stop_payload)?;
        put_n(&mut out, packages.len())?;
        for package in packages {
            put_b(&mut out, package)?;
        }
        put_b(&mut out, fingerprint)?;
        if out.len() > MAX_PREIMAGE_BYTES {
            return Err(malformed(out.len()));
        }
        Ok(out)
    }

    fn decode(
        input: &[u8],
        pin: &StopObservationPin,
        account: &[u8; 16],
    ) -> Result<Self, StopObservationError> {
        check_record_size(input).map_err(StopObservationError::from)?;
        let mut r = Reader::new(input);
        r.tag(PREIMAGE_TAG)?;
        if r.d()? != pin.domain {
            return Err(scope("domain"));
        }
        if r.d()? != *account {
            return Err(scope("account"));
        }
        if r.d()? != pin.operator {
            return Err(scope("operator"));
        }
        if r.u64()? != pin.roster_epoch {
            return Err(scope("rosterEpoch"));
        }
        let leaf_bytes = r.b()?.bytes.to_vec();
        let stop_payload = r.b()?.bytes.to_vec();
        if leaf_bytes.is_empty()
            || stop_payload.is_empty()
            || stop_payload.len() > MAX_OBSERVED_STOP_PAYLOAD_BYTES
        {
            return Err(malformed(r.pos()));
        }
        let count = r.count(1)?;
        if count == 0 || count > MAX_OBSERVED_STOP_PACKAGES {
            return Err(malformed(r.pos()));
        }
        let mut packages = Vec::new();
        for _ in 0..count {
            let package = r.b()?.bytes.to_vec();
            if package.is_empty() {
                return Err(malformed(r.pos()));
            }
            packages.push(package);
        }
        let fingerprint_span = r.b()?;
        if fingerprint_span.bytes.len() != pin.native_hash.width() {
            return Err(malformed(fingerprint_span.start));
        }
        let fingerprint = fingerprint_span.bytes.to_vec();
        r.finish()?;
        Ok(Self {
            leaf_bytes,
            stop_payload,
            packages,
            fingerprint,
        })
    }
}

#[derive(Debug, Clone)]
struct RetainedLeaf {
    leaf_bytes: Vec<u8>,
    fingerprint: Vec<u8>,
    signed_ticket: Vec<u8>,
    ticket: Signed<MonitorTicket>,
}

#[derive(Debug, Default)]
struct AccountObservation {
    leaves: Vec<RetainedLeaf>,
    pending: Option<PendingStop>,
}

/// Independent monitor for stop observation.
#[derive(Debug)]
pub struct IndependentStopObservation<S> {
    storage: S,
    paths: StopObservationPaths,
    pin: StopObservationPin,
    limits: StopObservationLimits,
    state_head: Option<PublishReceipt>,
    state_sync_pending: bool,
    state_dirty: bool,
    accounts: BTreeMap<[u8; 16], AccountObservation>,
    roots: BTreeMap<[u8; 16], TypedId>,
    nonces: BTreeMap<NonceKey, RetainedResponse>,
}

impl<S: StorageFs> IndependentStopObservation<S> {
    /// Bootstraps an empty monitor and durably publishes its pin/state.
    pub fn bootstrap(
        mut storage: S,
        paths: StopObservationPaths,
        pin: StopObservationPin,
        limits: StopObservationLimits,
        roster: &Roster,
        active: &ProfileSet,
        keys: &impl KeyIdDerivation,
    ) -> Result<Self, StopObservationError> {
        limits.validate()?;
        roster.encode()?;
        roster.admit(active)?;
        pin.validate_roster(roster, active, keys)?;
        let state = DurableState {
            pin: pin.clone(),
            limits,
            accounts: Vec::new(),
            nonces: Vec::new(),
        };
        let bytes = state.encode()?;
        let receipt = storage.publish(paths.state(), &bytes, PublishMode::NoReplace)?;
        storage.sync_dir(&paths.state().parent())?;
        Ok(Self {
            storage,
            paths,
            pin,
            limits,
            state_head: Some(receipt),
            state_sync_pending: false,
            state_dirty: false,
            accounts: BTreeMap::new(),
            roots: BTreeMap::new(),
            nonces: BTreeMap::new(),
        })
    }

    /// Opens durable monitor state, compares the exact old pin, and replays
    /// retained preimages/tickets. Ticketed suffixes missing only from the
    /// last state publication are recovered; a preimage without a ticket is
    /// retained as an unacknowledged pending observation.
    pub fn open(
        mut storage: S,
        paths: StopObservationPaths,
        pin: StopObservationPin,
        verifier: &impl StopObservationVerifier,
        digester: &impl NativeDigest,
    ) -> Result<Self, StopObservationError> {
        let metadata = storage.stat(paths.state())?;
        let bytes = read_object(&mut storage, paths.state())?;
        let state = DurableState::decode(&bytes)?;
        compare_pin(&state.pin, &pin)?;
        let mut monitor = Self {
            storage,
            paths,
            pin,
            limits: state.limits,
            state_head: Some(PublishReceipt {
                generation: metadata.generation,
                fence: metadata.fence,
            }),
            state_sync_pending: false,
            state_dirty: false,
            accounts: BTreeMap::new(),
            roots: BTreeMap::new(),
            nonces: BTreeMap::new(),
        };
        for nonce in &state.nonces {
            monitor.validate_response_object(nonce, verifier)?;
            monitor.nonces.insert(
                (nonce.account, nonce.nonce),
                (nonce.expires_ms, nonce.signed_bytes.clone()),
            );
        }
        for account_state in &state.accounts {
            monitor.load_account(account_state, verifier, digester)?;
        }
        // `open` may discover objects left visible by an operation whose
        // directory sync failed. Make every validated object directory durable
        // before exposing replay or allowing a later state publication.
        monitor.storage.sync_dir(&monitor.paths.state().parent())?;
        for account in monitor.accounts.keys() {
            monitor
                .storage
                .sync_dir(&monitor.paths.preimage(account, 0)?.parent())?;
            monitor
                .storage
                .sync_dir(&monitor.paths.ticket(account, 0)?.parent())?;
        }
        Ok(monitor)
    }

    /// Observes an already authenticated stop and returns the retained ticket.
    pub fn observe_stop<D: NativeDigest + ?Sized>(
        &mut self,
        input: &ObservedStopInput,
        signer: &mut impl StopObservationSigner,
        verifier: &impl StopObservationVerifier,
        digester: &D,
    ) -> Result<StopTicketReceipt, StopObservationError> {
        self.finish_state_commit()?;
        self.validate_stop_input(input)?;
        if input.issue_j_head.alg != self.pin.native_hash
            || input.policy.alg != self.pin.native_hash
        {
            return Err(scope("hashAlgorithm"));
        }
        let payload_id =
            native_id(digester, self.pin.native_hash, &input.stop_payload).ok_or(malformed(0))?;
        let fingerprint = self.stop_fingerprint(input, &payload_id, digester)?;
        if let Some(existing) = self
            .accounts
            .get(&input.account)
            .and_then(|account| account.leaves.iter().find(|l| l.fingerprint == fingerprint))
        {
            return Ok(StopTicketReceipt {
                ticket: existing.ticket.clone(),
                signed_bytes: existing.signed_ticket.clone(),
                replayed: true,
            });
        }

        let serial = self.next_serial(input.account);
        let has_pending = self
            .accounts
            .get(&input.account)
            .and_then(|a| a.pending.as_ref())
            .is_some_and(|p| p.fingerprint == fingerprint);
        let conflicting_pending = self
            .accounts
            .get(&input.account)
            .and_then(|a| a.pending.as_ref())
            .is_some_and(|p| p.fingerprint != fingerprint);
        if conflicting_pending {
            return Err(StopObservationError::Conflict { position: serial });
        }
        if !has_pending {
            let account_count = self.outstanding_account(input.account);
            if account_count >= self.limits.max_outstanding_per_account {
                return Err(StopObservationError::RetentionExhausted {
                    count: account_count,
                });
            }
            let domain_count = self.outstanding_domain();
            if domain_count >= self.limits.max_outstanding_per_domain {
                return Err(StopObservationError::RetentionExhausted {
                    count: domain_count,
                });
            }
            if !self.accounts.contains_key(&input.account) {
                let empty_root =
                    merkle_root(digester, self.pin.native_hash, &[]).ok_or(malformed(0))?;
                let mut candidate = self.durable_state(&self.nonces);
                let index = candidate
                    .accounts
                    .binary_search_by_key(&input.account, |account| account.account)
                    .unwrap_or_else(|index| index);
                candidate.accounts.insert(
                    index,
                    AccountState {
                        account: input.account,
                        committed_serials: 0,
                        root: empty_root.clone(),
                    },
                );
                let candidate_bytes = candidate.encode()?;
                if candidate_bytes.len() > MAX_STATE_BYTES.min(self.storage.max_object_bytes()) {
                    return Err(StopObservationError::NotReceived { position: serial });
                }
                self.accounts
                    .insert(input.account, AccountObservation::default());
                self.roots.insert(input.account, empty_root);
                self.publish_state()?;
            }
            let leaf = IntakeLeaf {
                serial,
                lineage: input.lineage,
                stop_payload: payload_id,
                issue_j_head: input.issue_j_head.clone(),
                policy: input.policy.clone(),
            };
            let leaf_bytes = leaf.encode()?;
            let preimage_bytes = PendingStop::encode(
                &self.pin,
                &input.account,
                &leaf_bytes,
                &input.stop_payload,
                &input.packages,
                &fingerprint,
            )?;
            let path = self.paths.preimage(&input.account, serial)?;
            self.create_exact(&path, &preimage_bytes)?;
            self.storage.sync_dir(&path.parent())?;
            self.accounts.entry(input.account).or_default().pending = Some(PendingStop {
                leaf_bytes,
                stop_payload: input.stop_payload.clone(),
                packages: input.packages.clone(),
                fingerprint: fingerprint.clone(),
            });
        }

        let Some(pending) = self
            .accounts
            .get(&input.account)
            .and_then(|a| a.pending.clone())
        else {
            return Err(StopObservationError::Incomplete { position: serial });
        };
        let leaf = IntakeLeaf::decode(&pending.leaf_bytes)?;
        let new_size = inc_u64(leaf.serial)?;
        let mut all_leaf_bytes = self.leaf_bytes(input.account);
        all_leaf_bytes.push(pending.leaf_bytes.clone());
        let root =
            merkle_root(digester, self.pin.native_hash, &all_leaf_bytes).ok_or(malformed(0))?;
        let ticket = MonitorTicket {
            header: self.pin.header.clone(),
            domain: self.pin.domain,
            account: input.account,
            operator: self.pin.operator,
            roster_epoch: self.pin.roster_epoch,
            leaf,
            new_size,
            new_root: root.clone(),
        };
        let payload = ticket.encode()?;
        let ticket_path = self.paths.ticket(&input.account, serial)?;
        let prior_leaf_bytes = self.leaf_bytes(input.account);
        let (signed, signed_bytes, replayed) = if self.object_exists(&ticket_path)? {
            let retained =
                self.load_leaf(input.account, serial, verifier, digester, &prior_leaf_bytes)?;
            (
                retained.ticket.clone(),
                retained.signed_ticket.clone(),
                true,
            )
        } else {
            let signature = signer
                .sign_payload(&ticket.header.algorithm, &payload)
                .map_err(|_| StopObservationError::SignerUnavailable)?;
            let signed_bytes = ticket.encode_signed(&signature)?;
            if signed_bytes.len() > MAX_OBSERVED_TICKET_BYTES {
                return Err(StopObservationError::NotReceived { position: serial });
            }
            let signed = MonitorTicket::decode_signed(&signed_bytes)?;
            if !verifier.verify_signature(
                &signed.algorithm,
                &signed.payload_bytes,
                &signed.signature,
            ) {
                return Err(StopObservationError::Conflict { position: serial });
            }
            self.create_exact(&ticket_path, &signed_bytes)?;
            (signed, signed_bytes, false)
        };
        self.storage.sync_dir(&ticket_path.parent())?;

        let retained = RetainedLeaf {
            leaf_bytes: pending.leaf_bytes.clone(),
            fingerprint,
            signed_ticket: signed_bytes.clone(),
            ticket: signed.clone(),
        };
        let account = self.accounts.entry(input.account).or_default();
        account.leaves.push(retained);
        account.pending = None;
        self.roots.insert(input.account, root);
        self.publish_state()?;
        Ok(StopTicketReceipt {
            ticket: signed,
            signed_bytes,
            replayed,
        })
    }

    /// Signs and retains a nonce-current exact-cut response for the current
    /// account tree. A retry of the same live nonce returns the identical
    /// retained response; expired nonce entries are discarded before reuse.
    pub fn respond_exact_cut<D: NativeDigest + ?Sized>(
        &mut self,
        request: &ExactCutRequest,
        signer: &mut impl StopObservationSigner,
        verifier: &impl StopObservationVerifier,
        digester: &D,
    ) -> Result<IntakeResponseReceipt, StopObservationError> {
        self.finish_state_commit()?;
        self.validate_cut_request(request)?;
        self.prune_nonces(request.lo_ms)?;
        let key = (request.account, request.nonce);
        if let Some((expires, bytes)) = self.nonces.get(&key).cloned() {
            if request.hi_ms < expires {
                let response = IntakeResponse::decode_signed(&bytes)?;
                self.validate_response_challenge(&response, request, expires, verifier)?;
                return Ok(IntakeResponseReceipt {
                    response,
                    signed_bytes: bytes,
                    replayed: true,
                });
            }
            return Err(StopObservationError::NonceNotCurrent { position: 0 });
        }
        if self.nonces.len() >= MAX_LIVE_NONCES {
            return Err(StopObservationError::NotReceived { position: 0 });
        }
        if self
            .accounts
            .get(&request.account)
            .is_some_and(|account| account.pending.is_some())
        {
            return Err(StopObservationError::Incomplete { position: 0 });
        }

        let leaf_bytes = self.leaf_bytes(request.account);
        let root = merkle_root(digester, self.pin.native_hash, &leaf_bytes).ok_or(malformed(0))?;
        let size = u64::try_from(leaf_bytes.len()).unwrap_or(u64::MAX);
        let response = IntakeResponse {
            header: self.pin.header.clone(),
            domain: self.pin.domain,
            operator: self.pin.operator,
            account: request.account,
            lineage: request.lineage,
            roster_epoch: self.pin.roster_epoch,
            nonce: request.nonce,
            intake_size: size,
            intake_root: root,
            note_digest32: request.note_digest32,
            j_head: request.j_head.clone(),
            cut_size: request.cut_size,
            cut_root: request.cut_root.clone(),
            policy: request.policy.clone(),
            lo_ms: request.lo_ms,
            hi_ms: request.hi_ms,
        };
        let payload = response.encode()?;
        let signature = signer
            .sign_payload(&response.header.algorithm, &payload)
            .map_err(|_| StopObservationError::SignerUnavailable)?;
        let signed_bytes = response.encode_signed(&signature)?;
        if signed_bytes.len() > MAX_STATE_BYTES {
            return Err(StopObservationError::NotReceived { position: 0 });
        }
        let signed = IntakeResponse::decode_signed(&signed_bytes)?;
        if !verifier.verify_signature(&signed.algorithm, &signed.payload_bytes, &signed.signature) {
            return Err(StopObservationError::Conflict { position: 0 });
        }
        let mut candidate_nonces = self.nonces.clone();
        candidate_nonces.insert(key, (request.expires_ms, signed_bytes.clone()));
        let candidate = self.durable_state(&candidate_nonces);
        let candidate_bytes = candidate.encode()?;
        let storage_limit = MAX_STATE_BYTES.min(self.storage.max_object_bytes());
        if candidate_bytes.len() > storage_limit {
            return Err(StopObservationError::NotReceived { position: 0 });
        }
        self.nonces = candidate_nonces;
        self.publish_state()?;
        Ok(IntakeResponseReceipt {
            response: signed,
            signed_bytes,
            replayed: false,
        })
    }

    /// Current intake size for an account.
    pub fn intake_size(&self, account: &[u8; 16]) -> u64 {
        u64::try_from(
            self.accounts
                .get(account)
                .map(|a| a.leaves.len())
                .unwrap_or(0),
        )
        .unwrap_or(u64::MAX)
    }

    /// Current intake root if any leaf has been committed.
    pub fn intake_root(&self, account: &[u8; 16]) -> Option<&TypedId> {
        self.accounts
            .get(account)
            .filter(|observation| !observation.leaves.is_empty())
            .and_then(|_| self.roots.get(account))
    }

    /// Whether an account has one durable stop preimage awaiting its ticket.
    pub fn has_pending_observation(&self, account: &[u8; 16]) -> bool {
        self.accounts
            .get(account)
            .is_some_and(|observation| observation.pending.is_some())
    }

    /// Total outstanding retained tickets.
    pub fn outstanding_domain(&self) -> usize {
        self.accounts.values().fold(0usize, |total, account| {
            total
                .saturating_add(account.leaves.len())
                .saturating_add(usize::from(account.pending.is_some()))
        })
    }

    fn outstanding_account(&self, account: [u8; 16]) -> usize {
        self.accounts
            .get(&account)
            .map(|a| {
                a.leaves
                    .len()
                    .saturating_add(usize::from(a.pending.is_some()))
            })
            .unwrap_or(0)
    }

    fn validate_stop_input(&self, input: &ObservedStopInput) -> Result<(), StopObservationError> {
        if input.stop_payload.is_empty()
            || input.stop_payload.len() > self.limits.max_stop_payload_bytes
            || input.packages.is_empty()
            || input.packages.len() > MAX_OBSERVED_STOP_PACKAGES
            || input
                .packages
                .iter()
                .any(|p| p.is_empty() || p.len() > MAX_RECORD_BYTES)
        {
            return Err(StopObservationError::NotReceived { position: 0 });
        }
        let mut unique = BTreeSet::new();
        for package in &input.packages {
            if !unique.insert(package) {
                return Err(StopObservationError::NotReceived { position: 0 });
            }
        }
        Ok(())
    }

    fn validate_cut_request(&self, request: &ExactCutRequest) -> Result<(), StopObservationError> {
        if request.lo_ms > request.hi_ms || request.hi_ms >= request.expires_ms {
            return Err(StopObservationError::NonceNotCurrent { position: 0 });
        }
        if request.j_head.alg != self.pin.native_hash
            || request.cut_root.alg != self.pin.native_hash
            || request.policy.alg != self.pin.native_hash
        {
            return Err(scope("hashAlgorithm"));
        }
        Ok(())
    }

    fn stop_fingerprint<D: NativeDigest + ?Sized>(
        &self,
        input: &ObservedStopInput,
        payload_id: &TypedId,
        digester: &D,
    ) -> Result<Vec<u8>, StopObservationError> {
        let mut bytes = Vec::new();
        write_d(&mut bytes, &input.account)?;
        write_d(&mut bytes, &input.lineage)?;
        put_id(&mut bytes, payload_id)?;
        put_id(&mut bytes, &input.issue_j_head)?;
        put_id(&mut bytes, &input.policy)?;
        put_n(&mut bytes, input.packages.len())?;
        for package in &input.packages {
            put_b(&mut bytes, package)?;
        }
        native_id(digester, self.pin.native_hash, &bytes)
            .map(|id| id.digest)
            .ok_or(malformed(0))
    }

    fn next_serial(&self, account: [u8; 16]) -> u64 {
        u64::try_from(
            self.accounts
                .get(&account)
                .map(|a| a.leaves.len())
                .unwrap_or(0),
        )
        .unwrap_or(u64::MAX)
    }

    fn leaf_bytes(&self, account: [u8; 16]) -> Vec<Vec<u8>> {
        self.accounts
            .get(&account)
            .map(|a| {
                a.leaves
                    .iter()
                    .map(|leaf| leaf.leaf_bytes.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn create_exact(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), StopObservationError> {
        match self.storage.create_exclusive(path, bytes) {
            Ok(()) => Ok(()),
            Err(StorageFailure::AlreadyExists) => {
                let existing = read_object(&mut self.storage, path)?;
                if existing == bytes {
                    Ok(())
                } else {
                    Err(StopObservationError::Conflict { position: 0 })
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    fn publish_state(&mut self) -> Result<(), StopObservationError> {
        self.state_dirty = true;
        let state = self.durable_state(&self.nonces);
        let bytes = state.encode()?;
        let mode = match self.state_head {
            Some(head) => PublishMode::ReplaceExpected {
                generation: head.generation,
                fence: head.fence,
            },
            None => PublishMode::NoReplace,
        };
        let receipt = self.storage.publish(self.paths.state(), &bytes, mode)?;
        self.state_head = Some(receipt);
        self.state_dirty = false;
        self.state_sync_pending = true;
        self.finish_state_commit()
    }

    fn durable_state(&self, nonces: &BTreeMap<NonceKey, RetainedResponse>) -> DurableState {
        DurableState {
            pin: self.pin.clone(),
            limits: self.limits,
            accounts: self
                .accounts
                .iter()
                .filter_map(|(account, observation)| {
                    let root = self.roots.get(account)?.clone();
                    Some(AccountState {
                        account: *account,
                        committed_serials: u64::try_from(observation.leaves.len())
                            .unwrap_or(u64::MAX),
                        root,
                    })
                })
                .collect(),
            nonces: nonces
                .iter()
                .map(
                    |((account, nonce), (expires_ms, signed_bytes))| NonceState {
                        account: *account,
                        nonce: *nonce,
                        expires_ms: *expires_ms,
                        signed_bytes: signed_bytes.clone(),
                    },
                )
                .collect(),
        }
    }

    fn finish_state_commit(&mut self) -> Result<(), StopObservationError> {
        if self.state_dirty {
            return self.publish_state();
        }
        if self.state_sync_pending {
            self.storage.sync_dir(&self.paths.state().parent())?;
            self.state_sync_pending = false;
        }
        Ok(())
    }

    fn prune_nonces(&mut self, now_ms: u64) -> Result<(), StopObservationError> {
        let before = self.nonces.len();
        self.nonces.retain(|_, (expires, _)| now_ms < *expires);
        if self.nonces.len() != before {
            self.publish_state()?;
        }
        Ok(())
    }

    fn validate_response_object(
        &mut self,
        nonce: &NonceState,
        verifier: &impl StopObservationVerifier,
    ) -> Result<(), StopObservationError> {
        let signed = IntakeResponse::decode_signed(&nonce.signed_bytes)?;
        if signed.payload.domain != self.pin.domain {
            return Err(scope("domain"));
        }
        if signed.payload.operator != self.pin.operator
            || signed.payload.account != nonce.account
            || signed.payload.nonce != nonce.nonce
            || signed.payload.roster_epoch != self.pin.roster_epoch
            || !same_header(&signed.payload.header, &self.pin.header)
        {
            return Err(StopObservationError::Conflict { position: 0 });
        }
        if !verifier.verify_signature(&signed.algorithm, &signed.payload_bytes, &signed.signature) {
            return Err(StopObservationError::Conflict { position: 0 });
        }
        Ok(())
    }

    fn validate_response_challenge(
        &self,
        signed: &Signed<IntakeResponse>,
        request: &ExactCutRequest,
        expires_ms: u64,
        verifier: &impl StopObservationVerifier,
    ) -> Result<(), StopObservationError> {
        let response = &signed.payload;
        if response.domain != self.pin.domain
            || response.operator != self.pin.operator
            || response.account != request.account
            || response.lineage != request.lineage
            || response.nonce != request.nonce
            || response.roster_epoch != self.pin.roster_epoch
            || response.note_digest32 != request.note_digest32
            || response.j_head != request.j_head
            || response.cut_size != request.cut_size
            || response.cut_root != request.cut_root
            || response.policy != request.policy
            || response.lo_ms != request.lo_ms
            || response.hi_ms != request.hi_ms
            || !same_header(&response.header, &self.pin.header)
            || request.expires_ms != expires_ms
            || request.hi_ms >= expires_ms
        {
            return Err(StopObservationError::Conflict { position: 0 });
        }
        if !verifier.verify_signature(&signed.algorithm, &signed.payload_bytes, &signed.signature) {
            return Err(StopObservationError::Conflict { position: 0 });
        }
        Ok(())
    }

    fn load_account<D: NativeDigest + ?Sized>(
        &mut self,
        state: &AccountState,
        verifier: &impl StopObservationVerifier,
        digester: &D,
    ) -> Result<(), StopObservationError> {
        let mut serial = 0u64;
        let mut leaf_bytes = Vec::new();
        let mut retained = Vec::new();
        while serial < state.committed_serials {
            let leaf = self.load_leaf(state.account, serial, verifier, digester, &leaf_bytes)?;
            leaf_bytes.push(leaf.leaf_bytes.clone());
            retained.push(leaf);
            serial = inc_u64(serial)?;
        }
        let committed_root =
            merkle_root(digester, self.pin.native_hash, &leaf_bytes).ok_or(malformed(0))?;
        if committed_root != state.root {
            return Err(StopObservationError::Conflict {
                position: state.committed_serials,
            });
        }

        let mut recovered_root = committed_root.clone();
        while self.object_exists(&self.paths.ticket(&state.account, serial)?)? {
            let leaf = self.load_leaf(state.account, serial, verifier, digester, &leaf_bytes)?;
            leaf_bytes.push(leaf.leaf_bytes.clone());
            recovered_root = leaf.ticket.payload.new_root.clone();
            retained.push(leaf);
            serial = inc_u64(serial)?;
        }

        let mut pending = None;
        let preimage_path = self.paths.preimage(&state.account, serial)?;
        if self.object_exists(&preimage_path)? {
            let bytes = read_object(&mut self.storage, &preimage_path)?;
            let decoded = PendingStop::decode(&bytes, &self.pin, &state.account)?;
            self.validate_pending_fingerprint(state.account, &decoded, digester)?;
            self.validate_pending_leaf(serial, &decoded, digester)?;
            pending = Some(decoded);
        }
        self.roots.insert(state.account, recovered_root);
        self.accounts.insert(
            state.account,
            AccountObservation {
                leaves: retained,
                pending,
            },
        );
        Ok(())
    }

    fn load_leaf<D: NativeDigest + ?Sized>(
        &mut self,
        account: [u8; 16],
        serial: u64,
        verifier: &impl StopObservationVerifier,
        digester: &D,
        prior_leaves: &[Vec<u8>],
    ) -> Result<RetainedLeaf, StopObservationError> {
        let preimage_path = self.paths.preimage(&account, serial)?;
        let preimage_bytes =
            read_object(&mut self.storage, &preimage_path).map_err(|e| match e {
                StopObservationError::Storage(StorageFailure::NotFound) => {
                    StopObservationError::Incomplete { position: serial }
                }
                other => other,
            })?;
        let pending = PendingStop::decode(&preimage_bytes, &self.pin, &account)?;
        self.validate_pending_fingerprint(account, &pending, digester)?;
        let leaf = IntakeLeaf::decode(&pending.leaf_bytes)?;
        if leaf.serial != serial {
            return Err(StopObservationError::Conflict { position: serial });
        }
        let payload_id =
            native_id(digester, self.pin.native_hash, &pending.stop_payload).ok_or(malformed(0))?;
        if leaf.stop_payload != payload_id {
            return Err(StopObservationError::Conflict { position: serial });
        }
        let ticket_path = self.paths.ticket(&account, serial)?;
        let ticket_bytes = read_object(&mut self.storage, &ticket_path).map_err(|e| match e {
            StopObservationError::Storage(StorageFailure::NotFound) => {
                StopObservationError::Incomplete { position: serial }
            }
            other => other,
        })?;
        if ticket_bytes.len() > MAX_OBSERVED_TICKET_BYTES {
            return Err(StopObservationError::Conflict { position: serial });
        }
        let signed = MonitorTicket::decode_signed(&ticket_bytes)?;
        if signed.payload.domain != self.pin.domain {
            return Err(scope("domain"));
        }
        if signed.payload.account != account
            || signed.payload.operator != self.pin.operator
            || signed.payload.roster_epoch != self.pin.roster_epoch
            || !same_header(&signed.payload.header, &self.pin.header)
        {
            return Err(StopObservationError::Conflict { position: serial });
        }
        if signed.payload.leaf.encode()? != pending.leaf_bytes {
            return Err(StopObservationError::Conflict { position: serial });
        }
        let mut all = prior_leaves.to_vec();
        all.push(pending.leaf_bytes.clone());
        let root = merkle_root(digester, self.pin.native_hash, &all).ok_or(malformed(0))?;
        if signed.payload.new_root != root || signed.payload.new_size != inc_u64(serial)? {
            return Err(StopObservationError::Conflict { position: serial });
        }
        if !verifier.verify_signature(&signed.algorithm, &signed.payload_bytes, &signed.signature) {
            return Err(StopObservationError::Conflict { position: serial });
        }
        Ok(RetainedLeaf {
            leaf_bytes: pending.leaf_bytes,
            fingerprint: pending.fingerprint,
            signed_ticket: ticket_bytes,
            ticket: signed,
        })
    }

    fn object_exists(&mut self, path: &StoragePath) -> Result<bool, StopObservationError> {
        match self.storage.stat(path) {
            Ok(_) => Ok(true),
            Err(StorageFailure::NotFound) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn validate_pending_fingerprint<D: NativeDigest + ?Sized>(
        &self,
        account: [u8; 16],
        pending: &PendingStop,
        digester: &D,
    ) -> Result<(), StopObservationError> {
        let leaf = IntakeLeaf::decode(&pending.leaf_bytes)?;
        let payload_id =
            native_id(digester, self.pin.native_hash, &pending.stop_payload).ok_or(malformed(0))?;
        let fingerprint = self.stop_fingerprint(
            &ObservedStopInput {
                account,
                lineage: leaf.lineage,
                stop_payload: pending.stop_payload.clone(),
                packages: pending.packages.clone(),
                issue_j_head: leaf.issue_j_head,
                policy: leaf.policy,
            },
            &payload_id,
            digester,
        )?;
        if fingerprint != pending.fingerprint {
            return Err(StopObservationError::Conflict {
                position: leaf.serial,
            });
        }
        Ok(())
    }

    fn validate_pending_leaf<D: NativeDigest + ?Sized>(
        &self,
        serial: u64,
        pending: &PendingStop,
        digester: &D,
    ) -> Result<(), StopObservationError> {
        let leaf = IntakeLeaf::decode(&pending.leaf_bytes)?;
        let payload_id =
            native_id(digester, self.pin.native_hash, &pending.stop_payload).ok_or(malformed(0))?;
        if leaf.serial != serial || leaf.stop_payload != payload_id {
            return Err(StopObservationError::Conflict { position: serial });
        }
        Ok(())
    }
}

fn same_header(left: &SignedHeader, right: &SignedHeader) -> bool {
    left.profile == right.profile
        && left.algorithm == right.algorithm
        && left.key_ids == right.key_ids
}

fn compare_pin(
    stored: &StopObservationPin,
    supplied: &StopObservationPin,
) -> Result<(), StopObservationError> {
    if stored.domain != supplied.domain {
        return Err(scope("domain"));
    }
    if stored.operator != supplied.operator {
        return Err(scope("operator"));
    }
    if stored.roster_epoch != supplied.roster_epoch {
        return Err(scope("rosterEpoch"));
    }
    if stored.roster_digest != supplied.roster_digest {
        return Err(scope("rosterDigest"));
    }
    if stored.native_hash != supplied.native_hash {
        return Err(scope("nativeHash"));
    }
    if !same_header(&stored.header, &supplied.header) {
        return Err(scope("monitorKey"));
    }
    Ok(())
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, StopObservationError> {
    use crate::storage::{read_bounded_object, BoundedReadError, BoundedReadOptions};
    let mut options = BoundedReadOptions::new(8192, Some(MAX_RECORD_BYTES));
    options.clamp_to_adapter_max = true;
    options.stop_on_short_read = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(StorageFailure::NotFound.into())
        }
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::OffsetOverflow { .. }) => {
            Err(malformed(0))
        }
        Err(
            BoundedReadError::SizeLimitExceeded { bytes_read }
            | BoundedReadError::ProtocolCountViolation { bytes_read },
        ) => Err(malformed(bytes_read)),
        Err(BoundedReadError::Storage(error)) => Err(error.into()),
    }
}

fn native_id<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    bytes: &[u8],
) -> Option<TypedId> {
    let digest = digester.digest(algorithm.name(), bytes)?;
    if digest.len() == algorithm.width() {
        Some(TypedId {
            alg: algorithm,
            digest,
        })
    } else {
        None
    }
}

fn hash_parts<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    prefix: u8,
    parts: &[&[u8]],
) -> Option<Vec<u8>> {
    let mut bytes = vec![prefix];
    for part in parts {
        bytes.extend_from_slice(part);
    }
    digester.digest(algorithm.name(), &bytes)
}

fn merkle_root<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    leaves: &[Vec<u8>],
) -> Option<TypedId> {
    let digest = merkle_hash(digester, algorithm, leaves)?;
    Some(TypedId {
        alg: algorithm,
        digest,
    })
}

fn merkle_hash<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    leaves: &[Vec<u8>],
) -> Option<Vec<u8>> {
    if leaves.is_empty() {
        return digester.digest(algorithm.name(), &[]);
    }
    if leaves.len() == 1 {
        return hash_parts(digester, algorithm, 0, &[leaves.first()?.as_slice()]);
    }
    let mut k = 1usize;
    while k.saturating_mul(2) < leaves.len() {
        k = k.saturating_mul(2);
    }
    let left = merkle_hash(digester, algorithm, leaves.get(..k)?)?;
    let right = merkle_hash(digester, algorithm, leaves.get(k..)?)?;
    hash_parts(digester, algorithm, 1, &[&left, &right])
}

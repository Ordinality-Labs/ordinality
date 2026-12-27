//! Genesis container (task 1.52): the cold bootstrap package.
//!
//! ```text
//! container = B(genesis) || B(rootPackage) || L(B(certPackage))
//!             || L(package) || L(B(legacyProof))
//! rootPackage = B(rootAlg) || B(index) || B(rootSig)
//! package     = U(role) || K(signer) || B(sigAlg) || B(sig)    sorted by (role, signer)
//! ```
//!
//! `genesis` is an `authority-event/v1` payload (task 1.10) with `type 0`,
//! `seq 0`. The container holds exactly one genesis, so a second zero cannot
//! be smuggled in. Beyond the structural decode this module checks that the
//! pieces agree with each other:
//!
//! * the initial template is a valid epoch-zero policy (task 1.61) whose
//!   domain, proposer key and owner equal the genesis fields, and whose
//!   voters equal the recovery roster (managed: the admins; personal: the one
//!   off-device recovery key);
//! * the roster is a valid signer roster (task 1.62) for the genesis origin at
//!   epoch 0 and every profile it uses is enabled;
//! * every bootstrap certificate ID has exactly one detached certificate
//!   package (SHA-384 of the payload, computed by the caller's hasher), each
//!   bound to this domain, root and profile at epoch 0, and the set covers
//!   the journal and identity kinds; nothing extra is carried;
//! * the detached role packages are exactly the required set for the mode
//!   (managed: 2, 4, one 3 per admin; personal: 2, 4, 5, 6; plus 11 iff a
//!   notice key is set); roles 2 and 4 are signed by the proposer key;
//! * proposer, recovery, notice, roster strict and monitor keys share no
//!   whole key and no key component;
//! * the legacy proof list matches the genesis cuts one for one.
//!
//! Signatures, Key_ID recomputation and the old verifier checks are not run
//! here (this crate has no crypto). Assumptions where the design is silent:
//! a refusal inside the nested template, roster or cross-key check is
//! reported at offset 4 (first content byte of `B(genesis)`); the container
//! is at most 4 MiB; a personal genesis has no admins, threshold 0 and flag 0.
use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind, Span,
};
use pqvcs_server_foundation::wire::{
    WireError, WireErrorKind, ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT,
};
use pqvcs_server_identity::authority_event::{
    self, AuthorityEvent, Body, EventType, Genesis, RootPackage,
};
use pqvcs_server_identity::epoch_zero_policy::{components, EpochZeroPolicy, Mode};
use pqvcs_server_identity::logkeycert_v2::{self, KIND_IDENTITY, KIND_JOURNAL};
use pqvcs_server_ops_core::cas::ObjectHasher;
use pqvcs_wire::signer_roster::{Operator, Roster};

/// Largest container in bytes.
pub const MAX_CONTAINER_BYTES: usize = 4_194_304;
/// Largest role-package list (wire table W6).
pub const MAX_PACKAGES: usize = 64;
/// Offset of the first content byte of `B(genesis)`.
pub const GENESIS_AT: usize = 4;

const ROLE_PROPOSER: u64 = 2;
const ROLE_ADMIN: u64 = 3;
const ROLE_OWNER_POP: u64 = 4;
const ROLE_RECOVERY: u64 = 5;
const ROLE_RECOVERY_POP: u64 = 6;
const ROLE_NOTICE_POP: u64 = 11;
const MIN_PACKAGE_BYTES: usize = 68;

/// One detached role signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolePackage {
    /// Role 2 proposer, 3 admin, 4 owner PoP, 5 recovery, 6 recovery PoP, 11 notice PoP.
    pub role: u64,
    /// Signer Key_ID.
    pub signer: [u8; 48],
    /// Signature algorithm name.
    pub sig_alg: Vec<u8>,
    /// Signature bytes.
    pub sig: Vec<u8>,
}

/// A decoded, cross-checked genesis container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisContainer {
    /// The exact genesis payload.
    pub genesis: Vec<u8>,
    /// The decoded genesis event.
    pub event: AuthorityEvent,
    /// The root's signature package over the purpose-2 root digest.
    pub root_package: RootPackage,
    /// Exact certificate package bytes, sorted.
    pub cert_packages: Vec<Vec<u8>>,
    /// Role packages, sorted by `(role, signer)`.
    pub packages: Vec<RolePackage>,
    /// Exact legacy proof bytes, in cut order.
    pub legacy_proofs: Vec<Vec<u8>>,
}

fn at(kind: RecordErrorKind, offset: usize) -> RecordError {
    RecordError::new(kind, offset)
}

fn lift(e: WireError, base: usize) -> RecordError {
    let kind = match e.kind {
        WireErrorKind::UnknownRecord => RecordErrorKind::UnknownRecord,
        WireErrorKind::NotEnabled => RecordErrorKind::NotEnabled,
        WireErrorKind::Truncated => RecordErrorKind::Truncated,
        WireErrorKind::TrailingBytes => RecordErrorKind::TrailingBytes,
        WireErrorKind::Malformed => RecordErrorKind::Malformed,
        WireErrorKind::ScopeMismatch => RecordErrorKind::ScopeMismatch,
        WireErrorKind::MonotonicityViolation => RecordErrorKind::MonotonicityViolation,
        WireErrorKind::InvalidValue | WireErrorKind::NonAdjacentSeal => {
            RecordErrorKind::InvalidValue
        }
    };
    at(kind, e.offset.saturating_add(base))
}

fn typed(alg: &[u8], public: &[u8]) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    put_b(&mut out, alg)?;
    put_b(&mut out, public)?;
    Ok(out)
}

fn sig_alg_ok(alg: &[u8]) -> bool {
    alg == ALG_STRICT || alg == ALG_COMPOSITE_RFC || alg == ALG_COMPOSITE_INTERIM
}

/// Required role counts for the mode.
fn required_roles(g: &Genesis) -> BTreeMap<u64, usize> {
    let mut want = BTreeMap::from([(ROLE_PROPOSER, 1), (ROLE_OWNER_POP, 1)]);
    if g.recovery.mode == Mode::Personal.code() {
        want.insert(ROLE_RECOVERY, 1);
        want.insert(ROLE_RECOVERY_POP, 1);
    } else {
        want.insert(ROLE_ADMIN, g.recovery.admins.len());
    }
    if !g.recovery.notice_typed_pk.is_empty() {
        want.insert(ROLE_NOTICE_POP, 1);
    }
    want
}

fn genesis_of(event: &AuthorityEvent) -> Result<&Genesis, RecordError> {
    match (&event.body, event.event_type, event.seq) {
        (Body::Genesis(g), EventType::AuthorityGenesis, 0) => Ok(g.as_ref()),
        _ => Err(at(RecordErrorKind::InvalidValue, GENESIS_AT)),
    }
}

/// Template, recovery roster, notice and key-disjointness checks.
fn check_governance(event: &AuthorityEvent, g: &Genesis) -> Result<(), RecordError> {
    let bad = |kind| at(kind, GENESIS_AT);
    let mode = if g.recovery.mode == Mode::Personal.code() {
        Mode::Personal
    } else {
        Mode::Managed
    };
    let proposer = typed(&g.proposer_alg, &g.proposer_public)?;
    let template = EpochZeroPolicy::decode(
        &g.initial_repo_policy,
        mode,
        &g.region_tag,
        g.closed_at_ms,
        &proposer,
    )
    .map_err(|e| bad(e.kind))?;
    let p = &template.policy;
    if p.domain != event.domain
        || p.proposer_key != g.proposer_key
        || p.proposer_account != g.initial_owner
    {
        return Err(bad(RecordErrorKind::ScopeMismatch));
    }
    let voters: Vec<(&[u8; 16], &[u8])> = p
        .voters
        .iter()
        .map(|v| (&v.account, v.typed_pk.as_slice()))
        .collect();
    let mut keys: Vec<&[u8]> = vec![proposer.as_slice()];
    match mode {
        Mode::Managed => {
            let admins: Vec<(&[u8; 16], &[u8])> = g
                .recovery
                .admins
                .iter()
                .map(|(a, k)| (a, k.as_slice()))
                .collect();
            if voters != admins || p.update_threshold != g.recovery.threshold {
                return Err(bad(RecordErrorKind::InvalidValue));
            }
            keys.extend(admins.iter().map(|(_, k)| *k));
        }
        Mode::Personal => {
            let recovery = g.recovery.personal_recovery_typed_pk.as_slice();
            let unique = voters.len() == 1 && voters.iter().all(|(_, k)| *k == recovery);
            let personal_shape = g.recovery.admins.is_empty()
                && g.recovery.threshold == 0
                && g.recovery.admin_required_at_enroll == 0;
            if !unique || !personal_shape {
                return Err(bad(RecordErrorKind::InvalidValue));
            }
            keys.push(recovery);
        }
    }
    let notice = g.recovery.notice_typed_pk.as_slice();
    if notice.is_empty() && p.wait_enabled {
        // Waiting needs a notice key; the key is optional when waiting is off.
        return Err(bad(RecordErrorKind::InvalidValue));
    }
    if !notice.is_empty() {
        keys.push(notice);
    }

    let roster = roster_of(&g.roster)?;
    roster
        .check_genesis(&roster.log, &g.publication_origin)
        .map_err(|e| bad(e.kind))?;
    for op in &roster.operators {
        keys.extend(op.strict_pk.as_deref());
        keys.push(op.monitor_pk.as_slice());
    }
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    for key in keys {
        for part in components(key, GENESIS_AT).map_err(|e| bad(e.kind))? {
            if !seen.insert(part) {
                return Err(bad(RecordErrorKind::InvalidValue));
            }
        }
    }
    Ok(())
}

/// Converts the structural roster to the checked one and validates it.
fn roster_of(r: &authority_event::Roster) -> Result<Roster, RecordError> {
    let operators = r
        .operators
        .iter()
        .map(|o| Operator {
            id: o.id,
            note_keys: o.note_verifier_keys.clone(),
            strict_pk: (!o.strict_typed_pk.is_empty()).then(|| o.strict_typed_pk.clone()),
            monitor_pk: o.monitor_typed_pk.clone(),
        })
        .collect();
    let roster = Roster {
        log: r.publication_log,
        origin: r.origin.clone(),
        epoch: r.epoch,
        f: r.f,
        q: r.q,
        operators,
    };
    roster.encode().map_err(|e| at(e.kind, GENESIS_AT))?;
    Ok(roster)
}

impl GenesisContainer {
    /// Decodes and cross-checks one container. `enabled` is the set of active
    /// profiles; `hasher` is SHA-384 and names certificate payloads.
    pub fn decode<H: ObjectHasher>(
        bytes: &[u8],
        enabled: &ProfileSet,
        hasher: &H,
    ) -> Result<Self, RecordError> {
        if bytes.len() > MAX_CONTAINER_BYTES {
            return Err(at(RecordErrorKind::Malformed, 0));
        }
        let mut r = Reader::new(bytes);

        let span = r.b()?;
        let event =
            authority_event::decode(span.bytes, enabled).map_err(|e| lift(e, span.start))?;
        let g = genesis_of(&event)?;
        let genesis = span.bytes.to_vec();
        check_governance(&event, g)?;
        let roster = roster_of(&g.roster)?;
        roster.admit(enabled).map_err(|e| at(e.kind, GENESIS_AT))?;
        if g.witness_policy_digest != hasher.digest(&roster.encode()?).to_array() {
            return Err(at(RecordErrorKind::ScopeMismatch, GENESIS_AT));
        }

        let span = r.b()?;
        let root_package = root_package(span.bytes, span.start, g)?;

        let cert_packages = cert_packages(&mut r, &event, g, enabled, hasher)?;
        let packages = role_packages(&mut r, g)?;
        let legacy_proofs = legacy_proofs(&mut r, g)?;
        r.finish()?;
        Ok(Self {
            genesis,
            event,
            root_package,
            cert_packages,
            packages,
            legacy_proofs,
        })
    }

    /// The genesis body.
    pub fn body(&self) -> Result<&Genesis, RecordError> {
        genesis_of(&self.event)
    }

    /// `recoveryPolicy` bytes as they sit inside `B(recoveryPolicy)`.
    #[doc(hidden)]
    pub fn recovery_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let rec = &self.body()?.recovery;
        let mut out = Vec::new();
        put_u64(&mut out, rec.mode);
        put_u64(&mut out, rec.threshold);
        put_u64(&mut out, rec.admin_required_at_enroll);
        put_n(&mut out, rec.admins.len())?;
        for (account, key) in &rec.admins {
            put_b(&mut out, account)?;
            put_b(&mut out, key)?;
        }
        put_b(&mut out, &rec.personal_recovery_typed_pk)?;
        put_b(&mut out, &rec.notice_typed_pk)?;
        Ok(out)
    }

    /// `roster` bytes as they sit inside `B(roster)`.
    #[doc(hidden)]
    pub fn roster_bytes(&self) -> Result<Vec<u8>, RecordError> {
        roster_of(&self.body()?.roster)?.encode()
    }

    /// Serializes the container. Run [`Self::decode`] on the result to check it.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        put_b(&mut out, &self.genesis)?;
        let mut root = Vec::new();
        put_b(&mut root, &self.root_package.alg)?;
        put_b(&mut root, &self.root_package.index)?;
        put_b(&mut root, &self.root_package.sig)?;
        put_b(&mut out, &root)?;
        put_n(&mut out, self.cert_packages.len())?;
        for cert in &self.cert_packages {
            put_b(&mut out, cert)?;
        }
        put_n(&mut out, self.packages.len())?;
        for p in &self.packages {
            put_u64(&mut out, p.role);
            put_b(&mut out, &p.signer)?;
            put_b(&mut out, &p.sig_alg)?;
            put_b(&mut out, &p.sig)?;
        }
        put_n(&mut out, self.legacy_proofs.len())?;
        for proof in &self.legacy_proofs {
            put_b(&mut out, proof)?;
        }
        Ok(out)
    }
}

fn root_package(bytes: &[u8], base: usize, g: &Genesis) -> Result<RootPackage, RecordError> {
    let mut r = Reader::within(Span { bytes, start: base });
    let alg = r.b()?;
    if alg.bytes != g.root_algorithm.as_slice() {
        return Err(at(RecordErrorKind::ScopeMismatch, alg.start));
    }
    let index = r.b()?;
    let sig = r.b()?;
    if sig.bytes.is_empty() {
        return Err(at(RecordErrorKind::InvalidValue, sig.start));
    }
    r.finish()?;
    Ok(RootPackage {
        alg: alg.bytes.to_vec(),
        index: index.bytes.to_vec(),
        sig: sig.bytes.to_vec(),
    })
}

fn cert_packages<H: ObjectHasher>(
    r: &mut Reader<'_>,
    event: &AuthorityEvent,
    g: &Genesis,
    enabled: &ProfileSet,
    hasher: &H,
) -> Result<Vec<Vec<u8>>, RecordError> {
    let count_at = r.pos();
    let count = r.count(8)?;
    let required: BTreeSet<[u8; 48]> = g.bootstrap_certs.iter().copied().collect();
    let mut seen: BTreeSet<[u8; 48]> = BTreeSet::new();
    let mut kinds = 0u64;
    let mut out: Vec<Vec<u8>> = Vec::new();
    for _ in 0..count {
        let span = r.b()?;
        if out.last().is_some_and(|prev| prev.as_slice() >= span.bytes) {
            return Err(at(RecordErrorKind::InvalidValue, span.start));
        }
        let pkg =
            logkeycert_v2::decode_package(span.bytes, enabled).map_err(|e| lift(e, span.start))?;
        let id = hasher.digest(&pkg.payload).to_array();
        let c = &pkg.cert;
        if !required.contains(&id) {
            return Err(at(RecordErrorKind::ScopeMismatch, span.start));
        }
        if c.domain != event.domain
            || c.root != g.root_key_id
            || c.root_profile != g.root_profile
            || pkg.root_algorithm != g.root_algorithm
            || c.epoch != 0
        {
            return Err(at(RecordErrorKind::ScopeMismatch, span.start));
        }
        if !seen.insert(id) {
            return Err(at(RecordErrorKind::InvalidValue, span.start));
        }
        kinds |= c.kind_mask;
        out.push(span.bytes.to_vec());
    }
    let covered = kinds & (KIND_JOURNAL | KIND_IDENTITY) == (KIND_JOURNAL | KIND_IDENTITY);
    if seen != required || !covered {
        return Err(at(RecordErrorKind::Incomplete, count_at));
    }
    Ok(out)
}

fn role_packages(r: &mut Reader<'_>, g: &Genesis) -> Result<Vec<RolePackage>, RecordError> {
    let count_at = r.pos();
    let count = r.count(MIN_PACKAGE_BYTES)?;
    if count > MAX_PACKAGES {
        return Err(at(RecordErrorKind::Malformed, count_at));
    }
    let want = required_roles(g);
    let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
    let mut out: Vec<RolePackage> = Vec::new();
    for _ in 0..count {
        let start = r.pos();
        let role = r.u64()?;
        let signer = r.k()?;
        let alg = r.b()?;
        let sig = r.b()?;
        let key = (role, signer);
        if out.last().is_some_and(|p| (p.role, p.signer) >= key) {
            return Err(at(RecordErrorKind::InvalidValue, start));
        }
        let allowed = want.get(&role).copied().unwrap_or(0);
        let n = seen.entry(role).or_insert(0);
        *n = n.saturating_add(1);
        if *n > allowed || !sig_alg_ok(alg.bytes) || sig.bytes.is_empty() {
            return Err(at(RecordErrorKind::InvalidValue, start));
        }
        let by_proposer = signer == g.proposer_key;
        let proposer_role = matches!(role, ROLE_PROPOSER | ROLE_OWNER_POP);
        if by_proposer != proposer_role {
            let kind = if proposer_role {
                RecordErrorKind::ScopeMismatch
            } else {
                RecordErrorKind::InvalidValue
            };
            return Err(at(kind, start.saturating_add(12)));
        }
        if proposer_role && alg.bytes != g.proposer_alg.as_slice() {
            return Err(at(RecordErrorKind::InvalidValue, alg.start));
        }
        out.push(RolePackage {
            role,
            signer,
            sig_alg: alg.bytes.to_vec(),
            sig: sig.bytes.to_vec(),
        });
    }
    if want
        .iter()
        .any(|(role, n)| seen.get(role).copied().unwrap_or(0) < *n)
    {
        return Err(at(RecordErrorKind::Incomplete, count_at));
    }
    Ok(out)
}

fn legacy_proofs(r: &mut Reader<'_>, g: &Genesis) -> Result<Vec<Vec<u8>>, RecordError> {
    let count_at = r.pos();
    let count = r.count(4)?;
    if count != g.legacy_cuts.len() {
        let kind = if count < g.legacy_cuts.len() {
            RecordErrorKind::Incomplete
        } else {
            RecordErrorKind::InvalidValue
        };
        return Err(at(kind, count_at));
    }
    let mut out = Vec::new();
    for cut in &g.legacy_cuts {
        let span = r.b()?;
        let mut inner = Reader::within(span);
        let kind = inner.u64()?;
        let log = inner.d()?;
        if kind != cut.kind || log != cut.log {
            return Err(at(RecordErrorKind::ScopeMismatch, span.start));
        }
        out.push(span.bytes.to_vec());
    }
    Ok(out)
}

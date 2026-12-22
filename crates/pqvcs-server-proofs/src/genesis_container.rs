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
use pqvcs_server_ops::cas::ObjectHasher;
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
    pub(crate) fn recovery_bytes(&self) -> Result<Vec<u8>, RecordError> {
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
    pub(crate) fn roster_bytes(&self) -> Result<Vec<u8>, RecordError> {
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pqvcs_server_foundation::id::Digest48;
    use pqvcs_server_identity::logkeycert_v2::{TAG as CERT_TAG, USAGE_CHECKPOINT};
    use pqvcs_wire::policy::{Policy, Rule, Voter};
    use pqvcs_wire_test_support::wire as e;

    // Feature: m4-server-core, Property AT-A-GEN: genesis container positive and single-field negatives

    const DEFAULT: &[u8] = b"pqvcs-profile-default-v1";
    const DOMAIN: u8 = 0xd0;
    const PROPOSER_KEY: u8 = 0x41;
    const ORIGIN: &[u8] = b"example.org/log";

    pub(crate) fn hasher(bytes: &[u8]) -> Digest48 {
        let mut a = [0u8; 48];
        for (i, b) in bytes.iter().enumerate() {
            a[i % 48] ^= b.wrapping_add(i as u8);
        }
        a[47] ^= bytes.len() as u8;
        Digest48::from_array(a)
    }
    pub(crate) fn composite(pq: u8, trad: u8) -> Vec<u8> {
        let mut public = [vec![pq; 2592], vec![trad; 97]].concat();
        // Keep the uncompressed P-384 point marker valid for Key_ID derivation.
        public[2592] = 4;
        [e::b(ALG_COMPOSITE_RFC), e::b(&public)].concat()
    }
    pub(crate) fn strict(fill: u8) -> Vec<u8> {
        [e::b(ALG_STRICT), e::b(&vec![fill; 2592])].concat()
    }

    #[derive(Clone)]
    pub(crate) struct Rec(pub(crate) Vec<(&'static str, Vec<u8>)>);
    impl Rec {
        fn bytes(&self) -> Vec<u8> {
            self.0.iter().flat_map(|(_, v)| v.clone()).collect()
        }
        fn with(&self, name: &str, value: Vec<u8>) -> Rec {
            let mut out = self.clone();
            out.0.iter_mut().find(|(n, _)| *n == name).unwrap().1 = value;
            out
        }
    }

    fn cert(kind_mask: u64, domain: u8, key: u8) -> Vec<u8> {
        let payload = [
            CERT_TAG.to_vec(),
            e::d(domain),
            e::u(2),
            e::b(b""),
            e::u(kind_mask),
            e::b(DEFAULT),
            e::k(0x61),
            e::b(DEFAULT),
            e::u(USAGE_CHECKPOINT),
            e::b(b"sha384"),
            e::k(key),
            e::b(ALG_COMPOSITE_RFC),
            e::b(&vec![key; 2689]),
            e::u(1_000),
            e::u(2_000),
            e::u(0),
            e::b(b""),
            e::u(0),
        ]
        .concat();
        [
            e::b(&payload),
            e::b(ALG_COMPOSITE_RFC),
            e::b(b""),
            e::b(&[0x77; 64]),
        ]
        .concat()
    }
    fn cert_id(package: &[u8]) -> Vec<u8> {
        let payload = Reader::new(package).b().unwrap().bytes;
        e::b(hasher(payload).as_bytes())
    }

    fn operator(id: u8, notes: &[&[u8]], strict_pk: Vec<u8>, monitor: Vec<u8>) -> Vec<u8> {
        let notes: Vec<Vec<u8>> = notes.iter().map(|n| e::b(n)).collect();
        [e::d(id), e::list(&notes), e::b(&strict_pk), e::b(&monitor)].concat()
    }
    fn roster(origin: &[u8]) -> Vec<u8> {
        let ops = vec![
            operator(1, &[b"n1+aa"], strict(0x81), composite(0x91, 0x91)),
            operator(2, &[b"n2+bb"], strict(0x82), composite(0x92, 0x92)),
            operator(3, &[b"n3+cc"], strict(0x83), composite(0x93, 0x93)),
            operator(4, &[b"n4+dd"], strict(0x84), composite(0x94, 0x94)),
        ];
        [
            e::d(0x50),
            e::b(origin),
            e::u(0),
            e::u(1),
            e::u(3),
            e::list(&ops),
        ]
        .concat()
    }

    fn admin_keys() -> [Vec<u8>; 2] {
        [composite(0x21, 0x21), composite(0x22, 0x22)]
    }
    fn policy(voters: Vec<Voter>, threshold: u64, wait: bool, domain: u8, key: u8) -> Vec<u8> {
        Policy {
            domain: [domain; 16],
            repo: None,
            epoch: 0,
            previous: Vec::new(),
            proposer_account: [0x40; 16],
            proposer_key: [key; 48],
            update_threshold: threshold,
            voters,
            e5_human: 1,
            e5_agent: 2,
            wait_enabled: wait,
            max_requests: 8,
            request_lifetime_ms: 3_600_000,
            rules: vec![Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 1,
            }],
        }
        .encode()
        .unwrap()
    }
    fn managed_policy() -> Vec<u8> {
        let voters = admin_keys()
            .into_iter()
            .zip([1u8, 2])
            .map(|(k, a)| Voter {
                account: [a; 16],
                typed_pk: k,
                role: 1,
            })
            .collect();
        policy(voters, 2, false, DOMAIN, PROPOSER_KEY)
    }
    fn recovery_managed() -> Vec<u8> {
        let admins: Vec<Vec<u8>> = admin_keys()
            .iter()
            .zip([1u8, 2])
            .map(|(k, a)| [e::d(a), e::b(k)].concat())
            .collect();
        [
            e::u(2),
            e::u(2),
            e::u(1),
            e::list(&admins),
            e::b(b""),
            e::b(b""),
        ]
        .concat()
    }

    pub(crate) struct Fx {
        pub(crate) g: Rec,
        pub(crate) root: Vec<u8>,
        pub(crate) certs: Vec<Vec<u8>>,
        pub(crate) pkgs: Vec<Vec<u8>>,
        pub(crate) legacy: Vec<Vec<u8>>,
    }
    fn pkg(role: u64, signer: u8, alg: &[u8]) -> Vec<u8> {
        [e::u(role), e::k(signer), e::b(alg), e::b(&[0x55; 32])].concat()
    }
    fn genesis_rec(certs: &[Vec<u8>]) -> Rec {
        let mut ids: Vec<Vec<u8>> = certs.iter().map(|c| cert_id(c)).collect();
        ids.sort();
        ids.dedup();
        // proposer public = pq(2592) || trad(97) so the ML-DSA and ECDSA parts differ
        let public = [vec![0x41u8; 2592], vec![0x42u8; 97]].concat();
        let proposer = [e::b(ALG_COMPOSITE_RFC), e::b(&public)].concat();
        Rec(vec![
            ("tag", authority_event::TAG.to_vec()),
            ("type", e::u(0)),
            ("domain", e::d(DOMAIN)),
            ("seq", e::u(0)),
            ("prev", e::b(b"")),
            ("journalLog", e::d(0x01)),
            ("identityLog", e::d(0x02)),
            ("logProfile", e::b(DEFAULT)),
            ("nativeHash", e::b(b"sha384")),
            ("rootProfile", e::b(DEFAULT)),
            ("rootAlgorithm", e::b(ALG_COMPOSITE_RFC)),
            ("rootKeyBytes", e::b(&[0x60; 60])),
            ("rootKeyID", e::k(0x61)),
            ("regionTag", e::b(b"us-east-1")),
            ("recoveryPolicy", e::b(&recovery_managed())),
            ("initialRepoPolicy", e::b(&managed_policy())),
            ("bootstrapCerts", e::list(&ids)),
            ("publicationOrigin", e::b(ORIGIN)),
            (
                "witnessPolicyDigest",
                e::b(hasher(&roster(ORIGIN)).as_bytes()),
            ),
            ("minAuthWriteVersion", e::u(2)),
            ("legacyCuts", e::list(&[])),
            ("closedAtMs", e::u(1_700_000_000_000)),
            ("initialOwner", e::d(0x40)),
            ("proposerKey", e::k(PROPOSER_KEY)),
            ("proposerTypedPK", e::b(&proposer)),
            ("rosterEpoch", e::u(0)),
            ("roster", e::b(&roster(ORIGIN))),
            ("storageRole", e::u(1)),
        ])
    }
    pub(crate) fn fixture() -> Fx {
        let certs = vec![cert(KIND_IDENTITY | KIND_JOURNAL, DOMAIN, 0x30)];
        Fx {
            g: genesis_rec(&certs),
            root: [e::b(ALG_COMPOSITE_RFC), e::b(b""), e::b(&[0x66; 64])].concat(),
            certs,
            pkgs: vec![
                pkg(2, PROPOSER_KEY, ALG_COMPOSITE_RFC),
                pkg(3, 0x71, ALG_STRICT),
                pkg(3, 0x72, ALG_STRICT),
                pkg(4, PROPOSER_KEY, ALG_COMPOSITE_RFC),
            ],
            legacy: Vec::new(),
        }
    }
    impl Fx {
        pub(crate) fn bytes(&self) -> Vec<u8> {
            let mut certs = self.certs.clone();
            certs.sort();
            [
                e::b(&self.g.bytes()),
                e::b(&self.root),
                e::list(&certs.iter().map(|c| e::b(c)).collect::<Vec<_>>()),
                e::list(&self.pkgs),
                e::list(&self.legacy.iter().map(|l| e::b(l)).collect::<Vec<_>>()),
            ]
            .concat()
        }
        pub(crate) fn decode(&self) -> Result<GenesisContainer, RecordError> {
            GenesisContainer::decode(&self.bytes(), &ProfileSet::all(), &hasher)
        }
        pub(crate) fn with_g(mut self, name: &str, value: Vec<u8>) -> Self {
            self.g = self.g.with(name, value);
            self
        }
        /// Offset of the cert list count, the root-package end and so on.
        fn lists_at(&self) -> (usize, usize, usize) {
            let certs = 4 + self.g.bytes().len() + 4 + self.root.len();
            let mut sorted = self.certs.clone();
            sorted.sort();
            let pkgs = certs + 4 + sorted.iter().map(|c| 4 + c.len()).sum::<usize>();
            let legacy = pkgs + 4 + self.pkgs.iter().map(Vec::len).sum::<usize>();
            (certs, pkgs, legacy)
        }
    }
    fn refused(f: &Fx) -> RecordError {
        f.decode().unwrap_err()
    }
    fn err(kind: RecordErrorKind, offset: usize) -> RecordError {
        RecordError::new(kind, offset)
    }

    #[test]
    fn managed_container_roundtrips() {
        let f = fixture();
        let c = f.decode().unwrap();
        assert_eq!(c.encode().unwrap(), f.bytes());
        assert_eq!(c.packages.len(), 4);
        assert_eq!(c.cert_packages.len(), 1);
        assert_eq!(c.body().unwrap().initial_owner, [0x40; 16]);
        let again = GenesisContainer::decode(&c.encode().unwrap(), &ProfileSet::all(), &hasher);
        assert_eq!(again.unwrap(), c);
    }

    #[test]
    fn personal_container_with_notice_needs_roles_5_6_and_11() {
        let recovery = composite(0x23, 0x23);
        let notice = composite(0x24, 0x24);
        let personal = [
            e::u(1),
            e::u(0),
            e::u(0),
            e::list(&[]),
            e::b(&recovery),
            e::b(&notice),
        ]
        .concat();
        let voter = Voter {
            account: [3; 16],
            typed_pk: recovery,
            role: 2,
        };
        let f = fixture().with_g("recoveryPolicy", e::b(&personal)).with_g(
            "initialRepoPolicy",
            e::b(&policy(vec![voter], 1, true, DOMAIN, PROPOSER_KEY)),
        );
        let mut f = f;
        f.pkgs = vec![
            pkg(2, PROPOSER_KEY, ALG_COMPOSITE_RFC),
            pkg(4, PROPOSER_KEY, ALG_COMPOSITE_RFC),
            pkg(5, 0x73, ALG_STRICT),
            pkg(6, 0x73, ALG_STRICT),
            pkg(11, 0x74, ALG_STRICT),
        ];
        f.decode().unwrap();
        // drop the notice PoP: Incomplete at the package list count
        let mut missing = fixture_personal(&f);
        missing.pkgs.pop();
        assert_eq!(
            refused(&missing),
            err(RecordErrorKind::Incomplete, missing.lists_at().1)
        );
    }
    fn fixture_personal(f: &Fx) -> Fx {
        Fx {
            g: f.g.clone(),
            root: f.root.clone(),
            certs: f.certs.clone(),
            pkgs: f.pkgs.clone(),
            legacy: f.legacy.clone(),
        }
    }

    #[test]
    fn omitted_required_detached_object_is_refused() {
        let mut f = fixture();
        f.certs.clear();
        assert_eq!(
            refused(&f),
            err(RecordErrorKind::Incomplete, f.lists_at().0)
        );
        let mut f = fixture();
        f.pkgs.remove(1); // one of the two role-3 admin packages
        assert_eq!(
            refused(&f),
            err(RecordErrorKind::Incomplete, f.lists_at().1)
        );
        let mut f = fixture();
        f.pkgs.retain(|p| p.get(7) != Some(&4)); // no owner PoP (role 4)
        assert_eq!(
            refused(&f),
            err(RecordErrorKind::Incomplete, f.lists_at().1)
        );
        // the journal kind is not covered by any certificate
        let certs = vec![cert(KIND_IDENTITY, DOMAIN, 0x30)];
        let mut f = fixture();
        f.g = genesis_rec(&certs);
        f.certs = certs;
        assert_eq!(
            refused(&f),
            err(RecordErrorKind::Incomplete, f.lists_at().0)
        );
        // the root package is missing entirely
        let mut bytes = fixture().bytes();
        bytes.truncate(4 + fixture().g.bytes().len());
        assert_eq!(
            GenesisContainer::decode(&bytes, &ProfileSet::all(), &hasher)
                .unwrap_err()
                .kind,
            RecordErrorKind::Truncated
        );
    }

    #[test]
    fn duplicate_zero_and_duplicate_objects_are_refused() {
        let f = fixture();
        let mut doubled = f.bytes();
        let genesis_again = e::b(&f.g.bytes());
        let end = doubled.len();
        doubled.extend(genesis_again);
        assert_eq!(
            GenesisContainer::decode(&doubled, &ProfileSet::all(), &hasher).unwrap_err(),
            err(RecordErrorKind::TrailingBytes, end)
        );
        // a second genesis seq: not zero
        let f = fixture().with_g("seq", e::u(1));
        assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
        // duplicate certificate package
        let mut f = fixture();
        f.certs.push(f.certs[0].clone());
        assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
        // duplicate role package
        let mut f = fixture();
        let dup = f.pkgs[1].clone();
        f.pkgs.insert(2, dup);
        assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
        // surplus package of a role this mode does not take
        let mut f = fixture();
        f.pkgs.push(pkg(5, 0x75, ALG_STRICT));
        assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
    }

    #[test]
    fn certificates_must_belong_to_this_genesis() {
        let mut f = fixture();
        f.certs.push(cert(KIND_IDENTITY, DOMAIN, 0x31));
        let at = f.lists_at().0 + 4;
        let sorted = {
            let mut s = f.certs.clone();
            s.sort();
            s
        };
        let extra = sorted
            .iter()
            .position(|c| *c == f.certs[1])
            .expect("extra cert");
        let offset = at
            + sorted
                .iter()
                .take(extra)
                .map(|c| 4 + c.len())
                .sum::<usize>()
            + 4;
        assert_eq!(refused(&f), err(RecordErrorKind::ScopeMismatch, offset));
        // a certificate for another domain, listed by the genesis
        let certs = vec![cert(KIND_IDENTITY | KIND_JOURNAL, 0xee, 0x30)];
        let mut f = fixture();
        f.g = genesis_rec(&certs);
        f.certs = certs;
        assert_eq!(refused(&f).kind, RecordErrorKind::ScopeMismatch);
    }

    #[test]
    fn template_and_recovery_roster_must_agree() {
        let voters = |threshold, domain, key| {
            let v = admin_keys()
                .into_iter()
                .zip([1u8, 2])
                .map(|(k, a)| Voter {
                    account: [a; 16],
                    typed_pk: k,
                    role: 1,
                })
                .collect();
            e::b(&policy(v, threshold, false, domain, key))
        };
        for (what, bytes) in [
            ("domain", voters(2, 0xee, PROPOSER_KEY)),
            ("proposer key", voters(2, DOMAIN, 0x99)),
        ] {
            let f = fixture().with_g("initialRepoPolicy", bytes);
            assert_eq!(
                refused(&f),
                err(RecordErrorKind::ScopeMismatch, 4),
                "{what}"
            );
        }
        // a voter that is not a recovery admin
        let other = vec![
            Voter {
                account: [1; 16],
                typed_pk: composite(0x21, 0x21),
                role: 1,
            },
            Voter {
                account: [2; 16],
                typed_pk: composite(0x29, 0x29),
                role: 1,
            },
        ];
        let f = fixture().with_g(
            "initialRepoPolicy",
            e::b(&policy(other, 2, false, DOMAIN, PROPOSER_KEY)),
        );
        assert_eq!(refused(&f), err(RecordErrorKind::InvalidValue, 4));
        // waiting enabled without a notice key
        let f = fixture().with_g(
            "initialRepoPolicy",
            e::b(&{
                let v = admin_keys()
                    .into_iter()
                    .zip([1u8, 2])
                    .map(|(k, a)| Voter {
                        account: [a; 16],
                        typed_pk: k,
                        role: 1,
                    })
                    .collect();
                policy(v, 2, true, DOMAIN, PROPOSER_KEY)
            }),
        );
        assert_eq!(refused(&f), err(RecordErrorKind::InvalidValue, 4));
    }

    #[test]
    fn witness_policy_digest_must_hash_the_roster() {
        let f = fixture().with_g("witnessPolicyDigest", e::k(0x30));
        assert_eq!(refused(&f), err(RecordErrorKind::ScopeMismatch, 4));
    }

    #[test]
    fn roster_origin_and_key_disjointness() {
        let f = fixture().with_g("publicationOrigin", e::b(b"example.org/other"));
        assert_eq!(refused(&f), err(RecordErrorKind::ScopeMismatch, 4));
        // roster monitor key reuses a recovery admin's ML-DSA component
        let ops = vec![
            operator(1, &[b"n1+aa"], strict(0x81), composite(0x21, 0x91)),
            operator(2, &[b"n2+bb"], strict(0x82), composite(0x92, 0x92)),
            operator(3, &[b"n3+cc"], strict(0x83), composite(0x93, 0x93)),
        ];
        let reused = [
            e::d(0x50),
            e::b(ORIGIN),
            e::u(0),
            e::u(0),
            e::u(2),
            e::list(&ops),
        ]
        .concat();
        let f = fixture().with_g("roster", e::b(&reused));
        assert_eq!(refused(&f), err(RecordErrorKind::InvalidValue, 4));
    }

    #[test]
    fn role_packages_are_bound_to_the_right_signers() {
        // owner PoP signed by a stranger
        let mut f = fixture();
        f.pkgs[3] = pkg(4, 0x99, ALG_COMPOSITE_RFC);
        f.pkgs.sort();
        assert_eq!(refused(&f).kind, RecordErrorKind::ScopeMismatch);
        // an admin package signed by the proposer key
        let mut f = fixture();
        f.pkgs[1] = pkg(3, PROPOSER_KEY, ALG_COMPOSITE_RFC);
        assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
        // unknown signature algorithm
        let mut f = fixture();
        f.pkgs[1] = pkg(3, 0x71, b"RSA");
        assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
        // packages out of order
        let mut f = fixture();
        f.pkgs.swap(1, 2);
        assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
    }

    #[test]
    fn legacy_proofs_match_the_cuts() {
        let cut = [
            e::u(1),
            e::d(5),
            e::u(10),
            e::id384(0x11),
            e::k(0x12),
            e::k(0x13),
            e::k(0x14),
        ]
        .concat();
        let mut f = fixture().with_g("legacyCuts", e::list(&[cut]));
        assert_eq!(
            refused(&f),
            err(RecordErrorKind::Incomplete, f.lists_at().2)
        );
        f.legacy = vec![[e::u(2), e::d(5), e::b(b"old")].concat()];
        assert_eq!(refused(&f).kind, RecordErrorKind::ScopeMismatch);
        f.legacy = vec![[e::u(1), e::d(5), e::b(b"old")].concat()];
        f.decode().unwrap();
        // a proof with no cut
        let mut f = fixture();
        f.legacy = vec![[e::u(1), e::d(5)].concat()];
        assert_eq!(
            refused(&f),
            err(RecordErrorKind::InvalidValue, f.lists_at().2)
        );
    }

    #[test]
    fn root_package_must_match_the_genesis_root() {
        let mut f = fixture();
        f.root = [e::b(b"other-alg"), e::b(b""), e::b(&[0x66; 64])].concat();
        assert_eq!(refused(&f).kind, RecordErrorKind::ScopeMismatch);
        let mut f = fixture();
        f.root = [e::b(ALG_COMPOSITE_RFC), e::b(b""), e::b(b"")].concat();
        assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
    }
}

//! External pin codec (task 1.71): the independently installed trust pin.
//!
//! ```text
//! pin = U(1) || D(domain) || ID(genesisPayload) || B(rootProfile) || B(rootAlg)
//!       || B(rootPublic) || K(rootID) || B(nativeHashName) || B(region) || D(owner)
//!       || B(ownerTypedPK) || K(SHA384(recoveryBytes)) || K(SHA384(policyBytes))
//!       || B(origin) || K(SHA384(roster)) || B(publisherNoteVerifierKey)
//!       || U(writeFloor) || U(storageRole) || L(legacyPin)
//! legacyPin = U(kind) || D(log) || K(SHA384(oldPublicConfig)) || K(SHA384(oldPolicyBytes))
//!             || K(SHA384(oldCertEvidence)) || K(SHA384(oldSignedCheckpoint))
//! ```
//!
//! The pin is installed and confirmed independently of the server (design.md
//! "Bootstrap package", external trusted pin file). [`PinFile::check`] consumes
//! a decoded genesis container (task 1.52) and compares every pin field with
//! it byte for byte: a difference is a [`PinMismatch`], never a repin. The
//! legacy list must equal the genesis cuts one for one and each entry must
//! hash the four old items inside the matching legacy proof.
//!
//! Owner and proposer alias by rule: bootstrap requires `initialOwner ==
//! proposerAccount`, so `ownerTypedPK` is the proposer's typed key and the
//! role 2 and role 4 packages are signed by it. A pin that names any other
//! owner key is a substituted owner PoP and fails at role 4
//! (`role4.ownerTypedPK`).
//!
//! Hashing is the caller's SHA-384 ([`ObjectHasher`]). Assumptions where the
//! design is silent: a pin that names SHA-512 as the native hash cannot be
//! checked with the 48-byte hasher and is `NotEnabled` (shortcut: add a wide
//! hasher when a SHA-512 log is qualified); a [`PinMismatch`] offset is the
//! first content byte of the mismatching pin field.
use crate::genesis_container::GenesisContainer;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, TypedId,
};
use pqvcs_server_foundation::wire::{PROFILE_DEFAULT_ID, PROFILE_STRICT_ID};
use pqvcs_server_ops_core::cas::ObjectHasher;
use pqvcs_wire::policy::region_ok;
use pqvcs_wire::signer_roster::Roster;

/// The only pin edition.
pub const EDITION: u64 = 1;
const MIN_LEGACY_PIN_BYTES: usize = 8 + 20 + 4 * 52;

/// One installed legacy pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPin {
    /// Cut kind, 1 to 4.
    pub kind: u64,
    /// Legacy log.
    pub log: [u8; 16],
    /// SHA-384 of `oldPublicConfig`.
    pub config: [u8; 48],
    /// SHA-384 of `oldPolicyBytes`.
    pub policy: [u8; 48],
    /// SHA-384 of `oldCertEvidence`.
    pub cert: [u8; 48],
    /// SHA-384 of `oldSignedCheckpoint`.
    pub checkpoint: [u8; 48],
}

/// A decoded pin file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinFile {
    /// Authority domain.
    pub domain: [u8; 16],
    /// `ID(genesisPayload)`.
    pub genesis: TypedId,
    /// Root profile ID bytes.
    pub root_profile: Vec<u8>,
    /// Root algorithm.
    pub root_alg: Vec<u8>,
    /// Root public bytes.
    pub root_public: Vec<u8>,
    /// Root Key_ID.
    pub root_id: [u8; 48],
    /// Native hash name, `sha384` or `sha512`.
    pub native_hash: Vec<u8>,
    /// RegionTag.
    pub region: Vec<u8>,
    /// Owner account.
    pub owner: [u8; 16],
    /// Owner `typedPK` (`B(alg)||B(public)`).
    pub owner_typed_pk: Vec<u8>,
    /// SHA-384 of the recovery bytes.
    pub recovery: [u8; 48],
    /// SHA-384 of the initial policy bytes.
    pub policy: [u8; 48],
    /// Publication origin.
    pub origin: Vec<u8>,
    /// SHA-384 of the roster bytes.
    pub roster: [u8; 48],
    /// The publisher's exact note verifier key.
    pub publisher_note_key: Vec<u8>,
    /// Minimum authoritative write version.
    pub write_floor: u64,
    /// 1 native-A, 2 native-B.
    pub storage_role: u64,
    /// Legacy pins sorted by `(kind, log)`.
    pub legacy: Vec<LegacyPin>,
}

/// A pin that differs from the genesis it is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinMismatch {
    /// The pin field, or `role4.ownerTypedPK` for a substituted owner PoP.
    pub field: &'static str,
    /// First content byte of that field in the pin file.
    pub offset: usize,
}

/// Offsets of the checkable fields, derived from the canonical encoding.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct Offsets {
    #[doc(hidden)]
    pub domain: usize,
    #[doc(hidden)]
    pub genesis: usize,
    #[doc(hidden)]
    pub root_profile: usize,
    #[doc(hidden)]
    pub root_alg: usize,
    #[doc(hidden)]
    pub root_public: usize,
    #[doc(hidden)]
    pub root_id: usize,
    native_hash: usize,
    #[doc(hidden)]
    pub region: usize,
    #[doc(hidden)]
    pub owner: usize,
    #[doc(hidden)]
    pub owner_typed_pk: usize,
    #[doc(hidden)]
    pub recovery: usize,
    #[doc(hidden)]
    pub policy: usize,
    #[doc(hidden)]
    pub origin: usize,
    #[doc(hidden)]
    pub roster: usize,
    #[doc(hidden)]
    pub publisher: usize,
    write_floor: usize,
    #[doc(hidden)]
    pub storage_role: usize,
    #[doc(hidden)]
    pub legacy_count: usize,
    #[doc(hidden)]
    pub legacy: Vec<usize>,
}

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

impl PinFile {
    /// Decodes exactly one pin and enforces every rule visible in the bytes.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.u64_in(&[EDITION])?;
        let domain = r.d()?;
        let genesis = r.id()?;
        let root_profile = r.b()?;
        if root_profile.bytes != PROFILE_DEFAULT_ID && root_profile.bytes != PROFILE_STRICT_ID {
            return Err(invalid(root_profile.start));
        }
        let root_alg = r.b()?;
        let root_public = r.b()?;
        let root_id = r.k()?;
        let native = r.b()?;
        if native.bytes != b"sha384" && native.bytes != b"sha512" {
            return Err(invalid(native.start));
        }
        let region = r.b()?;
        if !region_ok(region.bytes) {
            return Err(invalid(region.start));
        }
        let owner = r.d()?;
        let owner_typed_pk = r.b()?;
        let recovery = r.k()?;
        let policy = r.k()?;
        let origin = r.b()?;
        let roster = r.k()?;
        let publisher = r.b()?;
        let write_floor = r.u64_in(&[2])?;
        let storage_role = r.u64_in(&[1, 2])?;
        for span in [
            &root_alg,
            &root_public,
            &owner_typed_pk,
            &origin,
            &publisher,
        ] {
            if span.bytes.is_empty() {
                return Err(invalid(span.start));
            }
        }
        if genesis.alg.name() != native.bytes {
            return Err(invalid(native.start));
        }

        let count = r.count(MIN_LEGACY_PIN_BYTES)?;
        let mut legacy: Vec<LegacyPin> = Vec::new();
        for _ in 0..count {
            let at = r.pos();
            let kind = r.u64_range(1, 4)?;
            let log = r.d()?;
            if legacy
                .last()
                .is_some_and(|p| (p.kind, p.log) >= (kind, log))
            {
                return Err(invalid(at.saturating_add(7)));
            }
            legacy.push(LegacyPin {
                kind,
                log,
                config: r.k()?,
                policy: r.k()?,
                cert: r.k()?,
                checkpoint: r.k()?,
            });
        }
        r.finish()?;
        Ok(Self {
            domain,
            genesis,
            root_profile: root_profile.bytes.to_vec(),
            root_alg: root_alg.bytes.to_vec(),
            root_public: root_public.bytes.to_vec(),
            root_id,
            native_hash: native.bytes.to_vec(),
            region: region.bytes.to_vec(),
            owner,
            owner_typed_pk: owner_typed_pk.bytes.to_vec(),
            recovery,
            policy,
            origin: origin.bytes.to_vec(),
            roster,
            publisher_note_key: publisher.bytes.to_vec(),
            write_floor,
            storage_role,
            legacy,
        })
    }

    #[doc(hidden)]
    pub fn build(&self) -> Result<(Vec<u8>, Offsets), RecordError> {
        let mut out = Vec::new();
        let mut at = Offsets::default();
        put_u64(&mut out, EDITION);
        let field = |out: &mut Vec<u8>, bytes: &[u8]| -> Result<usize, RecordError> {
            put_b(out, bytes)?;
            Ok(out.len().saturating_sub(bytes.len()))
        };
        at.domain = field(&mut out, &self.domain)?;
        at.genesis = out
            .len()
            .saturating_add(8)
            .saturating_add(self.genesis.alg.name().len());
        put_id(&mut out, &self.genesis)?;
        at.root_profile = field(&mut out, &self.root_profile)?;
        at.root_alg = field(&mut out, &self.root_alg)?;
        at.root_public = field(&mut out, &self.root_public)?;
        at.root_id = field(&mut out, &self.root_id)?;
        at.native_hash = field(&mut out, &self.native_hash)?;
        at.region = field(&mut out, &self.region)?;
        at.owner = field(&mut out, &self.owner)?;
        at.owner_typed_pk = field(&mut out, &self.owner_typed_pk)?;
        at.recovery = field(&mut out, &self.recovery)?;
        at.policy = field(&mut out, &self.policy)?;
        at.origin = field(&mut out, &self.origin)?;
        at.roster = field(&mut out, &self.roster)?;
        at.publisher = field(&mut out, &self.publisher_note_key)?;
        at.write_floor = out.len().saturating_add(7);
        put_u64(&mut out, self.write_floor);
        at.storage_role = out.len().saturating_add(7);
        put_u64(&mut out, self.storage_role);
        at.legacy_count = out.len();
        put_n(&mut out, self.legacy.len())?;
        for p in &self.legacy {
            at.legacy.push(out.len());
            put_u64(&mut out, p.kind);
            put_b(&mut out, &p.log)?;
            for digest in [&p.config, &p.policy, &p.cert, &p.checkpoint] {
                put_b(&mut out, digest)?;
            }
        }
        Ok((out, at))
    }

    /// Canonical bytes; refuses anything `decode` would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let (bytes, _) = self.build()?;
        if Self::decode(&bytes)? != *self {
            return Err(invalid(0));
        }
        Ok(bytes)
    }

    /// Compares the pin with a decoded genesis container. The first
    /// difference is returned; nothing is installed or repinned.
    pub fn check<H: ObjectHasher>(
        &self,
        c: &GenesisContainer,
        hasher: &H,
    ) -> Result<(), PinMismatch> {
        let (_, at) = self.build().map_err(|_| PinMismatch {
            field: "pin",
            offset: 0,
        })?;
        let miss = |field, offset| PinMismatch { field, offset };
        let g = c.body().map_err(|_| miss("genesis", at.genesis))?;
        let hash = |bytes: &[u8]| hasher.digest(bytes).to_array();
        let proposer = {
            let mut t = Vec::new();
            put_b(&mut t, &g.proposer_alg).map_err(|_| miss("ownerTypedPK", at.owner_typed_pk))?;
            put_b(&mut t, &g.proposer_public)
                .map_err(|_| miss("ownerTypedPK", at.owner_typed_pk))?;
            t
        };
        let profile = match g.root_profile {
            Profile::Default => PROFILE_DEFAULT_ID,
            Profile::Strict => PROFILE_STRICT_ID,
        };

        if self.domain != c.event.domain {
            return Err(miss("domain", at.domain));
        }
        if self.native_hash != g.native_hash {
            return Err(miss("nativeHashName", at.native_hash));
        }
        let recovery = c
            .recovery_bytes()
            .map_err(|_| miss("recovery", at.recovery))?;
        let roster_bytes = c.roster_bytes().map_err(|_| miss("roster", at.roster))?;
        if self.genesis.alg != HashAlg::Sha384 {
            return Err(PinMismatch {
                field: "genesisPayload",
                offset: at.genesis,
            });
        }
        if self.genesis.digest != hash(&c.genesis) {
            return Err(miss("genesisPayload", at.genesis));
        }
        if self.root_profile != profile {
            return Err(miss("rootProfile", at.root_profile));
        }
        if self.root_alg != g.root_algorithm {
            return Err(miss("rootAlg", at.root_alg));
        }
        if self.root_public != g.root_key_bytes {
            return Err(miss("rootPublic", at.root_public));
        }
        if self.root_id != g.root_key_id {
            return Err(miss("rootID", at.root_id));
        }
        if self.region != g.region_tag {
            return Err(miss("region", at.region));
        }
        if self.owner != g.initial_owner {
            return Err(miss("owner", at.owner));
        }
        if self.owner_typed_pk != proposer {
            return Err(miss("role4.ownerTypedPK", at.owner_typed_pk));
        }
        if self.recovery != hash(&recovery) {
            return Err(miss("recovery", at.recovery));
        }
        if self.policy != hash(&g.initial_repo_policy) {
            return Err(miss("policy", at.policy));
        }
        if self.origin != g.publication_origin {
            return Err(miss("origin", at.origin));
        }
        if self.roster != hash(&roster_bytes) {
            return Err(miss("roster", at.roster));
        }
        let roster = Roster::decode(&roster_bytes).map_err(|_| miss("roster", at.roster))?;
        if roster.check_publisher(&self.publisher_note_key).is_err() {
            return Err(miss("publisher", at.publisher));
        }
        if self.write_floor != g.min_auth_write_version {
            return Err(miss("writeFloor", at.write_floor));
        }
        if self.storage_role != g.storage_role {
            return Err(miss("storageRole", at.storage_role));
        }
        self.check_legacy(c, &at, &hash)
    }

    fn check_legacy(
        &self,
        c: &GenesisContainer,
        at: &Offsets,
        hash: &dyn Fn(&[u8]) -> [u8; 48],
    ) -> Result<(), PinMismatch> {
        let g = c.body().map_err(|_| PinMismatch {
            field: "legacyPin",
            offset: at.legacy_count,
        })?;
        let list = PinMismatch {
            field: "legacyPin",
            offset: at.legacy_count,
        };
        if self.legacy.len() != g.legacy_cuts.len() || self.legacy.len() != c.legacy_proofs.len() {
            return Err(list);
        }
        for (i, ((pin, cut), proof)) in self
            .legacy
            .iter()
            .zip(&g.legacy_cuts)
            .zip(&c.legacy_proofs)
            .enumerate()
        {
            let here = PinMismatch {
                field: "legacyPin",
                offset: at.legacy.get(i).copied().unwrap_or(at.legacy_count),
            };
            if pin.kind != cut.kind || pin.log != cut.log {
                return Err(here);
            }
            let items = proof_items(proof).ok_or(here)?;
            let want = [&pin.config, &pin.checkpoint, &pin.cert, &pin.policy];
            if items.iter().zip(want).any(|(item, d)| hash(item) != *d) {
                return Err(here);
            }
        }
        Ok(())
    }
}

/// `oldPublicConfig`, `oldSignedCheckpoint`, `oldCertEvidence`,
/// `oldPolicyBytes` of a legacy proof, in wire order.
#[doc(hidden)]
pub fn proof_items(proof: &[u8]) -> Option<[&[u8]; 4]> {
    let mut r = Reader::new(proof);
    r.u64().ok()?;
    r.d().ok()?;
    let config = r.b().ok()?.bytes;
    let checkpoint = r.b().ok()?.bytes;
    let cert = r.b().ok()?.bytes;
    let policy = r.b().ok()?.bytes;
    Some([config, checkpoint, cert, policy])
}

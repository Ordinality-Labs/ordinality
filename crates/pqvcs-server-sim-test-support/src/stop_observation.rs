//! Shared deterministic `TEST_ONLY_*` seed fixtures for independent stop-observation tests.

use std::sync::LazyLock;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, SignedHeader, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation::storage::{StorageFs, StorageObjectMetadata};
use pqvcs_server_hosted::stop_observation::{
    IndependentStopObservation, ObservedStopInput, StopObservationPin, StopObservationSignFailure,
    StopObservationSigner, StopObservationVerifier,
};
use pqvcs_server_hosted::stop_observation::{StopObservationLimits, StopObservationPaths};
use pqvcs_server_proofs::intake_fence::TICKET_CONTEXT;
use pqvcs_wire::signer_roster::{Operator, Roster};

pub const DOMAIN: [u8; 16] = [0xd0; 16];
pub const ACCOUNT: [u8; 16] = [0xa0; 16];
pub const LINEAGE: [u8; 16] = [0x11; 16];
pub const OPERATOR: [u8; 16] = [0x77; 16];

pub use super::b;

pub fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

pub fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

pub use super::encoding::native_digest;

pub fn key_id(algorithm: &[u8], public: &[u8]) -> [u8; 48] {
    let digest = sha384(&[b(algorithm), b(public)].concat());
    let mut out = [0; 48];
    out.copy_from_slice(&digest);
    out
}

pub fn typed_strict(public: &[u8]) -> Vec<u8> {
    [b(b"ML-DSA-87"), b(public)].concat()
}

/// Public `TEST_ONLY_*` ML-DSA-87 monitor signing seed for stop-observation
/// tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STOP_MONITOR_SEED: [u8; 32] = [0x51; 32];

/// Public `TEST_ONLY_*` ML-DSA-87 strict operator key seed for stop-observation
/// tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STOP_STRICT_SEED: [u8; 32] = [0x52; 32];

/// Public `TEST_ONLY_*` ML-DSA-87 secondary monitor signing seed for unpinned
/// signer rejection tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STOP_OTHER_MONITOR_SEED: [u8; 32] = [0x53; 32];

/// Public `TEST_ONLY_*` ML-DSA-87 secondary strict operator key seed for
/// unpinned signer rejection tests. Zero security value — never use outside tests.
pub const TEST_ONLY_STOP_OTHER_STRICT_SEED: [u8; 32] = [0x54; 32];

#[derive(Clone)]
pub struct MonitorFixture {
    pub pair: PqdsaKeyPair,
    pub public: Vec<u8>,
    pub roster: Roster,
    pub pin: StopObservationPin,
    pub profiles: ProfileSet,
}

static DEFAULT_MONITOR_FIXTURE: LazyLock<MonitorFixture> = LazyLock::new(|| {
    MonitorFixture::from_seeds(&TEST_ONLY_STOP_MONITOR_SEED, &TEST_ONLY_STOP_STRICT_SEED)
});

static OTHER_MONITOR_FIXTURE: LazyLock<MonitorFixture> = LazyLock::new(|| {
    MonitorFixture::from_seeds(
        &TEST_ONLY_STOP_OTHER_MONITOR_SEED,
        &TEST_ONLY_STOP_OTHER_STRICT_SEED,
    )
});

impl MonitorFixture {
    pub fn from_seeds(monitor_seed: &[u8; 32], strict_seed: &[u8; 32]) -> Self {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, monitor_seed)
            .expect("load monitor key from static seed");
        let public = pair.public_key().as_ref().to_vec();
        let strict_pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, strict_seed)
            .expect("load strict key from static seed");
        let strict_public = strict_pair.public_key().as_ref().to_vec();
        let roster = Roster {
            log: [8; 16],
            origin: b"monitor.example/test".to_vec(),
            epoch: 0,
            f: 0,
            q: 1,
            operators: vec![Operator {
                id: OPERATOR,
                note_keys: vec![b"note-key".to_vec()],
                strict_pk: Some(typed_strict(&strict_public)),
                monitor_pk: typed_strict(&public),
            }],
        };
        let roster_bytes = roster.encode().expect("valid test roster");
        let key_id = key_id(b"ML-DSA-87", &public);
        let pin = StopObservationPin {
            domain: DOMAIN,
            operator: OPERATOR,
            roster_epoch: 0,
            roster_digest: sha384(&roster_bytes).try_into().expect("sha384 width"),
            native_hash: HashAlg::Sha384,
            header: SignedHeader {
                profile: Profile::Strict,
                algorithm: b"ML-DSA-87".to_vec(),
                key_ids: vec![key_id],
                profile_offset: TICKET_CONTEXT.len() + 4,
            },
        };
        Self {
            pair,
            public,
            roster,
            pin,
            profiles: ProfileSet::all(),
        }
    }

    pub fn new() -> Self {
        DEFAULT_MONITOR_FIXTURE.clone()
    }

    pub fn other() -> Self {
        OTHER_MONITOR_FIXTURE.clone()
    }

    pub fn signer(&self) -> impl StopObservationSigner + '_ {
        move |_algorithm: &[u8], payload: &[u8]| {
            let mut signature = vec![0u8; 4_627];
            self.pair
                .sign(payload, &mut signature)
                .map_err(|_| StopObservationSignFailure)?;
            Ok(signature)
        }
    }

    pub fn verifier(&self) -> impl StopObservationVerifier + '_ {
        move |_algorithm: &[u8], payload: &[u8], signature: &[u8]| {
            UnparsedPublicKey::new(&ML_DSA_87, self.public.as_slice())
                .verify(payload, signature)
                .is_ok()
        }
    }
}

pub struct TestKeys;

impl pqvcs_server_identity::identity_replay::KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        Some(key_id(algorithm, public))
    }
}

pub fn paths(prefix: &str) -> StopObservationPaths {
    StopObservationPaths::new(
        path(&format!("{prefix}/state.bin")),
        path(&format!("{prefix}/preimages")),
        path(&format!("{prefix}/tickets")),
    )
    .expect("distinct test paths")
}

pub fn input(fill: u8) -> ObservedStopInput {
    ObservedStopInput {
        account: ACCOUNT,
        lineage: LINEAGE,
        stop_payload: vec![fill; 128],
        packages: vec![vec![0x40, fill, 1], vec![0x40, fill, 2]],
        issue_j_head: TypedId::sha384_filled(0x31),
        policy: TypedId::sha384_filled(0x32),
    }
}

pub struct CorruptRead<'a, S> {
    pub inner: &'a mut S,
    pub path: StoragePath,
    pub offset: usize,
}

impl<S: StorageFs> StorageFs for CorruptRead<'_, S> {
    fn max_read_bytes(&self) -> usize {
        self.inner.max_read_bytes()
    }
    fn max_object_bytes(&self) -> usize {
        self.inner.max_object_bytes()
    }
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let count = self.inner.read_at(path, offset, buf)?;
        if path == &self.path {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            if (start..start.saturating_add(count)).contains(&self.offset) {
                buf[self.offset - start] ^= 1;
            }
        }
        Ok(count)
    }
    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }
    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }
    super::storage::delegate_storage_fs!(publish => self.inner);
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

pub fn bootstrap<'a>(
    fs: &'a mut pqvcs_server_sim_fs::SimFs,
    fixture: &MonitorFixture,
    prefix: &str,
) -> IndependentStopObservation<&'a mut pqvcs_server_sim_fs::SimFs> {
    IndependentStopObservation::bootstrap(
        fs,
        paths(prefix),
        fixture.pin.clone(),
        StopObservationLimits::default(),
        &fixture.roster,
        &fixture.profiles,
        &TestKeys,
    )
    .expect("bootstrap monitor")
}

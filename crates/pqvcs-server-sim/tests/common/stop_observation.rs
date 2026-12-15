//! Shared runtime-key fixtures for independent stop-observation tests.

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
};
use pqvcs_server_core::rec_codec::{HashAlg, SignedHeader, TypedId};
use pqvcs_server_core::signer_roster::{Operator, Roster};
use pqvcs_server_core::{
    IndependentStopObservation, ObservedStopInput, Profile, ProfileSet, StopObservationPin,
    StopObservationSignFailure, StopObservationSigner, StopObservationVerifier, StoragePath,
    TICKET_CONTEXT,
};
use pqvcs_server_core::{
    PublishMode, PublishReceipt, StorageFailure, StorageFs, StorageObjectMetadata,
};
use pqvcs_server_core::{StopObservationLimits, StopObservationPaths};

pub const DOMAIN: [u8; 16] = [0xd0; 16];
pub const ACCOUNT: [u8; 16] = [0xa0; 16];
pub const LINEAGE: [u8; 16] = [0x11; 16];
pub const OPERATOR: [u8; 16] = [0x77; 16];

pub fn b(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

pub fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

pub fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

pub fn native_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    let alg = match algorithm {
        b"sha384" => &digest::SHA384,
        b"sha512" => &digest::SHA512,
        _ => return None,
    };
    Some(digest::digest(alg, bytes).as_ref().to_vec())
}

pub fn key_id(algorithm: &[u8], public: &[u8]) -> [u8; 48] {
    let digest = sha384(&[b(algorithm), b(public)].concat());
    let mut out = [0; 48];
    out.copy_from_slice(&digest);
    out
}

pub fn typed_strict(public: &[u8]) -> Vec<u8> {
    [b(b"ML-DSA-87"), b(public)].concat()
}

pub fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

pub struct MonitorFixture {
    pub pair: PqdsaKeyPair,
    pub public: Vec<u8>,
    pub roster: Roster,
    pub pin: StopObservationPin,
    pub profiles: ProfileSet,
}

impl MonitorFixture {
    pub fn new() -> Self {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("generate monitor key");
        let public = pair.public_key().as_ref().to_vec();
        let strict_pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("generate strict key");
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

impl pqvcs_server_core::identity_replay::KeyIdDerivation for TestKeys {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        Some(key_id(algorithm, public))
    }
}

pub fn paths(prefix: &str) -> StopObservationPaths {
    StopObservationPaths::new(
        path(&format!("{prefix}/state.bin")),
        path(&format!("{prefix}/preimages")),
        path(&format!("{prefix}/tickets")),
        path(&format!("{prefix}/responses")),
    )
    .expect("distinct test paths")
}

pub fn input(fill: u8) -> ObservedStopInput {
    ObservedStopInput {
        account: ACCOUNT,
        lineage: LINEAGE,
        stop_payload: vec![fill; 128],
        packages: vec![vec![0x40, fill, 1], vec![0x40, fill, 2]],
        issue_j_head: id(0x31),
        policy: id(0x32),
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
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.inner.publish(path, bytes, mode)
    }
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

pub fn bootstrap<'a>(
    fs: &'a mut pqvcs_server_sim::SimFs,
    fixture: &MonitorFixture,
    prefix: &str,
) -> IndependentStopObservation<&'a mut pqvcs_server_sim::SimFs> {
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

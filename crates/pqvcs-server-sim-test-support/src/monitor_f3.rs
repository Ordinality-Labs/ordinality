//! Deterministic `TEST_ONLY_*` seed fixtures for independent monitor/F3 tests.

use std::sync::LazyLock;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, SignedHeader, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_hosted::monitor_f3::{
    F3Ack, IndependentMonitorF3, KeyUseObservation, MonitorF3Paths, MonitorF3Pin, ObservedKey,
    F3_ACK_CONTEXT,
};

pub const DOMAIN: [u8; 16] = [0xd3; 16];
pub const ACCOUNT: [u8; 16] = [0xa3; 16];
pub const OPERATOR: [u8; 16] = [0x73; 16];

pub fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

pub fn paths(prefix: &str) -> MonitorF3Paths {
    MonitorF3Paths::new(
        path(&format!("{prefix}/state.bin")),
        path(&format!("{prefix}/alerts")),
        path(&format!("{prefix}/clearances")),
        path(&format!("{prefix}/forks")),
    )
    .expect("distinct monitor-f3 test paths")
}

pub use super::encoding::native_digest;

pub fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

pub fn typed_id(bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(bytes),
    }
}

pub use super::b;

pub fn key_id(algorithm: &[u8], public: &[u8]) -> [u8; 48] {
    sha384(&[b(algorithm), b(public)].concat())
        .try_into()
        .expect("sha384 width")
}

pub fn header_for(public: &[u8]) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key_id(b"ML-DSA-87", public)],
        profile_offset: F3_ACK_CONTEXT.len() + 4,
    }
}

pub fn sign(pair: &PqdsaKeyPair, payload: &[u8]) -> Vec<u8> {
    let mut signature = vec![0u8; 4_627];
    pair.sign(payload, &mut signature).expect("test signature");
    signature
}

pub fn verifies(public: &[u8], payload: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ML_DSA_87, public)
        .verify(payload, signature)
        .is_ok()
}

/// Public `TEST_ONLY_*` ML-DSA-87 monitor key seed for F3 tests.
/// Zero security value — never use outside tests.
pub const TEST_ONLY_F3_MONITOR_SEED: [u8; 32] = [0x61; 32];

/// Public `TEST_ONLY_*` ML-DSA-87 acknowledgement key seed for F3 tests.
/// Zero security value — never use outside tests.
pub const TEST_ONLY_F3_ACK_SEED: [u8; 32] = [0x62; 32];

/// Public `TEST_ONLY_*` ML-DSA-87 untrusted ("other") key seed for F3 tests.
/// Zero security value — never use outside tests.
pub const TEST_ONLY_F3_OTHER_SEED: [u8; 32] = [0x63; 32];

#[derive(Clone)]
pub struct F3Fixture {
    pub monitor_pair: PqdsaKeyPair,
    pub monitor_public: Vec<u8>,
    pub ack_pair: PqdsaKeyPair,
    pub ack_public: Vec<u8>,
    pub other_pair: PqdsaKeyPair,
    pub other_public: Vec<u8>,
    pub pin: MonitorF3Pin,
    pub profiles: ProfileSet,
}

static DEFAULT_F3_FIXTURE: LazyLock<F3Fixture> = LazyLock::new(|| {
    let monitor_pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &TEST_ONLY_F3_MONITOR_SEED)
        .expect("load monitor key from static seed");
    let monitor_public = monitor_pair.public_key().as_ref().to_vec();
    let ack_pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &TEST_ONLY_F3_ACK_SEED)
        .expect("load ack key from static seed");
    let ack_public = ack_pair.public_key().as_ref().to_vec();
    let other_pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &TEST_ONLY_F3_OTHER_SEED)
        .expect("load other key from static seed");
    let other_public = other_pair.public_key().as_ref().to_vec();
    let pin = MonitorF3Pin {
        domain: DOMAIN,
        operator: OPERATOR,
        roster_epoch: 0,
        native_hash: HashAlg::Sha384,
        monitor_header: header_for(&monitor_public),
        trusted_ack_headers: vec![header_for(&ack_public)],
    };
    F3Fixture {
        monitor_pair,
        monitor_public,
        ack_pair,
        ack_public,
        other_pair,
        other_public,
        pin,
        profiles: ProfileSet::all(),
    }
});

impl F3Fixture {
    pub fn new() -> Self {
        DEFAULT_F3_FIXTURE.clone()
    }

    pub fn ack_verifier(&self) -> impl Fn(&[u8], &[u8], &[u8]) -> bool + '_ {
        move |payload, _algorithm, signature| verifies(&self.ack_public, payload, signature)
    }

    pub fn other_verifier(&self) -> impl Fn(&[u8], &[u8], &[u8]) -> bool + '_ {
        move |payload, _algorithm, signature| verifies(&self.other_public, payload, signature)
    }

    pub fn signed_ack(&self, alert: &TypedId, unexpected_key: [u8; 48]) -> Vec<u8> {
        let ack = F3Ack {
            header: header_for(&self.ack_public),
            domain: DOMAIN,
            alert: alert.clone(),
            unexpected_key,
        };
        let payload = ack.encode().expect("ack payload");
        let signature = sign(&self.ack_pair, &payload);
        ack.encode_signed(&signature).expect("signed ack")
    }

    pub fn untrusted_ack(&self, alert: &TypedId, unexpected_key: [u8; 48]) -> Vec<u8> {
        let ack = F3Ack {
            header: header_for(&self.other_public),
            domain: DOMAIN,
            alert: alert.clone(),
            unexpected_key,
        };
        let payload = ack.encode().expect("ack payload");
        let signature = sign(&self.other_pair, &payload);
        ack.encode_signed(&signature).expect("signed ack")
    }
}

pub fn bootstrap<'a>(
    fs: &'a mut pqvcs_server_sim_fs::SimFs,
    fixture: &F3Fixture,
    prefix: &str,
) -> IndependentMonitorF3<&'a mut pqvcs_server_sim_fs::SimFs> {
    IndependentMonitorF3::bootstrap(fs, paths(prefix), fixture.pin.clone(), &fixture.profiles)
        .expect("bootstrap monitor-f3")
}

pub fn observation(
    evidence: &[u8],
    verified: Vec<ObservedKey>,
    mut expected: Vec<[u8; 48]>,
    observed_hi_ms: u64,
) -> KeyUseObservation {
    expected.sort();
    expected.dedup();
    let mut verified = verified;
    verified.sort();
    verified.dedup();
    KeyUseObservation {
        account: ACCOUNT,
        subject: typed_id(evidence),
        evidence: evidence.to_vec(),
        verified_keys: verified,
        expected_keys: expected,
        observed_hi_ms,
    }
}

pub fn key(fill: u8) -> ObservedKey {
    ObservedKey {
        key_id: [fill; 48],
        algorithm: b"ML-DSA-87".to_vec(),
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

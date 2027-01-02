//! Client freshness clock fixtures.

use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_governance::client_freshness::{
    ClientFreshnessClock, ClientFreshnessPaths, ClientFreshnessPin, ClientNowSample,
    ContinuityAttestation, IndependentHeadObservation, ObservedPublicationHead,
};

pub const DOMAIN: [u8; 16] = [0xd4; 16];
pub const OPERATOR: [u8; 16] = [0x74; 16];
pub const SOURCE_KEY: [u8; 48] = [0x44; 48];
pub const TIMEBASE: [u8; 16] = [0xb0; 16];
pub const REBOOT_TIMEBASE: [u8; 16] = [0xb1; 16];

pub fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid freshness test path")
}

pub fn paths(prefix: &str) -> ClientFreshnessPaths {
    ClientFreshnessPaths::new(path(&format!("{prefix}/state.bin")))
        .expect("valid freshness state path")
}

pub fn pin() -> ClientFreshnessPin {
    ClientFreshnessPin {
        domain: DOMAIN,
        origin: b"freshness-test-origin".to_vec(),
        roster_hash: [0x52; 48],
        source_operator: OPERATOR,
        source_key: SOURCE_KEY,
        native_hash: HashAlg::Sha384,
        delta_ms: 100,
        max_now_width_ms: 10,
        max_observation_width_ms: 10,
    }
}

pub fn ivl(lo: u64, hi: u64) -> TimeIntervalMs {
    TimeIntervalMs::new(lo, hi).expect("ordered fixture interval")
}

/// Builds a shape-valid exact head. Positions follow the publication tree's
/// adjacent-pair invariant `dependent = anchor + 1` and `size = dependent + 1`.
pub fn head(serial: u64, fill: u8) -> ObservedPublicationHead {
    let anchor_position = serial.saturating_mul(2);
    let dependent_position = anchor_position.saturating_add(1);
    ObservedPublicationHead {
        head: TypedId::sha384_filled(fill),
        serial,
        publication_size: dependent_position.saturating_add(1),
        publication_root: [fill; 32],
        native_size: serial,
        native_root: TypedId::sha384_filled(fill.wrapping_add(1)),
        anchor_position,
        anchor_payload: TypedId::sha384_filled(fill.wrapping_add(2)),
        dependent_position,
        dependent_payload: TypedId::sha384_filled(fill.wrapping_add(3)),
    }
}

pub fn continuity_from(head: &ObservedPublicationHead) -> ContinuityAttestation {
    ContinuityAttestation::VerifiedSuffix {
        prior_serial: head.serial,
        prior_head: head.head.clone(),
    }
}

pub fn observation(
    head: ObservedPublicationHead,
    interval: TimeIntervalMs,
    continuity: ContinuityAttestation,
) -> IndependentHeadObservation {
    let pin = pin();
    IndependentHeadObservation {
        domain: pin.domain,
        origin: pin.origin,
        roster_hash: pin.roster_hash,
        source_operator: OPERATOR,
        source_key: SOURCE_KEY,
        head,
        interval,
        continuity,
    }
}

pub fn now(start_ms: u64, width_ms: u64, monotonic_ms: u64, timebase: [u8; 16]) -> ClientNowSample {
    ClientNowSample {
        interval: ivl(start_ms, start_ms.saturating_add(width_ms)),
        monotonic_ms,
        timebase,
    }
}

pub fn bootstrap<'a>(
    fs: &'a mut pqvcs_server_sim_fs::SimFs,
    pin: &ClientFreshnessPin,
    prefix: &str,
) -> ClientFreshnessClock<&'a mut pqvcs_server_sim_fs::SimFs> {
    ClientFreshnessClock::bootstrap(fs, paths(prefix), pin.clone()).expect("bootstrap freshness")
}

pub fn open<'a>(
    fs: &'a mut pqvcs_server_sim_fs::SimFs,
    pin: &ClientFreshnessPin,
    prefix: &str,
) -> ClientFreshnessClock<&'a mut pqvcs_server_sim_fs::SimFs> {
    ClientFreshnessClock::open(fs, paths(prefix), pin.clone()).expect("open freshness")
}

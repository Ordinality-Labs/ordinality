//! Private steady-state floor and epoch-pin cache for `WitnessQuorumPublisherV2`.

use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_wire::roster_transition::VerifiedRosterEpoch;

use crate::witness_quorum::WitnessQuorumPins;

use super::{WitnessQuorumFloor, WitnessQuorumV2Error, WitnessQuorumV2Pins};

#[derive(Debug, Clone, PartialEq, Eq)]
struct EpochPinsKey {
    epoch: u64,
    roster_digest: [u8; 48],
    transition_id: [u8; 48],
}

#[derive(Debug, Clone)]
struct CachedEpochPins {
    key: EpochPinsKey,
    pins: WitnessQuorumPins,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CachedHeartbeat {
    pub(super) epoch: u64,
    pub(super) size: u64,
    pub(super) receipt_digest: [u8; 48],
    pub(super) heartbeat_serial: u64,
}

#[derive(Debug, Clone)]
pub(super) struct SteadyStateFloorCache {
    pub(super) global_meta: (u64, FenceToken),
    pub(super) global_floor: WitnessQuorumFloor,
    pub(super) epoch_state_meta: (u64, FenceToken),
    pub(super) heartbeat: Option<CachedHeartbeat>,
}

#[derive(Debug, Default)]
pub(super) struct PublisherCache {
    pins: Option<CachedEpochPins>,
    floor: Option<SteadyStateFloorCache>,
}

impl PublisherCache {
    pub(super) fn invalidate(&mut self) {
        self.pins = None;
        self.floor = None;
    }

    pub(super) fn invalidate_floor(&mut self) {
        self.floor = None;
    }

    pub(super) fn ensure_pins(
        &mut self,
        static_pins: &WitnessQuorumV2Pins,
        verified: &VerifiedRosterEpoch,
    ) -> Result<(), WitnessQuorumV2Error> {
        let key = EpochPinsKey {
            epoch: verified.roster().epoch,
            roster_digest: verified.roster_digest(),
            transition_id: verified.transition_id(),
        };
        let hit = self.pins.as_ref().is_some_and(|cached| {
            cached.key == key
                && verified.profiles() == &static_pins.publication.profiles
                && verified.scope().origin == static_pins.publication.origin
                && verified.roster().log == verified.scope().publication_log
        });
        if !hit {
            let computed = static_pins.pins_for_epoch(verified)?;
            self.pins = Some(CachedEpochPins {
                key,
                pins: computed,
            });
        }
        Ok(())
    }

    pub(super) fn pins_ref(&self) -> Option<&WitnessQuorumPins> {
        self.pins.as_ref().map(|cached| &cached.pins)
    }

    pub(super) fn match_global(
        &self,
        global_meta: (u64, FenceToken),
    ) -> Option<&SteadyStateFloorCache> {
        self.floor
            .as_ref()
            .filter(|cached| cached.global_meta == global_meta)
    }

    pub(super) fn update_floor(&mut self, entry: SteadyStateFloorCache) {
        self.floor = Some(entry);
    }
}

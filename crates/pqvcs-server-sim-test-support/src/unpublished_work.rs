//! Shared unpublished-work ledger fixtures for `pqvcs-server-sim` tests.

use std::collections::BTreeMap;

use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, ObligationId, ObligationInput, ObligationKind, UnpublishedWorkLedger,
    UnpublishedWorkLimits, WorkCharge,
};
use pqvcs_server_sim_fs::SimFs;

use super::helpers::charge;

pub fn input(
    id: u64,
    kind: ObligationKind,
    direct: WorkCharge,
    headroom: HeadroomCharge,
) -> ObligationInput {
    ObligationInput {
        id: ObligationId::from_u64(id),
        domain: [1u8; 16],
        account: [2u8; 16],
        generation: id,
        kind,
        direct,
        headroom,
    }
}

pub fn latch_input() -> ObligationInput {
    input(
        1,
        ObligationKind::ClosedLatch,
        charge(1, 64, 0, 0, 128),
        HeadroomCharge::ZERO,
    )
}

pub fn open_ledger() -> UnpublishedWorkLedger<SimFs> {
    UnpublishedWorkLedger::recover(
        SimFs::new(),
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("empty ledger opens")
    .0
}

pub fn open_latched() -> UnpublishedWorkLedger<SimFs> {
    let mut ledger = open_ledger();
    let latch = ledger.reserve(latch_input()).expect("latch preallocates");
    ledger
        .commit(latch.id, 3, HeadroomCharge::ZERO)
        .expect("preallocated latch becomes durable");
    ledger
}

pub fn open_with_limits(limits: UnpublishedWorkLimits) -> UnpublishedWorkLedger<SimFs> {
    UnpublishedWorkLedger::recover(SimFs::new(), limits, BTreeMap::new())
        .expect("empty ledger opens")
        .0
}

pub fn small_finite_limits(events: u64) -> UnpublishedWorkLimits {
    UnpublishedWorkLimits {
        max_journal_events: events,
        ..UnpublishedWorkLimits::finite_domain()
    }
}

#[allow(unused_imports)]
use pqvcs_server_admission::group_install::{
    GroupInstallError, GroupInstallInput, GroupInstallOutcome, MAX_GROUP_FRAMES,
    MAX_GROUP_FRAME_BYTES,
};
#[allow(unused_imports)]
use pqvcs_server_admission::sealed_install::scan_frame_payloads;
use pqvcs_server_admission::sealed_install::SealedInstallError;
#[allow(unused_imports)]
use pqvcs_server_foundation::config::ProfileSet;
#[allow(unused_imports)]
use pqvcs_server_foundation::storage::PublishReceipt;
#[allow(unused_imports)]
use pqvcs_server_foundation::wire::WireError;
#[allow(unused_imports)]
use pqvcs_server_governance::closed_run_admission::{
    ClosedRunAdmission, ClosedRunAdmissionError, ClosedRunAdmissionInput, ClosedRunTransition,
};
#[allow(unused_imports)]
use pqvcs_server_governance::preseal::{PresealError, StoredPreseal};
#[allow(unused_imports)]
use pqvcs_server_hosted_types::prepare::{PrepareError, PreparePrestate, PreparedCandidate};
#[allow(unused_imports)]
use pqvcs_server_hosted_types::stop_priority::{StopPriorityError, StopPriorityIntake};
#[allow(unused_imports)]
use pqvcs_server_identity::authority_event::{
    self, AuthorityEvent, Body, EventType, PolicyBody, ProjectionBody,
};
#[allow(unused_imports)]
use pqvcs_server_ops::envelope_v2::{self, NativeHash};
#[allow(unused_imports)]
use pqvcs_server_ops::group_boundary::crc32c;
#[allow(unused_imports)]
use pqvcs_server_ops::land_receipt::{self, ReceiptPin};
#[allow(unused_imports)]
use pqvcs_server_ops::quota::{QuotaCommit, QuotaError, QuotaLedger, Reservation};
#[allow(unused_imports)]
use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, ObligationId, UnpublishedWorkError, UnpublishedWorkLedger, WorkReservation,
    WorkResolution,
};
#[allow(unused_imports)]
use pqvcs_server_proofs::issuance_seal::{check_seal, SealCheck};
#[allow(unused_imports)]
use std::error::Error;
#[allow(unused_imports)]
use std::fmt;

fn tiny_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
    out
}

#[test]
fn scan_rejects_group_frame_byte_cap_before_metadata_collection() {
    let mut bytes = vec![0xff; MAX_GROUP_FRAME_BYTES + 1];
    bytes[0..4].copy_from_slice(&1u32.to_be_bytes());
    assert!(matches!(
        scan_frame_payloads(&bytes, 0),
        Err(SealedInstallError::Frame("group frame bytes"))
    ));
}

#[test]
fn scan_rejects_frame_after_max_group_frames() {
    let mut bytes = Vec::new();
    for _ in 0..=MAX_GROUP_FRAMES {
        bytes.extend_from_slice(&tiny_frame(b"x"));
    }
    assert!(matches!(
        scan_frame_payloads(&bytes, 0),
        Err(SealedInstallError::Frame("group frame count"))
    ));

    let mut at_cap = Vec::new();
    for _ in 0..MAX_GROUP_FRAMES {
        at_cap.extend_from_slice(&tiny_frame(b"x"));
    }
    let scanned = scan_frame_payloads(&at_cap, 0).expect("cap exactly is accepted");
    assert_eq!(scanned.len(), MAX_GROUP_FRAMES as usize);
}

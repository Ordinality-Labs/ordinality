#[allow(unused_imports)]
use aws_lc_rs::digest as aws_digest;
#[allow(unused_imports)]
use pqvcs_server_admission::history_checker::{
    check_real_process_record, HistoryCheckOutcome, HistoryContradictionKind,
    HistoryInconclusiveDimension,
};
#[allow(unused_imports)]
use pqvcs_server_admission::real_os_fault_runner::RealOsWriteStage;
#[allow(unused_imports)]
use pqvcs_server_admission::real_process_recorder::{
    decode_real_process_history, OperationClass, PostRecoveryReadKind, RealProcessCompletion,
    RealProcessEventKind, RealProcessHistory, RealProcessRequestId, RealProcessWitness,
    ResponseOutcomeClass,
};
#[allow(unused_imports)]
use pqvcs_server_admission::windows_history_matrix::platform_matches;
use pqvcs_server_admission::windows_history_matrix::{
    windows_matrix_fixture_bytes, windows_matrix_fixture_digest, MatrixHostPlatform,
    WindowsHistoryMatrixCase, WINDOWS_MATRIX_CASE_COUNT,
};
#[allow(unused_imports)]
use pqvcs_server_error::impl_positioned_error;
#[allow(unused_imports)]
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
#[allow(unused_imports)]
use pqvcs_server_governance::request_index::RequestToken;
#[allow(unused_imports)]
use pqvcs_server_identity::encoding::{push_len_prefixed_saturating, push_u64};
#[allow(unused_imports)]
use pqvcs_server_ops::envelope_v2::NativeHash;
#[allow(unused_imports)]
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn fixture_manifest_is_deterministic_and_closed() {
    assert_eq!(
        windows_matrix_fixture_bytes(),
        windows_matrix_fixture_bytes()
    );
    assert_eq!(
        windows_matrix_fixture_digest().digest.len(),
        HashAlg::Sha384.width()
    );
    let cases = WindowsHistoryMatrixCase::all();
    assert_eq!(cases.len(), WINDOWS_MATRIX_CASE_COUNT);
    for case in cases {
        assert_eq!(WindowsHistoryMatrixCase::parse(case.as_str()), Some(case));
    }
}

#[test]
fn platform_labels_require_os_prefix() {
    assert!(platform_matches(
        b"windows-x86_64",
        MatrixHostPlatform::Windows
    ));
    assert!(platform_matches(b"linux-x86_64", MatrixHostPlatform::Linux));
    assert!(!platform_matches(
        b"linux-x86_64",
        MatrixHostPlatform::Windows
    ));
    assert!(!platform_matches(b"windows", MatrixHostPlatform::Windows));
}

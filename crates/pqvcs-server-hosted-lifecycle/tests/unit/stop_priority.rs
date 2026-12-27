use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_ops_core::group_boundary::Tuple;
use pqvcs_server_proofs_custody::floor_custody::FloorQuorum;

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_hosted_types::stop_priority::StopPriorityState;
use pqvcs_server_ops_core::group_boundary::StorageRole;

#[test]
fn state_codec_does_not_turn_the_record_list_bound_into_a_lifetime_fence_limit() {
    let quorum = FloorQuorum {
        domain: [9; 16],
        native_hash: HashAlg::Sha384,
        storage_role: StorageRole::A,
        f: 1,
        q: 3,
        operators: Vec::new(),
        profiles: ProfileSet::singleton(Profile::Strict),
    };
    let count = pqvcs_server_foundation::rec_codec::MAX_LIST_ITEMS as u64 + 1;
    let state = StopPriorityState {
        domain: quorum.domain,
        deny_next: count,
        floor_next: 0,
        journal_next: 0,
        tip_hash: vec![1; quorum.native_hash.width()],
        hwm: Tuple {
            count: 0,
            end: StorageRole::A.header_len(),
            root: vec![0; 48],
        },
    };
    let encoded = state.encode(&quorum).expect("large lifetime fence encodes");
    assert_eq!(StopPriorityState::decode(&encoded, &quorum).unwrap(), state);
}

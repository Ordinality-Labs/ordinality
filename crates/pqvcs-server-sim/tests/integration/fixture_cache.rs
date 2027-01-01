use std::ptr;

use pqvcs_server_sim_test_support::monitor_f3::F3Fixture;
use pqvcs_server_sim_test_support::release_closure::ReleaseKey;
use pqvcs_server_sim_test_support::stop_observation::MonitorFixture;
use pqvcs_server_sim_test_support::test_keys::{
    cached_key_pair, TEST_ONLY_DEFAULT_PUBLISHER_KEY, TEST_ONLY_STRICT_UNRELATED_KEY,
};

#[test]
fn cached_static_key_pairs_reuse_identical_instances() {
    for key_text in [
        TEST_ONLY_STRICT_UNRELATED_KEY,
        TEST_ONLY_DEFAULT_PUBLISHER_KEY,
    ] {
        let first = cached_key_pair(key_text);
        let second = cached_key_pair(key_text);
        assert!(ptr::eq(first, second));
        assert_eq!(first.key_id(), second.key_id());
        assert_eq!(first.public().encode(), second.public().encode());
    }
}

#[test]
fn cached_f3_monitor_and_release_fixtures_return_identical_keys_and_ids() {
    let f3_first = F3Fixture::new();
    let f3_second = F3Fixture::new();
    assert_eq!(f3_first.monitor_public, f3_second.monitor_public);
    assert_eq!(f3_first.ack_public, f3_second.ack_public);
    assert_eq!(f3_first.other_public, f3_second.other_public);
    assert_eq!(
        f3_first.pin.monitor_header.key_ids,
        f3_second.pin.monitor_header.key_ids
    );
    assert_eq!(
        f3_first.pin.trusted_ack_headers[0].key_ids,
        f3_second.pin.trusted_ack_headers[0].key_ids
    );

    let monitor_first = MonitorFixture::new();
    let monitor_second = MonitorFixture::new();
    assert_eq!(monitor_first.public, monitor_second.public);
    assert_eq!(
        monitor_first.pin.header.key_ids,
        monitor_second.pin.header.key_ids
    );
    assert_eq!(
        monitor_first.pin.roster_digest,
        monitor_second.pin.roster_digest
    );

    let other_first = MonitorFixture::other();
    let other_second = MonitorFixture::other();
    assert_eq!(other_first.public, other_second.public);
    assert_eq!(
        other_first.pin.header.key_ids,
        other_second.pin.header.key_ids
    );
    assert_ne!(monitor_first.public, other_first.public);
    assert_ne!(
        monitor_first.pin.header.key_ids,
        other_first.pin.header.key_ids
    );

    let custom_monitor = MonitorFixture::from_seeds(&[0x71; 32], &[0x72; 32]);
    assert_ne!(custom_monitor.public, monitor_first.public);
    assert_ne!(custom_monitor.public, other_first.public);

    let release_first = ReleaseKey::new();
    let release_second = ReleaseKey::new();
    assert_eq!(release_first.public, release_second.public);
    assert_eq!(release_first.typed_id, release_second.typed_id);
    assert_eq!(release_first.signer, release_second.signer);

    let custom_release = ReleaseKey::from_seed(&[0x73; 32]);
    assert_ne!(custom_release.public, release_first.public);
    assert_ne!(custom_release.typed_id, release_first.typed_id);
}

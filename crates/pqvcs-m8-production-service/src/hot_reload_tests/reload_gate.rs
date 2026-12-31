//! Metadata-gated reload and peer secret cache tests for the hot-reload watcher.

use std::fs;

use serde_json::{json, Value};

use super::{atomic_write, DirectReloaderFixture};

#[test]
fn poll_once_metadata_gate_skips_idle_reads_and_reads_once_on_change() {
    let mut fixture = DirectReloaderFixture::new("meta-gate");

    // Idle polls perform zero config file reads when metadata is unchanged.
    for _ in 0..5 {
        assert!(!fixture.reloader.poll_once(false).expect("idle poll"));
    }
    assert_eq!(fixture.reloader.config_read_count(), 0);

    // Atomic rewrite with identical content reads once, sees matching digest, and updates stamp.
    let raw_bytes = fs::read(&fixture.service_config_path).expect("raw");
    let original: Value = serde_json::from_slice(&raw_bytes).expect("json");
    atomic_write(&fixture.service_config_path, &raw_bytes);
    assert!(!fixture.reloader.poll_once(false).expect("same content"));
    assert_eq!(fixture.reloader.config_read_count(), 1);
    assert!(!fixture.reloader.poll_once(false).expect("after stamp"));
    assert_eq!(fixture.reloader.config_read_count(), 1);

    // Adding a peer changes content: poll_once(false) reads service-config.json exactly once.
    let extra_secret = fixture.dir.join("secrets/extra-peer.secret");
    fs::write(&extra_secret, [0x5Au8; 40]).expect("write extra secret");
    let mut updated = original;
    updated["tls"]["peers"]
        .as_array_mut()
        .expect("peers")
        .push(json!({
            "identity": "extra-peer.ordinality.local",
            "role": "client",
            "secretFile": "secrets/extra-peer.secret",
            "leafDigestsHex": ["ab".repeat(48)],
            "scopes": []
        }));
    fixture.write_config_atomic(&updated);

    assert!(fixture.reloader.poll_once(false).expect("reload added"));
    assert_eq!(fixture.reloader.config_read_count(), 2);
    // Subsequent idle poll skips reads again.
    assert!(!fixture.reloader.poll_once(false).expect("post-reload idle"));
    assert_eq!(fixture.reloader.config_read_count(), 2);
}

#[test]
fn peer_secret_cache_hits_unchanged_invalidates_modified_and_prunes_after_swap() {
    let mut fixture = DirectReloaderFixture::new("secret-cache");
    let original: Value =
        serde_json::from_slice(&fs::read(&fixture.service_config_path).expect("read"))
            .expect("json");
    let initial_peer_count = original["tls"]["peers"].as_array().expect("peers").len() as u64;
    assert_eq!(
        fixture.reloader.secret_cache().len() as u64,
        initial_peer_count
    );

    // 1. Adding 1 peer to P existing peers reads only the 1 new peer's secretFile from disk.
    let extra_secret = fixture.dir.join("secrets/cached-peer.secret");
    fs::write(&extra_secret, [0x33u8; 32]).expect("write cached-peer secret");
    let mut with_extra = original.clone();
    with_extra["tls"]["peers"]
        .as_array_mut()
        .expect("peers")
        .push(json!({
            "identity": "cached-peer.ordinality.local",
            "role": "client",
            "secretFile": "secrets/cached-peer.secret",
            "leafDigestsHex": ["cd".repeat(48)],
            "scopes": []
        }));
    fixture.write_config_atomic(&with_extra);

    assert!(fixture.reloader.poll_once(false).expect("add peer"));
    assert_eq!(fixture.reloader.secret_cache().last_disk_reads(), 1);
    assert_eq!(
        fixture.reloader.secret_cache().last_cache_hits(),
        initial_peer_count
    );
    assert!(fixture.reloader.secret_cache().contains_path(&extra_secret));

    // 2. Modifying extra_secret metadata invalidates only that entry on next reload.
    atomic_write(&extra_secret, &[0x44u8; 48]);
    let mut rotated_cfg = with_extra.clone();
    rotated_cfg["tls"]["revokedLeafDigestsHex"] = json!(["ef".repeat(48)]);
    fixture.write_config_atomic(&rotated_cfg);

    assert!(fixture.reloader.poll_once(false).expect("reload rotated"));
    assert_eq!(fixture.reloader.secret_cache().last_disk_reads(), 1);
    assert_eq!(
        fixture.reloader.secret_cache().last_cache_hits(),
        initial_peer_count
    );

    // 3. A failing reload that removes extra_peer must NOT prune extra_secret from the cache.
    let mut invalid_removal = original.clone();
    invalid_removal["tls"]["serviceLeafDigestsHex"] = json!(["00".repeat(48)]);
    fixture.write_config_atomic(&invalid_removal);
    assert!(fixture.reloader.poll_once(false).is_err());
    assert!(
        fixture.reloader.secret_cache().contains_path(&extra_secret),
        "failed reload must not prune removed peer secret from cache"
    );

    // 4. A valid reload that removes extra_peer evicts its path after the atomic swap succeeds.
    fixture.write_config_atomic(&original);
    assert!(fixture.reloader.poll_once(false).expect("remove peer"));
    assert!(!fixture.reloader.secret_cache().contains_path(&extra_secret));
    assert_eq!(
        fixture.reloader.secret_cache().len() as u64,
        initial_peer_count
    );
    assert_eq!(fixture.reloader.secret_cache().last_disk_reads(), 0);
    assert_eq!(
        fixture.reloader.secret_cache().last_cache_hits(),
        initial_peer_count
    );
}

#[test]
fn forced_reload_bypasses_metadata_gate_and_refreshes_secrets() {
    let mut fixture = DirectReloaderFixture::new("forced-reload");
    let initial_peer_count = fixture.reloader.secret_cache().len() as u64;

    // Unchanged config is skipped by poll_once(false).
    assert!(!fixture.reloader.poll_once(false).expect("idle"));
    assert_eq!(fixture.reloader.config_read_count(), 0);

    // Forced reload (SIGHUP) bypasses both the config metadata gate and secret cache.
    assert!(fixture.reloader.poll_once(true).expect("forced"));
    assert_eq!(fixture.reloader.config_read_count(), 1);
    assert_eq!(
        fixture.reloader.secret_cache().last_disk_reads(),
        initial_peer_count
    );
    assert_eq!(fixture.reloader.secret_cache().last_cache_hits(), 0);
}

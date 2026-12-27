use super::*;
use pqvcs_kernel::hash::HashAlgorithm;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_test_dir(prefix: &str) -> PathBuf {
    let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn device_key_loads_metadata_matching_full_load_and_handles_missing_or_malformed() {
    let base = unique_test_dir("pqvcs-cli-engine-log-helpers-device-key");

    for profile in [Profile::Default, Profile::Strict] {
        let repo_root = base.join(format!("repo-{profile:?}"));
        fs::create_dir_all(&repo_root).unwrap();
        let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, profile).unwrap();

        let store_dir = base.join(format!("store-{profile:?}"));
        let store = KeyStore::file(&store_dir);

        // Missing device key returns Ok(None) and never creates one.
        assert_eq!(device_key(&repo, &store).unwrap(), None);
        assert!(!store_dir.exists());

        // Existing device key matches KeyStore::load().
        let entry = device_entry_name(device_algorithm(profile));
        let (created, _) = store.load_or_create(entry, profile).unwrap();
        let loaded = store.load(entry).unwrap().unwrap();
        let meta = device_key(&repo, &store).unwrap().unwrap();
        assert_eq!(meta, (loaded.key_id(), loaded.alg()));
        assert_eq!(meta, (created.key_id(), created.alg()));
    }

    // Malformed key file is rejected.
    let bad_repo_root = base.join("repo-bad");
    fs::create_dir_all(&bad_repo_root).unwrap();
    let bad_repo = Repo::init(&bad_repo_root, HashAlgorithm::Sha384, Profile::Strict).unwrap();
    let bad_store_dir = base.join("store-bad");
    fs::create_dir_all(&bad_store_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_store_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let bad_entry_path = bad_store_dir.join(device_entry_name(device_algorithm(Profile::Strict)));
    fs::write(&bad_entry_path, b"not-a-valid-key\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_entry_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let bad_store = KeyStore::file(&bad_store_dir);
    assert!(device_key(&bad_repo, &bad_store).is_err());

    fs::remove_dir_all(&base).unwrap();
}

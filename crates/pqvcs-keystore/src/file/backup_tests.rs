use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::crypto::Profile;

use super::{device_entry_name, KeyStore, KEY_BACKUP_SCHEMA};
use crate::error::KeyStoreError;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("pqvcs-ks-backup-{tag}-{pid}-{id}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn backup_and_restore_recovers_identical_key_id_after_corruption() {
    let root = temp_dir("recover-damaged");
    let key_dir = root.join("keys");
    let store = KeyStore::file(&key_dir);
    let entry = device_entry_name(pqvcs_kernel::crypto::SigAlgorithm::CompositeMlDsa87EcdsaP384);

    let (orig_pair, _) = store
        .load_or_create_key_pair(entry, Profile::Default)
        .unwrap();
    let orig_id = orig_pair.key_id();

    let backup_path = root.join("device.backup");
    let backed_up_id = store
        .backup_entry_to_file(entry, &backup_path, b"correct-horse-battery-staple")
        .unwrap();
    assert_eq!(backed_up_id, orig_id);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "backup file must have mode 0600 on Unix");
    }

    let backup_bytes = fs::read(&backup_path).unwrap();
    let backup_text = std::str::from_utf8(&backup_bytes).unwrap();
    assert!(backup_text.contains(KEY_BACKUP_SCHEMA));
    assert!(!backup_text.contains("pqvcs/secretkey/"));

    // Simulate key corruption in the device key directory.
    let active_path = store.path(entry);
    fs::write(&active_path, b"corrupted-device-key-bytes\n").unwrap();
    assert!(matches!(
        store.load(entry),
        Err(KeyStoreError::Damaged { .. })
    ));

    // Restore from the encrypted backup.
    let restored = store
        .restore_from_backup_bytes(&backup_bytes, b"correct-horse-battery-staple")
        .unwrap();
    assert_eq!(restored.key_pair.key_id(), orig_id);
    assert_eq!(restored.entry, entry);
    assert!(restored.previous_key_id.is_none());
    let archive_name = restored
        .archive_entry
        .expect("damaged key should be archived");
    assert!(archive_name.starts_with(&format!("{entry}.archived-damaged")));
    assert_eq!(
        fs::read(store.path(&archive_name)).unwrap(),
        b"corrupted-device-key-bytes\n"
    );

    // Active key now loads cleanly with the identical Key_ID.
    let loaded = store.load_key_pair(entry).unwrap().unwrap();
    assert_eq!(loaded.key_id(), orig_id);

    // Restoring a second time over a damaged file does not overwrite the first archive.
    fs::write(&active_path, b"second-corrupted-payload\n").unwrap();
    let restored2 = store
        .restore_from_backup_bytes(&backup_bytes, b"correct-horse-battery-staple")
        .unwrap();
    let archive_name2 = restored2.archive_entry.expect("second damaged archive");
    assert_ne!(archive_name2, archive_name);
    assert_eq!(
        fs::read(store.path(&archive_name)).unwrap(),
        b"corrupted-device-key-bytes\n"
    );
    assert_eq!(
        fs::read(store.path(&archive_name2)).unwrap(),
        b"second-corrupted-payload\n"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn wrong_passphrase_and_tampered_backup_leave_key_dir_untouched() {
    let root = temp_dir("wrong-pass");
    let key_dir = root.join("keys");
    let store = KeyStore::file(&key_dir);
    let entry = device_entry_name(pqvcs_kernel::crypto::SigAlgorithm::CompositeMlDsa87EcdsaP384);
    let (orig_pair, _) = store
        .load_or_create_key_pair(entry, Profile::Default)
        .unwrap();
    let backup_path = root.join("device.backup");
    store
        .backup_entry_to_file(entry, &backup_path, b"my-secret-passphrase")
        .unwrap();

    let backup_bytes = fs::read(&backup_path).unwrap();
    let before_entries: Vec<_> = fs::read_dir(&key_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();

    // Wrong passphrase fails cleanly without mutating key_dir.
    let err = store
        .restore_from_backup_bytes(&backup_bytes, b"wrong-passphrase")
        .unwrap_err();
    assert!(matches!(err, KeyStoreError::BackupDecrypt));

    // Tampered ciphertext fails cleanly without mutating key_dir.
    let mut tampered_text = String::from_utf8(backup_bytes).unwrap();
    let last_char = tampered_text.trim_end().chars().last().unwrap();
    let flipped = if last_char == 'a' { 'b' } else { 'a' };
    let trimmed_len = tampered_text.trim_end().len();
    tampered_text.replace_range(trimmed_len - 1..trimmed_len, &flipped.to_string());
    let err2 = store
        .restore_from_backup_bytes(tampered_text.as_bytes(), b"my-secret-passphrase")
        .unwrap_err();
    assert!(matches!(err2, KeyStoreError::BackupDecrypt));

    // Key directory contents and active key are completely unchanged.
    let after_entries: Vec<_> = fs::read_dir(&key_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before_entries, after_entries);
    assert_eq!(
        store.load_key_pair(entry).unwrap().unwrap().key_id(),
        orig_pair.key_id()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn restore_into_fresh_key_dir_works_across_machines() {
    let root = temp_dir("fresh-machine");
    let src_store = KeyStore::file(root.join("machine-a"));
    let dst_store = KeyStore::file(root.join("machine-b"));
    let entry = device_entry_name(pqvcs_kernel::crypto::SigAlgorithm::CompositeMlDsa87EcdsaP384);

    let (orig_pair, _) = src_store
        .load_or_create_key_pair(entry, Profile::Default)
        .unwrap();
    let backup_path = root.join("transfer.backup");
    src_store
        .backup_entry_to_file(entry, &backup_path, b"transfer-passphrase-123")
        .unwrap();

    let backup_bytes = fs::read(&backup_path).unwrap();
    let restored = dst_store
        .restore_from_backup_bytes(&backup_bytes, b"transfer-passphrase-123")
        .unwrap();
    assert_eq!(restored.key_pair.key_id(), orig_pair.key_id());
    assert!(restored.archive_entry.is_none());
    assert!(restored.previous_key_id.is_none());

    let loaded = dst_store.load_key_pair(entry).unwrap().unwrap();
    assert_eq!(loaded.key_id(), orig_pair.key_id());

    let _ = fs::remove_dir_all(&root);
}

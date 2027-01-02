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

struct VectorCase {
    id: String,
    fields: Vec<(String, Vec<u8>)>,
}

impl VectorCase {
    fn one(&self, key: &str) -> &[u8] {
        let mut it = self.fields.iter().filter(|(k, _)| k == key);
        let value = it
            .next()
            .unwrap_or_else(|| panic!("{}: missing {key}", self.id));
        assert!(it.next().is_none(), "{}: duplicate {key}", self.id);
        &value.1
    }

    fn has(&self, key: &str) -> bool {
        self.fields.iter().any(|(k, _)| k == key)
    }
}

fn parse_key_backup_vectors() -> Vec<VectorCase> {
    const RAW: &str = include_str!("../../../pqvcs-kernel/vectors/keys/key-backup.txt");
    let mut cases: Vec<VectorCase> = Vec::new();
    for line in RAW.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').expect("key = value");
        let (k, v) = (k.trim(), v.trim());
        if k == "tcId" {
            cases.push(VectorCase {
                id: v.to_owned(),
                fields: Vec::new(),
            });
        } else {
            let case = cases.last_mut().expect("tcId first");
            case.fields
                .push((k.to_owned(), hex::decode(v).expect("lowercase hex")));
        }
    }
    assert!(!cases.is_empty());
    cases
}

#[test]
fn golden_key_backup_positive_vectors_decrypt_and_restore() {
    let cases = parse_key_backup_vectors();
    let mut positive_count = 0usize;

    for case in cases.iter().filter(|c| !c.has("expect_error")) {
        let profile = std::str::from_utf8(case.one("profile")).unwrap();
        let expected_key_id = case.one("key_id");
        let passphrase = case.one("passphrase");
        let iterations = u32::from_be_bytes(case.one("iterations").try_into().unwrap());
        let salt: [u8; 32] = case.one("salt").try_into().unwrap();
        let nonce: [u8; 12] = case.one("nonce").try_into().unwrap();
        let expected_aad = case.one("aad");
        let expected_plaintext = std::str::from_utf8(case.one("plaintext")).unwrap();
        let envelope = case.one("envelope");

        // Verify the documented 99-byte binary AAD layout matches the vector byte-for-byte.
        let mut aad = Vec::with_capacity(99);
        aad.extend_from_slice(KEY_BACKUP_SCHEMA.as_bytes());
        aad.push(0);
        aad.extend_from_slice(b"pbkdf2-hmac-sha256");
        aad.push(0);
        aad.extend_from_slice(&iterations.to_be_bytes());
        aad.extend_from_slice(b"aes-256-gcm");
        aad.push(0);
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&nonce);
        assert_eq!(aad.len(), 99, "{}: AAD must be 99 bytes", case.id);
        assert_eq!(aad.as_slice(), expected_aad, "{}: AAD mismatch", case.id);

        let root = temp_dir(&format!("golden-pos-{}", case.id));
        let key_dir = root.join("keys");
        let store = KeyStore::file(&key_dir);

        let res = store.restore_from_backup_bytes(envelope, passphrase);
        if profile == "default" && !cfg!(feature = "mldsa-context") {
            // Interim_Build rejects RFC-bound composite keys after successful AEAD decryption.
            assert!(
                matches!(res, Err(KeyStoreError::BackupInvalid { .. })),
                "{}: expected BackupInvalid under Interim_Build, got {res:?}",
                case.id
            );
        } else {
            let restored = res.unwrap_or_else(|e| panic!("{}: restore failed: {e}", case.id));
            assert_eq!(
                restored.key_pair.key_id().as_bytes(),
                expected_key_id,
                "{}: restored Key_ID mismatch",
                case.id
            );
            let loaded = store.load(&restored.entry).unwrap().unwrap();
            let loaded_text = loaded.to_text().unwrap();
            assert_eq!(
                loaded_text.as_str(),
                expected_plaintext,
                "{}: decrypted Secret_Key_Text mismatch",
                case.id
            );
        }

        let _ = fs::remove_dir_all(&root);
        positive_count += 1;
    }

    assert!(
        positive_count >= 2,
        "expected at least 2 positive golden vectors (default + strict), found {positive_count}"
    );
}

#[test]
fn golden_key_backup_negative_vectors_are_rejected_without_mutating_key_dir() {
    let cases = parse_key_backup_vectors();
    let mut negative_count = 0usize;

    for case in cases.iter().filter(|c| c.has("expect_error")) {
        let passphrase = case.one("passphrase");
        let envelope = case.one("envelope");
        let expect_error = std::str::from_utf8(case.one("expect_error")).unwrap();

        let root = temp_dir(&format!("golden-neg-{}", case.id));
        let key_dir = root.join("keys");
        let store = KeyStore::file(&key_dir);

        let err = store
            .restore_from_backup_bytes(envelope, passphrase)
            .expect_err(&format!("{}: negative vector must be rejected", case.id));

        match expect_error {
            "backup_invalid" => assert!(
                matches!(err, KeyStoreError::BackupInvalid { .. }),
                "{}: expected BackupInvalid, got {err:?}",
                case.id
            ),
            "backup_decrypt" => assert!(
                matches!(err, KeyStoreError::BackupDecrypt),
                "{}: expected BackupDecrypt, got {err:?}",
                case.id
            ),
            other => panic!("{}: unknown expect_error `{other}`", case.id),
        }

        assert!(
            !key_dir.exists(),
            "{}: rejected backup must not create or mutate key_dir",
            case.id
        );

        let _ = fs::remove_dir_all(&root);
        negative_count += 1;
    }

    assert!(
        negative_count >= 9,
        "expected at least 9 negative golden vectors, found {negative_count}"
    );
}

#[test]
fn backup_emits_canonical_seven_keys_and_lowercase_hex_for_both_profiles() {
    let allowed = [
        "schema",
        "kdf",
        "iterations",
        "aead",
        "salt_hex",
        "nonce_hex",
        "ciphertext_hex",
    ];
    for (tag, profile, alg) in [
        (
            "default",
            Profile::Default,
            pqvcs_kernel::crypto::SigAlgorithm::CompositeMlDsa87EcdsaP384,
        ),
        (
            "strict",
            Profile::Strict,
            pqvcs_kernel::crypto::SigAlgorithm::MlDsa87,
        ),
    ] {
        let root = temp_dir(&format!("canonical-{tag}"));
        let src = KeyStore::file(root.join("src"));
        let dst = KeyStore::file(root.join("dst"));
        let entry = device_entry_name(alg);
        let (orig_pair, _) = src.load_or_create_key_pair(entry, profile).unwrap();

        let backup_path = root.join("device.backup");
        src.backup_entry_to_file(entry, &backup_path, b"canonical-passphrase")
            .unwrap();
        let bytes = fs::read(&backup_path).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        let keys: Vec<&str> = text
            .lines()
            .map(|l| l.split_once('=').expect("key = value").0.trim())
            .collect();
        assert_eq!(keys, allowed, "{tag}: unexpected header key order/set");
        for line in text.lines() {
            let (k, v) = line.split_once('=').unwrap();
            if k.trim().ends_with("_hex") {
                assert!(
                    v.trim()
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "{tag}: {k} must be lowercase hex"
                );
            }
        }

        let restored = dst
            .restore_from_backup_bytes(&bytes, b"canonical-passphrase")
            .unwrap();
        assert_eq!(restored.key_pair.key_id(), orig_pair.key_id());
        let _ = fs::remove_dir_all(&root);
    }
}

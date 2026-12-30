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

#[test]
fn known_op_types_are_canonical_and_unique() {
    use std::collections::HashSet;

    let mut seen = HashSet::new();
    for &code in KNOWN_OP_TYPES {
        let name = type_name(code);
        assert!(
            !name.starts_with("type "),
            "KNOWN_OP_TYPES code {code} fell back to generic name {name:?}"
        );
        assert!(seen.insert(name.clone()), "duplicate op type name {name:?}");
    }
    assert!(seen.contains("save"));
    assert!(seen.contains("rebase"));
    assert!(seen.contains("op restore"));
    assert!(seen.contains("run start"));
}

#[test]
fn render_recovery_done_with_recorded_op_id_escapes_and_preserves_strip_ansi() {
    use crate::commands::undo_helpers::{diff_branches, render_recovery_done};
    use crate::term::{strip_ansi, Style};
    use pqvcs_kernel::history::{ChangeId, View};

    let wc = ObjectId::of_encoded(HashAlgorithm::Sha384, b"wc");
    let r1 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"r1");
    let r2 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"r2");
    let before = View::new(wc.clone(), vec![(b"feat\x1b[31m".to_vec(), r1.clone())]).unwrap();
    let after = View::new(wc, vec![(b"feat\x1b[31m".to_vec(), r2)]).unwrap();
    let deltas = diff_branches(Some(&before), &after);

    let rescue_op = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-op");
    let rescue_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-rev");
    let rescue_change = ChangeId([0xcd; 16]);
    let report = crate::wc::checkout::CheckoutReport {
        rescued: vec![rescue_rev.clone()],
        rescues: vec![crate::wc::checkout::Rescue {
            op: rescue_op,
            revision: rescue_rev,
            change: rescue_change,
            paths: vec![b"dirty.txt".to_vec()],
        }],
        unmaterialized: vec![b"bad\x1b[31mpath.txt".to_vec()],
        pending: vec![b"pending.txt".to_vec()],
        written: vec![b"a.txt".to_vec()],
        removed: vec![b"b\x1bfile.txt".to_vec()],
        left: vec![b"left\nfile.txt".to_vec()],
    };

    let plain = render_recovery_done(
        "restored operation",
        "sha384:111122223333",
        "save",
        Some("sha384:444455556666"),
        &report,
        &deltas,
        Style::plain(),
    );
    assert!(
        plain.starts_with("restored operation sha384:111122223333 (save) as sha384:444455556666\n"),
        "{plain}"
    );
    assert!(plain.contains("written a.txt\n"), "{plain}");
    assert!(plain.contains("removed b\\x1bfile.txt\n"), "{plain}");
    assert!(
        plain.contains("2 paths changed: 1 written, 1 removed\n"),
        "{plain}"
    );
    assert!(plain.contains("feat\\x1b[31m"), "{plain}");
    assert!(plain.contains("rescued 1 files into "), "{plain}");
    assert!(
        plain.contains("unmaterialized bad\\x1b[31mpath.txt\n"),
        "{plain}"
    );
    assert!(plain.contains("pending pending.txt\n"), "{plain}");
    assert!(plain.contains("left left\\x0afile.txt\n"), "{plain}");
    assert!(!plain.contains('\x1b'), "{plain:?}");

    let colored = render_recovery_done(
        "restored operation",
        "sha384:111122223333",
        "save",
        Some("sha384:444455556666"),
        &report,
        &deltas,
        Style::colored(),
    );
    assert!(colored.contains("\x1b["), "{colored:?}");
    assert_eq!(strip_ansi(&colored), plain);
}

//! Key-file hook tests (M2 Requirements 7.2 to 7.7, 7.9, 17.4).
//!
//! Kept as unit tests so `pqvcs-keystore` does not need a `test-hooks` feature
//! or self dev-dependency that fragments Cargo feature resolution across
//! Clippy passes.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};

use crate::file::unsupported_rename_error_for_test;
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
use crate::file::{fail_next_dir_sync_for_test, DirSyncFault};
use crate::{device_entry_name, Created, KeyStore, KeyStoreError};

/// A directory under the system temp dir, removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "pqvcs-keystore-hooks-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn unsupported_rename_error_classifier_covers_only_the_unsupported_class() {
    use std::io;

    assert!(unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::Unsupported,
        "no no-replace rename"
    )));
    assert!(!unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "permission denied"
    )));
    assert!(!unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::NotFound,
        "missing directory"
    )));

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::io::Errno;

        for errno in [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS] {
            assert!(
                unsupported_rename_error_for_test(&io::Error::from(errno)),
                "{errno:?}"
            );
        }
        for errno in [
            Errno::ACCESS,
            Errno::PERM,
            Errno::NOENT,
            Errno::NOSPC,
            Errno::ROFS,
        ] {
            assert!(
                !unsupported_rename_error_for_test(&io::Error::from(errno)),
                "{errno:?}"
            );
        }
    }
}

/// A real no-replace rename failure that is not platform support becomes the
/// store's ordinary I/O error, not the "use another volume" error.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[test]
fn a_rename_failure_other_than_unsupported_maps_to_io() {
    let t = TestDir::new("rename-io");
    let dir = t.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let store = KeyStore::file(&dir);
    let tmp = dir.join("missing-tmp");
    let path = store.path("device-key-strict");

    let err = store
        .publish_no_replace_error_for_test("device-key-strict", &tmp, &path)
        .unwrap_err();
    match err {
        KeyStoreError::Io { path: p, source } => {
            assert_eq!(p, path);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            assert!(!unsupported_rename_error_for_test(&source));
        }
        other => panic!("{other:?}"),
    }
    assert!(!path.exists());
}

/// Whether this platform has a rename that refuses to replace, so the publish
/// where hard links fail can run (issue #30).
const FALLBACK_PUBLISHES: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
));

/// The names in `dir`, sorted.
fn sorted_names(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<OsString> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// Devin Review on PR #42, finding 1: the store never deletes or changes a
/// file it didn't make, such as a key saved by `pqvcs-sign keygen --out
/// <dir>/<entry>.lock`.
#[test]
fn the_fallback_leaves_a_file_named_like_a_lock_byte_for_byte() {
    let t = TestDir::new("sidecar");
    let dir = t.path().join("keys");
    // A real key, made by another store, saved under the sidecar's name.
    let other = t.path().join("other");
    let entry = device_entry_name(default_composite_algorithm());
    KeyStore::file(&other)
        .load_or_create(entry, Profile::Default)
        .unwrap();
    let saved = std::fs::read(other.join(entry)).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let sidecar = dir.join(format!("{entry}.lock"));
    std::fs::write(&sidecar, &saved).unwrap();
    #[cfg(unix)]
    set_mode(&sidecar, 0o600);

    let r = KeyStore::file(&dir)
        .without_hard_links()
        .load_or_create(entry, Profile::Default);
    let mut expected = vec![OsString::from(format!("{entry}.lock"))];
    if FALLBACK_PUBLISHES {
        assert!(matches!(r, Ok((_, Created::New))), "{r:?}");
        expected.insert(0, OsString::from(entry));
    } else {
        assert!(
            matches!(r, Err(KeyStoreError::NoAtomicCreate { .. })),
            "{r:?}"
        );
    }
    assert_eq!(std::fs::read(&sidecar).unwrap(), saved);
    assert_eq!(sorted_names(&dir), expected);
}

/// Devin Review on PR #42, finding 2: a key another tool creates at the entry
/// after this store found it absent, as `pqvcs-sign keygen --out <entry>`
/// can, is never replaced. The store loads it as a lost race, or, where no
/// no-replace rename exists, fails and leaves it as it was.
#[test]
fn the_fallback_keeps_a_key_created_just_before_its_publish() {
    let t = TestDir::new("rival");
    let dir = t.path().join("keys");
    let other = t.path().join("other");
    let entry = device_entry_name(default_composite_algorithm());
    let (rival_key, _) = KeyStore::file(&other)
        .load_or_create(entry, Profile::Default)
        .unwrap();
    let rival = std::fs::read(other.join(entry)).unwrap();

    let r = KeyStore::file(&dir)
        .without_hard_links()
        .with_rival_before_publish(&rival)
        .load_or_create(entry, Profile::Default);
    if FALLBACK_PUBLISHES {
        let (key, created) = r.unwrap();
        assert_eq!(created, Created::Existing);
        assert_eq!(key.key_id(), rival_key.key_id());
    } else {
        assert!(
            matches!(r, Err(KeyStoreError::NoAtomicCreate { .. })),
            "{r:?}"
        );
    }
    assert_eq!(std::fs::read(dir.join(entry)).unwrap(), rival);
    // The temporary file is gone and nothing else was made.
    assert_eq!(sorted_names(&dir), vec![OsString::from(entry)]);
}

/// Where no no-replace rename exists, a store without hard links creates
/// nothing and says why.
#[test]
fn the_fallback_without_a_no_replace_rename_creates_nothing() {
    if FALLBACK_PUBLISHES {
        return;
    }
    let t = TestDir::new("norename");
    let dir = t.path().join("keys");
    let entry = device_entry_name(default_composite_algorithm());
    let r = KeyStore::file(&dir)
        .without_hard_links()
        .load_or_create(entry, Profile::Default);
    let e = r.unwrap_err();
    assert!(matches!(e, KeyStoreError::NoAtomicCreate { .. }), "{e:?}");
    assert!(e.to_string().contains("another volume"), "{e}");
    assert_eq!(sorted_names(&dir), Vec::<OsString>::new());
}

/// A directory-open or directory-flush failure after a successful publish is
/// uncertain, and a retry reuses the key already published instead of
/// generating a replacement. Covers both the hard-link publish and the
/// no-replace rename fallback. The failures are simulated in disposable
/// directories; they are not physical power-loss evidence.
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
#[test]
fn directory_sync_failure_after_publish_is_uncertain_and_retry_preserves_the_key() {
    for hard_links in [true, false] {
        for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
            let t = TestDir::new("publish-uncertain");
            let dir = t.path().join(if hard_links { "link" } else { "rename" });
            let store = KeyStore::file(&dir);
            let store = if hard_links {
                store
            } else {
                store.without_hard_links()
            };
            // Precreate the key directory so the injected fault is consumed by
            // the post-publish barrier, not by the parent-directory barrier.
            std::fs::create_dir(&dir).unwrap();
            set_mode(&dir, 0o700);
            fail_next_dir_sync_for_test(&dir, fault);

            let err = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap_err();
            match err {
                KeyStoreError::PublicationUncertain {
                    entry,
                    dir: reported,
                    source,
                } => {
                    assert_eq!(entry, "device-key-strict");
                    assert_eq!(reported, dir);
                    assert!(
                        source.to_string().contains("injected directory"),
                        "{source}"
                    );
                }
                other => panic!("{other:?}"),
            }
            let path = store.path("device-key-strict");
            let published = std::fs::read(&path).unwrap();

            // The retry repeats the barrier before it uses the visible key.
            // A second injected failure is therefore still uncertain rather
            // than an unconfirmed success.
            fail_next_dir_sync_for_test(&dir, fault);
            let retry_err = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap_err();
            assert!(
                matches!(retry_err, KeyStoreError::PublicationUncertain { .. }),
                "{retry_err:?}"
            );

            let (key, created) = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap();
            assert_eq!(created, Created::Existing);
            assert_eq!(std::fs::read(&path).unwrap(), published);
            let (again, created) = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap();
            assert_eq!(created, Created::Existing);
            assert_eq!(again.key_id(), key.key_id());
        }
    }
}

/// The same injected directory failure before publication is an ordinary
/// clean failure: no key was generated or published, so a retry creates a new
/// key normally.
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
#[test]
fn directory_sync_failure_before_publish_is_not_uncertain_publication() {
    for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
        let t = TestDir::new("prepublish-sync-failure");
        let dir = t.path().join("keys");
        let store = KeyStore::file(&dir);
        fail_next_dir_sync_for_test(t.path(), fault);

        let err = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap_err();
        assert!(matches!(err, KeyStoreError::Io { .. }), "{err:?}");
        assert!(!store.path("device-key-strict").exists());

        // The retry must repeat the parent barrier even though the first
        // attempt left the key directory visible.
        assert!(store.dir().is_dir());
        fail_next_dir_sync_for_test(t.path(), fault);
        let retry_err = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap_err();
        assert!(
            matches!(retry_err, KeyStoreError::Io { .. }),
            "{retry_err:?}"
        );
        assert!(!store.path("device-key-strict").exists());

        let (_, created) = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap();
        assert_eq!(created, Created::New);
    }
}

#[test]
fn load_or_create_key_pair_lost_race_returns_rival_key_pair() {
    let t = TestDir::new("rival-key-pair");
    let dir = t.path().join("keys");
    let other = t.path().join("other");
    let entry = device_entry_name(default_composite_algorithm());
    let (rival_pair, _) = KeyStore::file(&other)
        .load_or_create_key_pair(entry, Profile::Default)
        .unwrap();
    let rival = std::fs::read(other.join(entry)).unwrap();

    let r = KeyStore::file(&dir)
        .without_hard_links()
        .with_rival_before_publish(&rival)
        .load_or_create_key_pair(entry, Profile::Default);
    if FALLBACK_PUBLISHES {
        let (pair, created) = r.unwrap();
        assert_eq!(created, Created::Existing);
        assert_eq!(pair.key_id(), rival_pair.key_id());
        assert_eq!(pair.public(), rival_pair.public());
    } else {
        assert!(
            matches!(r, Err(KeyStoreError::NoAtomicCreate { .. })),
            "{r:?}"
        );
    }
    assert_eq!(std::fs::read(dir.join(entry)).unwrap(), rival);
    assert_eq!(sorted_names(&dir), vec![OsString::from(entry)]);
}

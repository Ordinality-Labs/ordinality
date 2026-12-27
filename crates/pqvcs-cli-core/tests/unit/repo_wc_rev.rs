use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::repo::{dir_flush_log, Repo};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("pqvcs-cli-repo-wc-rev-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn write_wc_rev_skips_duplicate_writes_and_rewrites_on_missing_corrupt_or_changed() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let rev1 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"wc-rev-1");
    let rev2 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"wc-rev-2");
    let wc_rev_path = repo.workspace_dir().join("wc-rev");

    // 1. Missing file: writes atomically and flushes workspace_dir.
    let _ = dir_flush_log::take();
    repo.write_wc_rev(&rev1).unwrap();
    assert_eq!(repo.read_wc_rev().unwrap(), Some(rev1.clone()));
    let flushed = dir_flush_log::take();
    assert!(
        flushed.iter().any(|p| p == repo.workspace_dir()),
        "expected flush_dir on initial write, got {flushed:?}"
    );

    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&wc_rev_path).unwrap().ino()
    };

    // 2. Same ObjectId: short-circuits with zero temp-file creations and zero flush_dir calls.
    let _ = dir_flush_log::take();
    repo.write_wc_rev(&rev1).unwrap();
    assert!(
        dir_flush_log::take().is_empty(),
        "duplicate write_wc_rev must not flush_dir"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(&wc_rev_path).unwrap().ino(),
            ino_before,
            "duplicate write_wc_rev must not replace .ord/wc-rev"
        );
    }

    // 3. Different ObjectId: performs full atomic write and flush_dir.
    let _ = dir_flush_log::take();
    repo.write_wc_rev(&rev2).unwrap();
    assert_eq!(repo.read_wc_rev().unwrap(), Some(rev2.clone()));
    let flushed = dir_flush_log::take();
    assert!(
        flushed.iter().any(|p| p == repo.workspace_dir()),
        "expected flush_dir when revision changes, got {flushed:?}"
    );

    // 4. Corrupt file: performs full atomic write and flush_dir to repair it.
    fs::write(&wc_rev_path, b"not-a-valid-object-id\n").unwrap();
    assert!(repo.read_wc_rev().is_err());
    let _ = dir_flush_log::take();
    repo.write_wc_rev(&rev2).unwrap();
    assert_eq!(repo.read_wc_rev().unwrap(), Some(rev2));
    let flushed = dir_flush_log::take();
    assert!(
        flushed.iter().any(|p| p == repo.workspace_dir()),
        "expected flush_dir when repairing corrupt .ord/wc-rev, got {flushed:?}"
    );
}

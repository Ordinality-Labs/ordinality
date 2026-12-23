//! Integration tests for `ord gc`, packfile compaction, and clean `ord status`
//! `wc-state` skip behavior.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::commands::save::record_save_commit;
use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_kernel::chunk::CHUNK_THRESHOLD;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;

use crate::common::{self, OrdHarness};

fn dir_usage(root: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                bytes += entry.metadata().unwrap().len();
                files += 1;
            }
        }
    }
    (bytes, files)
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn save_in_process(repo: &Repo, idx: &mut OpIndex, signer: &Signer, message: &str) {
    snapshot_with(repo, idx, signer, &[]).unwrap();
    let view = common::current_view(repo, idx);
    let current = common::load_change(repo, &view.working_copy);
    record_save_commit(
        repo,
        idx,
        signer,
        &view,
        &view.working_copy,
        &current,
        message.as_bytes(),
    )
    .unwrap();
}

#[test]
fn gc_compacts_21_save_400k_baseline_and_preserves_history() {
    let sor = OrdHarness::new("gc-baseline-21-saves");
    common::init_repo(&sor);

    // Create a ~400 KiB working tree across 20 source-like files (~20 KiB each).
    let src_dir = sor.work().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    for i in 0..20 {
        let mut content = String::with_capacity(20_480);
        for line in 0..320 {
            content.push_str(&format!(
                "pub fn module_{i:02}_fn_{line:03}(x: u64) -> u64 {{ x.wrapping_add({i} + {line}) }}\n"
            ));
        }
        fs::write(src_dir.join(format!("mod_{i:02}.rs")), content).unwrap();
    }

    // Build the 21-save baseline in-process under a single write lock, then drop
    // OpIndex and Repo before invoking CLI subprocesses.
    common::with_write_repo(&sor, |repo, idx, signer| {
        save_in_process(repo, idx, signer, "initial 400k tree");

        // Perform 20 more saves modifying files.
        for save_idx in 1..=20 {
            let target = src_dir.join(format!("mod_{:02}.rs", save_idx % 20));
            let mut text = fs::read_to_string(&target).unwrap();
            text.push_str(&format!(
                "// edit in save {save_idx}: deterministic source update\n"
            ));
            fs::write(&target, text).unwrap();
            save_in_process(repo, idx, signer, &format!("save {save_idx}"));
        }
    });

    assert_ok(&sor.run(["verify"]), "verify before gc");
    assert_ok(&sor.run(["log"]), "log before gc");

    let ord_dir = sor.work().join(".ord");
    let (bytes_before, files_before) = dir_usage(&ord_dir);

    let gc_out = sor.run(["gc"]);
    assert_ok(&gc_out, "gc");

    let (bytes_after, files_after) = dir_usage(&ord_dir);
    assert!(
        bytes_after < bytes_before,
        "expected metadata bytes to decrease: before={bytes_before}, after={bytes_after}"
    );
    assert!(
        files_after < files_before,
        "expected metadata file count to decrease: before={files_before}, after={files_after}"
    );
    // Well below the 922.2 KiB / 254 files baseline.
    assert!(
        bytes_after < 922 * 1024,
        "expected metadata bytes well below 922 KiB, got {bytes_after}"
    );
    assert!(
        files_after < 32,
        "expected metadata files well below 254, got {files_after}"
    );

    // Every history and verification command succeeds after compaction.
    assert_ok(&sor.run(["verify"]), "verify after gc");
    assert_ok(&sor.run(["log"]), "log after gc");

    // Modify a file, restore it from the saved parent revision, then undo.
    let edited = src_dir.join("mod_01.rs");
    let original = fs::read(&edited).unwrap();
    fs::write(&edited, b"temporary modification\n").unwrap();
    assert_ok(&sor.run(["restore", "src/mod_01.rs"]), "restore after gc");
    assert_eq!(fs::read(&edited).unwrap(), original);

    assert_ok(&sor.run(["undo"]), "undo after gc");
    assert_ok(&sor.run(["verify"]), "verify after undo");
}

#[test]
fn gc_handles_files_below_and_above_chunk_threshold() {
    let sor = OrdHarness::new("gc-chunk-threshold");
    assert_ok(&sor.run(["init", "--no-git"]), "init");
    // Allow untracked files larger than 1 MiB to be snapshotted.
    assert_ok(
        &sor.run(["config", "set", "max_new_file_size", "0"]),
        "config set max_new_file_size",
    );

    let small_path = sor.work().join("small.txt");
    let small_data = b"small file below CHUNK_THRESHOLD\n".repeat(64);
    fs::write(&small_path, &small_data).unwrap();

    let large_path = sor.work().join("large.bin");
    let large_len = usize::try_from(CHUNK_THRESHOLD).unwrap() + 256 * 1024;
    let mut large_data = Vec::with_capacity(large_len);
    for i in 0..large_len {
        large_data.push(((i * 31 + (i >> 8)) & 0xFF) as u8);
    }
    fs::write(&large_path, &large_data).unwrap();

    assert_ok(&sor.run(["save", "-m", "small and large"]), "save");
    assert_ok(&sor.run(["verify"]), "verify before gc");
    assert_ok(&sor.run(["gc"]), "gc");
    assert_ok(&sor.run(["verify"]), "verify after gc");

    // Corrupt working-copy large file and restore it from packed chunks.
    fs::write(&large_path, b"clobbered").unwrap();
    assert_ok(&sor.run(["restore", "large.bin"]), "restore large.bin");
    assert_eq!(fs::read(&large_path).unwrap(), large_data);

    // Undo and verify.
    assert_ok(&sor.run(["undo"]), "undo");
    assert_ok(&sor.run(["verify"]), "verify after undo");
}

#[test]
fn gc_dry_run_uses_read_lock_and_modifies_zero_files() {
    let sor = OrdHarness::new("gc-dry-run");
    assert_ok(&sor.run(["init", "--no-git"]), "init");
    fs::write(sor.work().join("a.txt"), b"hello dry run\n".repeat(128)).unwrap();
    assert_ok(&sor.run(["save", "-m", "initial"]), "save");

    // Plant an unreachable loose object, a stale temp file, and an old discarded sidecar.
    {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let orphan_blob = Blob {
            content: b"unreachable orphan".to_vec(),
        }
        .encode()
        .unwrap();
        repo.store().put(&orphan_blob).unwrap();
        let temp_dir = repo.dir().join("objects/sha384/00");
        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(temp_dir.join(".tmp-99999-1"), b"partial write").unwrap();
        fs::write(repo.dir().join("oplog.discarded-1000-0"), b"torn tail").unwrap();
    }

    let ord_dir = sor.work().join(".ord");
    let before = snapshot_tree(&ord_dir);

    // Hold a shared read lock concurrently to verify `--dry-run` acquires LockMode::Read.
    let _read_lock = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let out = sor.run(["gc", "--dry-run", "--json"]);
    assert_ok(&out, "gc --dry-run --json");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"dry_run\":true"), "{stdout}");
    assert!(stdout.contains("\"unreachable_removed\":1"), "{stdout}");
    assert!(stdout.contains("\"temp_files_removed\":1"), "{stdout}");
    assert!(
        stdout.contains("\"discarded_sidecars_removed\":1"),
        "{stdout}"
    );

    let after = snapshot_tree(&ord_dir);
    assert_eq!(before, after, "gc --dry-run must not modify any file");
}

#[test]
fn gc_cleans_stale_temps_unreachable_objects_and_aged_discarded_sidecars() {
    let sor = OrdHarness::new("gc-cleanup");
    assert_ok(&sor.run(["init", "--no-git"]), "init");
    fs::write(sor.work().join("keep.txt"), b"keep me\n".repeat(64)).unwrap();
    assert_ok(&sor.run(["save", "-m", "keep"]), "save");

    let now_ms = SystemClock.now();
    let (orphan_path, obj_temp, wc_temp, old_sidecar, recent_sidecar) = {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let orphan_blob = Blob {
            content: b"unreachable object".to_vec(),
        }
        .encode()
        .unwrap();
        let orphan_id = repo.store().put(&orphan_blob).unwrap();
        let orphan_path = repo.store().object_path(&orphan_id);

        let obj_temp_dir = repo.dir().join("objects/sha384/ff");
        fs::create_dir_all(&obj_temp_dir).unwrap();
        let obj_temp = obj_temp_dir.join(".tmp-424242-0");
        fs::write(&obj_temp, b"orphaned object temp").unwrap();

        let wc_temp = repo.dir().join("wc-state.tmp-424242-deadbeef");
        fs::write(&wc_temp, b"orphaned wc-state temp").unwrap();

        let old_sidecar = repo.dir().join("oplog.discarded-1000-64");
        fs::write(&old_sidecar, b"old torn tail").unwrap();

        let recent_sidecar = repo.dir().join(format!("oplog.discarded-{now_ms}-128"));
        fs::write(&recent_sidecar, b"recent torn tail").unwrap();

        (orphan_path, obj_temp, wc_temp, old_sidecar, recent_sidecar)
    };

    assert_ok(&sor.run(["gc", "--keep-discarded-days", "7"]), "gc 7d");
    assert!(!orphan_path.exists(), "unreachable loose object removed");
    assert!(!obj_temp.exists(), "object temp file removed");
    assert!(!wc_temp.exists(), "wc-state temp file removed");
    assert!(!old_sidecar.exists(), "aged discarded sidecar removed");
    assert!(recent_sidecar.exists(), "recent discarded sidecar retained");
    assert_ok(&sor.run(["verify"]), "verify after 7d gc");

    assert_ok(&sor.run(["gc", "--keep-discarded-days", "0"]), "gc 0d");
    assert!(
        !recent_sidecar.exists(),
        "recent discarded sidecar removed with --keep-discarded-days 0"
    );
    assert_ok(&sor.run(["verify"]), "verify after 0d gc");
}

#[test]
fn status_on_clean_working_copy_does_not_rewrite_wc_state() {
    let sor = OrdHarness::new("status-clean-wc-state");
    assert_ok(&sor.run(["init", "--no-git"]), "init");
    let hello = sor.work().join("hello.txt");
    fs::write(&hello, b"hello world\n").unwrap();
    // Backdate past FAST_PATH_MARGIN_NS (2 s): `save` then writes a record that
    // is already fresh, so a clean `status` has no freshness to gain and must
    // not rewrite wc-state, however slow process spawns are (Windows).
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    fs::File::options()
        .write(true)
        .open(&hello)
        .unwrap()
        .set_modified(old)
        .unwrap();
    assert_ok(&sor.run(["save", "-m", "initial"]), "save");

    let wc_state_path = sor.work().join(".ord/wc-state");
    assert!(wc_state_path.exists());
    let bytes_before = fs::read(&wc_state_path).unwrap();
    let meta_before = fs::metadata(&wc_state_path).unwrap();

    assert_ok(&sor.run(["status"]), "clean status");

    let bytes_after = fs::read(&wc_state_path).unwrap();
    let meta_after = fs::metadata(&wc_state_path).unwrap();
    assert_eq!(
        bytes_before, bytes_after,
        "wc-state bytes should not change"
    );
    assert_eq!(
        meta_before.modified().unwrap(),
        meta_after.modified().unwrap(),
        "wc-state mtime should not change on clean status"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            meta_before.ino(),
            meta_after.ino(),
            "wc-state inode should not change on clean status"
        );
    }
}

fn count_pack_indexes(ord_dir: &Path) -> usize {
    let packs_dir = ord_dir.join("objects").join("packs");
    let Ok(entries) = fs::read_dir(packs_dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("idx"))
        .count()
}

#[test]
fn gc_consolidates_packfiles_above_threshold_and_reports_dry_run() {
    let ord = OrdHarness::new("gc-pack-consolidation");
    assert_ok(&ord.run(["init"]), "init");
    let ord_dir = ord.work().join(".ord");

    // Create 4 distinct saves with a GC after each -> 4 active packfiles (at threshold).
    for i in 0..4 {
        fs::write(
            ord.work().join(format!("file_{i}.txt")),
            format!("content for save {i}\n").repeat(32),
        )
        .unwrap();
        assert_ok(&ord.run(["save", "-m", &format!("save {i}")]), "save");
        assert_ok(&ord.run(["gc"]), "gc");
        assert_eq!(count_pack_indexes(&ord_dir), i + 1);
    }

    // 5th save pushes projected pack count to 5 (> threshold 4).
    fs::write(
        ord.work().join("file_4.txt"),
        "content for save 4\n".repeat(32),
    )
    .unwrap();
    assert_ok(&ord.run(["save", "-m", "save 4"]), "save 4");

    // `--dry-run` under a concurrent read lock must report planned consolidation
    // without mutating any files.
    let before_dry = snapshot_tree(&ord_dir);
    let read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let dry_out = ord.run(["gc", "--dry-run", "--json"]);
    assert_ok(&dry_out, "gc --dry-run --json");
    let dry_stdout = String::from_utf8(dry_out.stdout).unwrap();
    assert!(dry_stdout.contains("\"dry_run\":true"), "{dry_stdout}");
    assert!(dry_stdout.contains("\"packs_removed\":4"), "{dry_stdout}");
    assert_eq!(before_dry, snapshot_tree(&ord_dir));
    drop(read_lock);

    // Real GC consolidates all 4 existing packs + new loose objects into 1 packfile.
    let gc_out = ord.run(["gc", "--json"]);
    assert_ok(&gc_out, "gc consolidate");
    let gc_stdout = String::from_utf8(gc_out.stdout).unwrap();
    assert!(gc_stdout.contains("\"packs_removed\":4"), "{gc_stdout}");
    assert_eq!(
        count_pack_indexes(&ord_dir),
        1,
        "expected consolidated single packfile"
    );

    // Repository verification and file restoration remain intact after consolidation.
    assert_ok(&ord.run(["verify"]), "verify after consolidation");
    fs::write(ord.work().join("file_0.txt"), b"modified").unwrap();
    assert_ok(&ord.run(["restore", "file_0.txt"]), "restore file_0.txt");
    assert_eq!(
        fs::read_to_string(ord.work().join("file_0.txt")).unwrap(),
        "content for save 0\n".repeat(32)
    );
}

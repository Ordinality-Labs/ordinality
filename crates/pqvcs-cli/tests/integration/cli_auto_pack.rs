//! Integration tests for detached background auto-pack, O(1) active-alg shard
//! sampling, maintenance lock coalescing, opportunistic pack consolidation,
//! and synchronous mode (`ORD_AUTO_PACK_SYNC=1` / `ORD_AUTO_PACK=sync`).

use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{FsStore, ObjectStore};

use pqvcs_cli_test_support::{self as common, OrdHarness};

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn count_pack_idx_files(repo_root: &Path) -> usize {
    let packs_dir = repo_root.join(".ord/objects/packs");
    let Ok(entries) = fs::read_dir(&packs_dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("idx"))
        .count()
}

fn wait_for_background_auto_pack(repo_root: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let repo_dir = repo_root.join(".ord");
    while Instant::now() < deadline {
        if count_pack_idx_files(repo_root) >= 1 {
            // Also wait until the background worker releases auto-pack.lock so
            // loose cleanup and any consolidation are complete.
            if let Ok(Some(guard)) = Repo::try_acquire_maintenance_lock(&repo_dir) {
                drop(guard);
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!(
        "timed out waiting for detached background auto-pack (idx count={})",
        count_pack_idx_files(repo_root)
    );
}

#[test]
fn detached_auto_pack_creates_pack_without_corrupting_json_or_blocking_save() {
    let ord = OrdHarness::shared("detached-auto-pack-json");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "8"]),
        "set threshold",
    );

    for i in 0..24 {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("detached auto-pack payload line {i}\n").repeat(8),
        )
        .unwrap();
    }

    let save_out = ord.run(["save", "--json", "-m", "trigger detached auto-pack"]);
    assert_ok(&save_out, "detached save --json");
    let stdout = String::from_utf8(save_out.stdout).unwrap();
    let trimmed = stdout.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains("\"ok\":true"),
        "detached worker must not corrupt --json stdout: {stdout}"
    );
    assert!(
        save_out.stderr.is_empty(),
        "detached worker must not leak stderr into foreground save: {}",
        String::from_utf8_lossy(&save_out.stderr)
    );

    wait_for_background_auto_pack(&ord.work(), Duration::from_secs(15));
    assert!(count_pack_idx_files(&ord.work()) >= 1);

    let loose_after = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        repo.store().list_active_loose_objects().unwrap().len()
    };
    assert_eq!(
        loose_after, 0,
        "detached worker should remove superseded loose objects, remaining={loose_after}"
    );

    assert_ok(&ord.run(["verify"]), "verify after detached auto-pack");
    assert_ok(&ord.run(["log"]), "log after detached auto-pack");

    let target = ord.work().join("file_03.txt");
    let expected = fs::read(&target).unwrap();
    fs::write(&target, b"clobbered\n").unwrap();
    assert_ok(&ord.run(["restore", "file_03.txt"]), "restore");
    assert_eq!(fs::read(&target).unwrap(), expected);
}

#[test]
fn shard_sampling_probe_ignores_inactive_hash_tree_and_avoids_full_scan() {
    let dir = common::TestDir::new("shard-sampling-probe");
    let store_sha384 = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let store_sha512 = FsStore::new(dir.path(), HashAlgorithm::Sha512);

    // Populate 300 loose objects in the INACTIVE sha512 tree only.
    for i in 0u32..300 {
        let blob = Blob {
            content: format!("inactive-alg-blob-{i}").into_bytes(),
        }
        .encode()
        .unwrap();
        store_sha512.put(&blob).unwrap();
    }

    assert!(
        !store_sha384
            .probe_loose_objects_exceed_threshold(256, 32 * 1024 * 1024)
            .unwrap(),
        "probe must ignore inactive hash algorithm tree"
    );
    assert!(
        store_sha384.list_active_loose_objects().unwrap().is_empty(),
        "list_active_loose_objects must ignore inactive hash algorithm tree"
    );

    // Plant 10 fake loose objects in unsampled shard "ff" of sha384.
    let rest_len = HashAlgorithm::Sha384.len() * 2 - 2;
    let ff_dir = dir.path().join("objects/sha384/ff");
    fs::create_dir_all(&ff_dir).unwrap();
    for i in 0u32..10 {
        let name = format!("{i:0rest_len$x}");
        fs::write(ff_dir.join(name), b"payload").unwrap();
    }

    // With default threshold 256, O(1) shard sampling only checks 00..=03 so ff is untouched.
    assert!(
        !store_sha384
            .probe_loose_objects_exceed_threshold(256, 32 * 1024 * 1024)
            .unwrap(),
        "O(1) shard probe should not scan unsampled shard ff when threshold >= 256"
    );

    // With custom threshold < 256, bounded fallback finds the 10 objects in ff.
    assert!(
        store_sha384
            .probe_loose_objects_exceed_threshold(5, 0)
            .unwrap(),
        "custom threshold < 256 should trigger bounded active-alg fallback"
    );

    // Plant 4 loose objects in sampled shard "00" -> 4 * 64 = 256 >= 256 -> triggers O(1) probe.
    let zero_dir = dir.path().join("objects/sha384/00");
    fs::create_dir_all(&zero_dir).unwrap();
    for i in 0u32..4 {
        let name = format!("{i:0rest_len$x}");
        fs::write(zero_dir.join(name), b"payload").unwrap();
    }
    assert!(
        store_sha384
            .probe_loose_objects_exceed_threshold(256, 32 * 1024 * 1024)
            .unwrap(),
        "4 objects in shard 00 (est 256) must trigger threshold 256"
    );
}

#[test]
fn repeated_auto_packs_consolidate_to_bounded_pack_count_without_pruning_unreachable() {
    let ord = OrdHarness::shared("auto-pack-bounded-consolidation");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "1"]),
        "set threshold 1",
    );

    // Plant an unreachable object that auto-pack consolidation must preserve.
    let unreachable_bytes = Blob {
        content: b"unreachable blob preserved across auto-pack consolidation".to_vec(),
    }
    .encode()
    .unwrap();
    let unreachable_id: ObjectId = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        repo.store().put(&unreachable_bytes).unwrap()
    };

    let mut saw_consolidation = false;
    let mut prev_packs = 0usize;
    for rev in 1..=12 {
        fs::write(
            ord.work().join("counter.txt"),
            format!("revision {rev} content\n"),
        )
        .unwrap();
        let mut cmd = ord.command(["save", "-m", &format!("save {rev}")]);
        cmd.env("ORD_AUTO_PACK_SYNC", "1");
        let out = cmd.output().unwrap();
        assert_ok(&out, "sync save");

        let packs = count_pack_idx_files(&ord.work());
        assert!(
            packs <= 8,
            "pack count must stay bounded <= 8 after save {rev}, got {packs}"
        );
        if prev_packs >= 8 && packs == 1 {
            saw_consolidation = true;
        }
        prev_packs = packs;
    }

    assert!(
        saw_consolidation,
        "expected opportunistic pack consolidation to collapse packs back to 1"
    );

    // Unreachable object must still be readable (auto-pack never prunes).
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert_eq!(
            repo.store().get(&unreachable_id).unwrap(),
            unreachable_bytes,
            "opportunistic auto-pack consolidation must preserve unreachable objects"
        );
    }
    assert_ok(&ord.run(["verify"]), "verify after consolidation");
    assert_ok(&ord.run(["log"]), "log after consolidation");
}

#[test]
fn maintenance_lock_coalesces_workers_and_nonblocking_write_lock_skips_consolidation() {
    let ord = OrdHarness::shared("auto-pack-lock-coordination");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run_in_process(["config", "set", "auto_pack_loose_objects", "1"]),
        "set threshold 1",
    );

    let repo_dir = ord.work().join(".ord");

    // Hold the maintenance lock: a second probe returns None, and save skips
    // auto-pack cleanly without blocking or failing.
    let maint_guard = Repo::try_acquire_maintenance_lock(&repo_dir)
        .unwrap()
        .expect("initial maintenance lock must succeed");
    assert!(
        Repo::try_acquire_maintenance_lock(&repo_dir)
            .unwrap()
            .is_none(),
        "second non-blocking maintenance lock probe must return None"
    );

    fs::write(ord.work().join("held.txt"), b"held lock payload\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "save while maintenance lock held"]),
        "save while maint lock held",
    );
    assert_eq!(
        count_pack_idx_files(&ord.work()),
        0,
        "held maintenance lock must coalesce/skip concurrent auto-pack"
    );
    drop(maint_guard);

    // Hold .ord/lock: try_open_write_nonblocking must return None immediately,
    // and invoking the worker directly still packs loose objects without blocking.
    let write_repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    assert!(
        Repo::try_open_write_nonblocking(&ord.work(), &repo_dir, Some("test"))
            .unwrap()
            .is_none(),
        "try_open_write_nonblocking must return None while .ord/lock is held"
    );
    let worker_out = ord.run([
        "__auto-pack-worker",
        "--repo-root",
        ord.work().to_str().unwrap(),
        "--repo-dir",
        repo_dir.to_str().unwrap(),
    ]);
    assert_ok(&worker_out, "direct worker while write lock held");
    drop(write_repo);

    assert_eq!(
        count_pack_idx_files(&ord.work()),
        1,
        "worker should pack loose objects without waiting for .ord/lock"
    );
    assert_ok(&ord.run_in_process(["verify"]), "verify");
}

#[test]
fn ord_auto_pack_sync_env_controls_run_synchronously_in_subprocess() {
    let ord = OrdHarness::shared("auto-pack-sync-env");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "1"]),
        "set threshold 1",
    );

    fs::write(ord.work().join("a.txt"), b"sync via ORD_AUTO_PACK=sync\n").unwrap();
    let mut cmd = ord.command(["save", "-m", "sync 1"]);
    cmd.env("ORD_AUTO_PACK", OsStr::new("sync"));
    assert_ok(&cmd.output().unwrap(), "ORD_AUTO_PACK=sync");
    assert_eq!(
        count_pack_idx_files(&ord.work()),
        1,
        "ORD_AUTO_PACK=sync must finish packing before save exits"
    );

    fs::write(ord.work().join("b.txt"), b"sync via ORD_AUTO_PACK_SYNC=1\n").unwrap();
    let mut cmd = ord.command(["save", "-m", "sync 2"]);
    cmd.env("ORD_AUTO_PACK_SYNC", OsStr::new("1"));
    assert_ok(&cmd.output().unwrap(), "ORD_AUTO_PACK_SYNC=1");
    assert_eq!(
        count_pack_idx_files(&ord.work()),
        2,
        "ORD_AUTO_PACK_SYNC=1 must finish packing before save exits"
    );
}

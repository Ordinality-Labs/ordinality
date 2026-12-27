//! Integration tests for detached background auto-pack worker, advisory
//! loose-object hint gating, non-blocking locking, and sync overrides.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_core::loose_hint::{
    read_loose_hint, reset_loose_hint, try_acquire_auto_pack_lock, LooseObjectHint, LOOSE_HINT_FILE,
};
use pqvcs_cli_proof::commands::auto_pack::run_auto_pack_worker;
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;

fn assert_ok(out: &std::process::Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (status {:?}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn count_pack_idx_files(work: &Path) -> usize {
    let packs_dir = work.join(".ord/objects/packs");
    let Ok(entries) = fs::read_dir(&packs_dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "idx"))
        .count()
}

fn wait_for_condition(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    pred()
}

#[test]
fn below_threshold_save_uses_loose_hint_without_scanning_all_shards() {
    let ord = OrdHarness::shared("auto-pack-hint-gate");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "20"]),
        "set threshold 20",
    );

    // Plant 30 loose objects directly in the store (above threshold 20),
    // then set the advisory hint below threshold (1 object, 64 bytes).
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        for i in 0..30u32 {
            let encoded = Blob {
                content: format!("planted-loose-{i}").into_bytes(),
            }
            .encode()
            .unwrap();
            let _ = repo.store().put(&encoded).unwrap();
        }
        reset_loose_hint(repo.dir(), 1, 64);
    }

    // A small save adds only ~5 objects, keeping hint (1 + ~5 = ~6) < 20.
    // Because the hint gate skips list_loose_objects(), no packfile is created.
    fs::write(ord.work().join("small.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "below hint threshold"]), "save");

    assert_eq!(
        count_pack_idx_files(&ord.work()),
        0,
        "below-threshold hint must skip full loose-object scan and packing"
    );
    let hint = read_loose_hint(&ord.work().join(".ord")).expect("hint should be updated");
    assert!(hint.objects > 1 && hint.objects < 20, "hint={hint:?}");
}

#[test]
fn detached_auto_pack_worker_packs_in_background_and_does_not_block_stdout() {
    let ord = OrdHarness::shared("auto-pack-detached-bg");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "16"]),
        "set threshold 16",
    );

    for i in 0..30u32 {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("detached auto-pack payload {i}\n").repeat(64),
        )
        .unwrap();
    }

    // Explicitly opt OUT of OrdHarness's sync test default so `ord save`
    // spawns the real detached background worker with closed stdio handles.
    let mut cmd = ord.command(["save", "-m", "trigger detached worker"]);
    cmd.env_remove("ORD_AUTO_PACK_SYNC");
    let out = cmd.output().unwrap();
    assert_ok(&out, "detached save");
    assert!(
        !out.stdout.is_empty(),
        "foreground save should print confirmation cleanly without hanging on worker stdio"
    );

    // Wait for the detached background worker to publish the packfile and
    // unlink superseded loose objects.
    let packed = wait_for_condition(Duration::from_secs(15), || {
        count_pack_idx_files(&ord.work()) >= 1 && {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            repo.store().list_loose_objects().unwrap().is_empty()
        }
    });
    assert!(
        packed,
        "detached background worker did not finish packing and cleaning loose objects in time"
    );

    assert_ok(&ord.run(["verify"]), "verify after detached auto-pack");
    assert_ok(&ord.run(["log"]), "log after detached auto-pack");
}

#[test]
fn auto_pack_lock_prevents_overlapping_workers_and_write_lock_contention_skips_loose_removal() {
    let ord = OrdHarness::shared("auto-pack-lock-contention");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "1"]),
        "set threshold 1",
    );

    // 1. Holding `.ord/auto-pack.lock` prevents overlapping workers and does
    //    not fail foreground `ord save`.
    let repo_dir = ord.work().join(".ord");
    let pack_lock = try_acquire_auto_pack_lock(&repo_dir)
        .unwrap()
        .expect("acquire auto-pack.lock");

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    let mut cmd = ord.command(["save", "-m", "save while pack lock held"]);
    cmd.env_remove("ORD_AUTO_PACK_SYNC");
    let out = cmd.output().unwrap();
    assert_ok(&out, "save while auto-pack.lock held");
    assert_eq!(
        count_pack_idx_files(&ord.work()),
        0,
        "no packer should run while auto-pack.lock is held"
    );
    drop(pack_lock);

    // 2. Holding `LockMode::Write` while `run_auto_pack_worker` runs must
    //    still durably publish `.pack` + `.idx` and skip loose removal cleanly.
    let write_repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let loose_before = write_repo.store().list_loose_objects().unwrap().len();
    assert!(loose_before > 0);

    let summary = run_auto_pack_worker(&repo_dir, None)
        .expect("worker must not fail on write-lock contention")
        .expect("worker should publish packfile");
    assert!(summary.pack.is_some());
    assert_eq!(
        summary.loose_removed, 0,
        "loose removal must be skipped while foreground holds LockMode::Write"
    );
    assert_eq!(count_pack_idx_files(&ord.work()), 1);
    assert_eq!(
        write_repo.store().list_loose_objects().unwrap().len(),
        loose_before,
        "loose files must remain untouched while write lock is held"
    );
    drop(write_repo);

    // 3. Once the write lock is released, a subsequent worker removes the
    //    redundant loose copies without creating a duplicate packfile.
    let cleanup = run_auto_pack_worker(&repo_dir, None)
        .unwrap()
        .expect("cleanup should remove redundant loose copies");
    assert!(cleanup.pack.is_none());
    assert_eq!(cleanup.loose_removed, loose_before as u64);
    assert_eq!(count_pack_idx_files(&ord.work()), 1);
    assert_ok(
        &ord.run(["verify"]),
        "verify after lock contention recovery",
    );
}

#[test]
fn preserve_loose_and_sync_overrides_and_gc_hint_reset() {
    let ord = OrdHarness::shared("auto-pack-preserve-and-gc");
    assert_ok(&ord.run(["init", "--no-git"]), "init");
    assert_ok(
        &ord.run(["config", "set", "auto_pack_loose_objects", "1"]),
        "set threshold 1",
    );

    // ORD_AUTO_PACK=0 must disable auto-pack even if ORD_AUTO_PACK_SYNC=1 is set.
    fs::write(ord.work().join("first.txt"), b"first\n").unwrap();
    let mut cmd = ord.command(["save", "-m", "disabled despite sync"]);
    cmd.env("ORD_AUTO_PACK", "0").env("ORD_AUTO_PACK_SYNC", "1");
    assert_ok(&cmd.output().unwrap(), "save with ORD_AUTO_PACK=0");
    assert_eq!(count_pack_idx_files(&ord.work()), 0);

    // Plant an object to preserve and invoke the worker directly with preserve_loose.
    let preserved_bytes = Blob {
        content: b"preserved-warrant-object".to_vec(),
    }
    .encode()
    .unwrap();
    let preserved_id = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        repo.store().put(&preserved_bytes).unwrap()
    };
    let repo_dir = ord.work().join(".ord");
    let summary = run_auto_pack_worker(&repo_dir, Some(&preserved_id))
        .unwrap()
        .expect("worker should pack");
    assert!(summary.pack.is_some());

    // Preserved object must still exist as a loose file on disk.
    let remaining_loose = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        repo.store().list_loose_objects().unwrap()
    };
    assert_eq!(remaining_loose.len(), 1);
    assert_eq!(remaining_loose[0].0, preserved_id);

    // ORD_AUTO_PACK=sync triggers synchronous packing even when ORD_AUTO_PACK_SYNC is unset.
    fs::write(ord.work().join("second.txt"), b"second\n").unwrap();
    let mut cmd = ord.command(["save", "-m", "sync via ORD_AUTO_PACK=sync"]);
    cmd.env_remove("ORD_AUTO_PACK_SYNC")
        .env("ORD_AUTO_PACK", "sync");
    assert_ok(&cmd.output().unwrap(), "save with ORD_AUTO_PACK=sync");
    assert!(count_pack_idx_files(&ord.work()) >= 2);

    // `ord gc` resets `.ord/loose-hint` to (0, 0).
    assert_ok(&ord.run(["gc"]), "ord gc");
    assert_eq!(
        read_loose_hint(&repo_dir),
        Some(LooseObjectHint {
            objects: 0,
            bytes: 0,
        })
    );

    // Corrupting `.ord/loose-hint` falls back gracefully on the next save.
    fs::write(repo_dir.join(LOOSE_HINT_FILE), b"not-a-valid-hint").unwrap();
    fs::write(ord.work().join("third.txt"), b"third\n").unwrap();
    assert_ok(
        &ord.run(["save", "-m", "after corrupt hint"]),
        "save after corrupt hint",
    );
    assert_ok(&ord.run(["verify"]), "verify");
}

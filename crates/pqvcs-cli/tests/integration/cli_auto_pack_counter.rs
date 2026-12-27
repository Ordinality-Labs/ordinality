//! Integration tests for the advisory loose-object counter used by
//! post-save auto-pack checks and reconciled by `ord gc`.

use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::store::LooseObjectStats;

fn assert_ok(out: &std::process::Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (status={:?})\nstdout: {}\nstderr: {}",
        out.status.code(),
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

fn exact_loose_stats(repo: &Repo) -> LooseObjectStats {
    let alg = repo.store().alg();
    let mut count = 0u64;
    let mut bytes = 0u64;
    for (id, len) in repo.store().list_loose_objects().unwrap() {
        if id.alg() == alg {
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(len);
        }
    }
    LooseObjectStats { count, bytes }
}

#[test]
fn save_rebuilds_deleted_or_corrupted_loose_counter_without_error() {
    let ord = OrdHarness::shared("auto-pack-counter-recovery");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "first save"]), "save 1");

    let counter_path = ord.work().join(".ord/loose-objects.cache");
    assert!(
        counter_path.is_file(),
        "expected advisory counter file to exist after init/save"
    );

    // 1. Delete the counter file; next save must rebuild it cleanly with no warning/error.
    fs::remove_file(&counter_path).unwrap();
    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    let out = ord.run_in_process(["save", "-m", "after delete"]);
    assert_ok(&out, "save after deleting counter");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("automatic packfile compaction skipped"),
        "unexpected auto-pack warning: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(counter_path.is_file(), "counter should be rebuilt");
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert_eq!(
            repo.store().read_loose_counter(),
            Some(exact_loose_stats(&repo))
        );
    }

    // 2. Corrupt the counter file and plant a `.tmp-*` staging file; next save must
    //    rebuild cleanly and ignore `.tmp-*` files.
    fs::write(&counter_path, b"corrupt-counter-payload-bytes").unwrap();
    let sha_dir = ord.work().join(".ord/objects/sha384/00");
    fs::create_dir_all(&sha_dir).unwrap();
    fs::write(sha_dir.join(".tmp-orphaned-staging"), b"partial").unwrap();

    fs::write(ord.work().join("c.txt"), b"gamma\n").unwrap();
    let out = ord.run_in_process(["save", "-m", "after corrupt"]);
    assert_ok(&out, "save after corrupting counter");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("automatic packfile compaction skipped"),
        "unexpected auto-pack warning: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert_eq!(
            repo.store().read_loose_counter(),
            Some(exact_loose_stats(&repo))
        );
    }

    assert_ok(&ord.run_in_process(["verify"]), "verify after recovery");
}

#[test]
fn gc_resets_loose_counter_so_subsequent_saves_stay_accurate() {
    let ord = OrdHarness::shared("auto-pack-counter-gc-reset");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "save 1"]), "save 1");
    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "save 2"]), "save 2");

    // Artificially inflate the advisory counter to simulate stale metadata before `ord gc`.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        repo.store().write_loose_counter(LooseObjectStats {
            count: 999,
            bytes: 999_999,
        });
    }

    assert_ok(&ord.run_in_process(["gc"]), "gc");
    assert_eq!(count_pack_idx_files(&ord.work()), 1);
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert_eq!(
            repo.store().read_loose_counter(),
            Some(LooseObjectStats { count: 0, bytes: 0 }),
            "ord gc must reconcile the advisory counter to zero"
        );
    }

    // Subsequent save below threshold must update counter from 0 without packing.
    fs::write(ord.work().join("c.txt"), b"gamma\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "save 3"]), "save 3");
    assert_eq!(
        count_pack_idx_files(&ord.work()),
        1,
        "subsequent save below threshold should not trigger spurious auto-pack"
    );
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert_eq!(
            repo.store().read_loose_counter(),
            Some(exact_loose_stats(&repo))
        );
    }

    assert_ok(&ord.run_in_process(["verify"]), "verify");
}

//! Integration tests for the advisory loose-object counter used by
//! post-save auto-pack checks and reconciled by `ord gc`.

use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel_store::LooseObjectStats;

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

#[test]
fn bulk_save_streams_directly_to_packfile_and_honors_ord_auto_pack_override() {
    use std::ffi::OsStr;

    let packed_ord = OrdHarness::shared("direct-pack-bulk-save");
    assert_ok(
        &packed_ord.run_in_process(["init", "--no-git"]),
        "init packed",
    );

    let src = packed_ord.work().join("bulk");
    fs::create_dir_all(&src).unwrap();
    for i in 0..300usize {
        fs::write(
            src.join(format!("file_{i:04}.txt")),
            format!("direct-to-pack bulk payload line {i:04}\n").repeat(8),
        )
        .unwrap();
    }

    let out = packed_ord.run_in_process(["save", "-m", "bulk initial save"]);
    assert_ok(&out, "bulk save");
    assert_eq!(
        count_pack_idx_files(&packed_ord.work()),
        1,
        "expected bulk save to publish one packfile directly"
    );
    {
        let repo = Repo::open(&packed_ord.work(), LockMode::Read).unwrap();
        let loose_count = repo.store().list_loose_objects().unwrap().len();
        assert!(
            loose_count < 16,
            "expected bulk objects packed directly without loose copies, got {loose_count} loose"
        );
    }
    assert_ok(&packed_ord.run_in_process(["verify"]), "verify packed bulk");

    // ORD_AUTO_PACK=0 forces loose staging even for a 300-file bulk save.
    let loose_ord = OrdHarness::shared("direct-pack-bulk-save-disabled");
    assert_ok(
        &loose_ord.run_in_process(["init", "--no-git"]),
        "init loose",
    );
    let src2 = loose_ord.work().join("bulk");
    fs::create_dir_all(&src2).unwrap();
    for i in 0..300usize {
        fs::write(
            src2.join(format!("file_{i:04}.txt")),
            format!("loose bulk payload line {i:04}\n").repeat(8),
        )
        .unwrap();
    }
    let out_loose = loose_ord.run_in_process_with_env(
        &loose_ord.work(),
        ["save", "-m", "bulk loose save"],
        &[("ORD_AUTO_PACK", Some(OsStr::new("0")))],
    );
    assert_ok(&out_loose, "bulk save with ORD_AUTO_PACK=0");
    assert_eq!(
        count_pack_idx_files(&loose_ord.work()),
        0,
        "ORD_AUTO_PACK=0 must disable direct-to-pack batching"
    );
    {
        let repo = Repo::open(&loose_ord.work(), LockMode::Read).unwrap();
        assert!(repo.store().list_loose_objects().unwrap().len() >= 300);
    }
}

#[test]
fn bulk_agent_save_preserves_warrant_loose_while_packing_bulk_objects() {
    let ord = OrdHarness::shared("direct-pack-agent-preserve-loose");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");

    let src = ord.work().join("bulk");
    fs::create_dir_all(&src).unwrap();
    for i in 0..300usize {
        fs::write(
            src.join(format!("file_{i:04}.txt")),
            format!("agent bulk payload {i:04}\n").repeat(4),
        )
        .unwrap();
    }

    let ord_bin = pqvcs_cli_test_support::binary();
    let out = ord.run([
        "agent",
        "--sandbox",
        "off",
        "--name",
        "bot",
        "--",
        ord_bin.to_str().unwrap(),
        "save",
        "--json",
        "-m",
        "agent bulk save",
    ]);
    assert_ok(&out, "agent bulk save");

    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let marker = "\"proof_path\":\"";
    let start = stdout_text
        .find(marker)
        .expect("expected proof_path in agent save JSON")
        + marker.len();
    let end = start
        + stdout_text[start..]
            .find('"')
            .expect("expected closing quote for proof_path");
    let proof_path_unescaped = stdout_text[start..end].replace("\\\\", "\\");
    let proof_path = Path::new(&proof_path_unescaped);
    assert!(
        proof_path.is_file(),
        "warrant loose file at {} must remain intact on disk",
        proof_path.display()
    );
    assert_eq!(
        count_pack_idx_files(&ord.work()),
        1,
        "expected bulk agent save to pack bulk objects into one packfile"
    );
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let loose_count = repo.store().list_loose_objects().unwrap().len();
        assert!(
            (1..16).contains(&loose_count),
            "expected warrant loose + init objects only, got {loose_count}"
        );
    }
    assert_ok(&ord.run_in_process(["verify"]), "verify agent bulk save");
}

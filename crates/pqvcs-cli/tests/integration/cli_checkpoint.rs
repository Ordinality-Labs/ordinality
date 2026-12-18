//! Regression tests for the incremental `.sor/index` checkpoint.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};

use crate::cli_git_colocate::{git_ok, ok, sor_command};
use crate::common::Sor;

fn save(sor: &Sor, file: &str, bytes: &[u8], message: &str) {
    fs::write(sor.work().join(file), bytes).unwrap();
    ok(sor_command(sor, &["save", "-m", message]));
}

fn git_commit(sor: &Sor, file: &str, bytes: &[u8], message: &str) {
    fs::write(sor.work().join(file), bytes).unwrap();
    git_ok(sor, &["add", file]);
    git_ok(sor, &["commit", "-m", message]);
}

fn sor_index(sor: &Sor) -> PathBuf {
    sor.work().join(".sor").join("index")
}

fn sor_oplog(sor: &Sor) -> PathBuf {
    sor.work().join(".sor").join("oplog")
}

#[test]
fn cache_miss_and_corruption_fall_back_silently_and_rebuild() {
    let sor = Sor::new("checkpoint-corrupt");
    ok(sor_command(&sor, &["init"]));
    save(&sor, "a.txt", b"one\n", "first save");
    save(&sor, "a.txt", b"two\n", "second save");
    ok(sor_command(&sor, &["undo"]));
    ok(sor_command(&sor, &["undo"])); // redo
    git_commit(&sor, "g.txt", b"from git\n", "git side commit");
    ok(sor_command(&sor, &["git", "sync"]));
    save(&sor, "a.txt", b"three\n", "third save");

    assert!(
        sor_index(&sor).is_file(),
        ".sor/index should exist after saves"
    );
    let baseline_log = ok(sor_command(&sor, &["log"])).stdout;
    let baseline_ops = ok(sor_command(&sor, &["log", "--ops"])).stdout;
    let baseline_status = ok(sor_command(&sor, &["status"])).stdout;
    let valid_bytes = fs::read(sor_index(&sor)).unwrap();
    assert!(valid_bytes.len() > 32);

    // 1. Cache miss (deleted .sor/index): read-only commands recover silently without creating it.
    fs::remove_file(sor_index(&sor)).unwrap();
    assert_eq!(ok(sor_command(&sor, &["log"])).stdout, baseline_log);
    assert_eq!(
        ok(sor_command(&sor, &["log", "--ops"])).stdout,
        baseline_ops
    );
    assert!(
        !sor_index(&sor).exists(),
        "read-only ord log must not create .sor/index"
    );
    // Writing command (ord git sync) rebuilds .sor/index.
    ok(sor_command(&sor, &["git", "sync"]));
    assert!(
        sor_index(&sor).is_file(),
        "writing command should rebuild .sor/index"
    );

    // 2. Corruptions: truncated, payload byte flipped, CRC32C trailer flipped, version bumped, garbage.
    let mut corruptions: Vec<(&str, Vec<u8>)> = Vec::new();
    corruptions.push(("truncated", valid_bytes[..valid_bytes.len() / 2].to_vec()));
    {
        let mut flipped = valid_bytes.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x5a;
        corruptions.push(("payload_flip", flipped));
    }
    {
        let mut crc_flipped = valid_bytes.clone();
        let last = crc_flipped.len() - 1;
        crc_flipped[last] ^= 0xff;
        corruptions.push(("crc_flip", crc_flipped));
    }
    {
        // Domain tag prefix is followed by CBOR map; mutating byte 0 corrupts the domain tag / header.
        let mut header_mutated = valid_bytes.clone();
        header_mutated[0] ^= 0x01;
        corruptions.push(("header_mutated", header_mutated));
    }
    corruptions.push(("garbage", b"not a valid checkpoint".to_vec()));

    for (label, bad_bytes) in corruptions {
        fs::write(sor_index(&sor), &bad_bytes).unwrap();
        assert_eq!(
            ok(sor_command(&sor, &["log"])).stdout,
            baseline_log,
            "ord log mismatch on {label}"
        );
        assert_eq!(
            ok(sor_command(&sor, &["log", "--ops"])).stdout,
            baseline_ops,
            "ord log --ops mismatch on {label}"
        );
        // Read-only command must not overwrite the corrupt file.
        assert_eq!(
            fs::read(sor_index(&sor)).unwrap(),
            bad_bytes,
            "read-only command modified .sor/index on {label}"
        );
        // Writing command silently recovers and atomically replaces .sor/index.
        assert_eq!(
            ok(sor_command(&sor, &["status"])).stdout,
            baseline_status,
            "ord status mismatch on {label}"
        );
        ok(sor_command(&sor, &["git", "sync"]));
        let rebuilt = fs::read(sor_index(&sor)).unwrap();
        assert_ne!(
            rebuilt, bad_bytes,
            "writing command should replace corrupt .sor/index on {label}"
        );
    }
}

#[test]
fn incremental_catchup_matches_full_replay_across_saves_undos_and_git_syncs() {
    let sor = Sor::new("checkpoint-catchup");
    ok(sor_command(&sor, &["init"]));
    save(&sor, "a.txt", b"v1\n", "save 1");
    git_commit(&sor, "b.txt", b"git 1\n", "git commit 1");
    ok(sor_command(&sor, &["git", "sync"]));
    save(&sor, "a.txt", b"v2\n", "save 2");

    // Snapshot the checkpoint at this intermediate point.
    let stale_checkpoint = fs::read(sor_index(&sor)).unwrap();

    // Perform more operations: undo, redo, another save, a git commit, sync, and another undo.
    ok(sor_command(&sor, &["undo"]));
    ok(sor_command(&sor, &["undo"]));
    save(&sor, "a.txt", b"v3\n", "save 3");
    git_commit(&sor, "c.txt", b"git 2\n", "git commit 2");
    ok(sor_command(&sor, &["git", "sync"]));
    save(&sor, "a.txt", b"v4\n", "save 4");
    ok(sor_command(&sor, &["undo"]));

    // Full replay baseline (with .sor/index removed).
    fs::remove_file(sor_index(&sor)).unwrap();
    let full_log = ok(sor_command(&sor, &["log"])).stdout;
    let full_ops = ok(sor_command(&sor, &["log", "--ops"])).stdout;
    let full_repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (full_idx, _) = OpIndex::open_read_only(&full_repo).unwrap();

    // Restore the stale checkpoint and exercise incremental catch-up.
    fs::write(sor_index(&sor), &stale_checkpoint).unwrap();
    let catchup_log = ok(sor_command(&sor, &["log"])).stdout;
    let catchup_ops = ok(sor_command(&sor, &["log", "--ops"])).stdout;
    assert_eq!(catchup_log, full_log);
    assert_eq!(catchup_ops, full_ops);

    let (catchup_idx, _) = OpIndex::open_read_only(&full_repo).unwrap();
    assert_eq!(catchup_idx.ops().len(), full_idx.ops().len());
    assert_eq!(catchup_idx.current_view(), full_idx.current_view());
    assert_eq!(catchup_idx.revisions(), full_idx.revisions());
    for pos in 0..full_idx.ops().len() {
        assert_eq!(
            catchup_idx.ops()[pos].undone,
            full_idx.ops()[pos].undone,
            "undone mismatch at position {pos}"
        );
        assert_eq!(
            catchup_idx.ops()[pos].outputs,
            full_idx.ops()[pos].outputs,
            "outputs mismatch at position {pos}"
        );
        assert_eq!(
            catchup_idx.ops()[pos].client_time,
            full_idx.ops()[pos].client_time,
            "client_time mismatch at position {pos}"
        );
    }

    // Read-only catch-up must not have modified the stale checkpoint on disk.
    assert_eq!(fs::read(sor_index(&sor)).unwrap(), stale_checkpoint);
    drop(full_repo);

    // Writer open catches up and advances .sor/index on disk.
    let write_repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (write_idx, _) = OpIndex::open(&write_repo).unwrap();
    assert_eq!(write_idx.ops().len(), full_idx.ops().len());
    assert_ne!(fs::read(sor_index(&sor)).unwrap(), stale_checkpoint);
}

#[test]
fn torn_tail_recovery_anchors_checkpoint_at_recovered_end() {
    let sor = Sor::new("checkpoint-torn-tail");
    ok(sor_command(&sor, &["init"]));
    save(&sor, "a.txt", b"v1\n", "save 1");
    save(&sor, "a.txt", b"v2\n", "save 2");

    let clean_oplog_len = fs::metadata(sor_oplog(&sor)).unwrap().len();
    let baseline_log = ok(sor_command(&sor, &["log"])).stdout;

    // Append torn-tail bytes to .sor/oplog.
    let garbage = [
        0xdeu8, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    ];
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(sor_oplog(&sor))
            .unwrap();
        f.write_all(&garbage).unwrap();
        f.sync_data().unwrap();
    }

    // Read-only open reports the unrecovered tail without truncating.
    {
        let ro = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (_idx, report) = OpIndex::open_read_only(&ro).unwrap();
        assert_eq!(report.unrecovered_tail_bytes, garbage.len() as u64);
        assert_eq!(report.unrecovered_tail_offset, clean_oplog_len);
    }

    // Writer open truncates the torn tail and anchors .sor/index at the recovered end.
    {
        let rw = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let (_idx, report) = OpIndex::open(&rw).unwrap();
        assert_eq!(report.discarded_tail_bytes, garbage.len() as u64);
        assert_eq!(
            fs::metadata(sor_oplog(&sor)).unwrap().len(),
            clean_oplog_len
        );
    }

    // Subsequent read-only open hits the clean checkpoint with zero tail bytes.
    {
        let ro = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (_idx, report) = OpIndex::open_read_only(&ro).unwrap();
        assert_eq!(report.unrecovered_tail_bytes, 0);
        assert_eq!(report.unrecovered_tail_offset, clean_oplog_len);
    }
    assert_eq!(ok(sor_command(&sor, &["log"])).stdout, baseline_log);
}

#[cfg(unix)]
#[test]
fn read_only_directory_succeeds_with_missing_or_stale_checkpoint() {
    use std::os::unix::fs::PermissionsExt;

    struct ModeGuard(PathBuf, u32);
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
        }
    }

    let sor = Sor::new("checkpoint-readonly");
    ok(sor_command(&sor, &["init"]));
    save(&sor, "a.txt", b"v1\n", "save 1");
    let stale_index = fs::read(sor_index(&sor)).unwrap();
    save(&sor, "a.txt", b"v2\n", "save 2");
    save(&sor, "a.txt", b"v3\n", "save 3");

    let baseline_log = ok(sor_command(&sor, &["log"])).stdout;
    let baseline_ops = ok(sor_command(&sor, &["log", "--ops"])).stdout;
    let sor_dir = sor.work().join(".sor");

    // Case A: Missing .sor/index in a read-only .sor directory.
    fs::remove_file(sor_index(&sor)).unwrap();
    {
        fs::set_permissions(&sor_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeGuard(sor_dir.clone(), 0o755);

        assert_eq!(ok(sor_command(&sor, &["log"])).stdout, baseline_log);
        assert_eq!(
            ok(sor_command(&sor, &["log", "--ops"])).stdout,
            baseline_ops
        );
        assert!(!sor_index(&sor).exists());
    }

    // Case B: Stale .sor/index in a read-only .sor directory.
    fs::write(sor_index(&sor), &stale_index).unwrap();
    {
        fs::set_permissions(sor_index(&sor), fs::Permissions::from_mode(0o444)).unwrap();
        let _file_guard = ModeGuard(sor_index(&sor), 0o644);
        fs::set_permissions(&sor_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let _dir_guard = ModeGuard(sor_dir.clone(), 0o755);

        assert_eq!(ok(sor_command(&sor, &["log"])).stdout, baseline_log);
        assert_eq!(
            ok(sor_command(&sor, &["log", "--ops"])).stdout,
            baseline_ops
        );
        assert_eq!(fs::read(sor_index(&sor)).unwrap(), stale_index);
    }
}

#[test]
fn verify_detects_tampered_oplog_even_when_checkpoint_is_intact() {
    let sor = Sor::new("checkpoint-verify");
    ok(sor_command(&sor, &["init"]));
    save(&sor, "a.txt", b"v1\n", "save 1");
    save(&sor, "a.txt", b"v2\n", "save 2");
    save(&sor, "a.txt", b"v3\n", "save 3");

    assert!(sor_index(&sor).is_file());
    ok(sor_command(&sor, &["verify"]));

    // Tamper with a byte near the beginning of .sor/oplog (leaving .sor/index intact).
    let mut oplog_bytes = fs::read(sor_oplog(&sor)).unwrap();
    assert!(oplog_bytes.len() > 64);
    oplog_bytes[32] ^= 0xff;
    fs::write(sor_oplog(&sor), &oplog_bytes).unwrap();

    let out = sor_command(&sor, &["verify"]).output().unwrap();
    assert!(
        !out.status.success(),
        "ord verify must fail on tampered .sor/oplog even with intact .sor/index"
    );
}

#[test]
fn warm_checkpoint_hit_does_not_read_historical_git_sync_objects() {
    let sor = Sor::new("checkpoint-warm-no-old-reads");
    ok(sor_command(&sor, &["init"]));
    save(&sor, "a.txt", b"v1\n", "save 1");
    save(&sor, "a.txt", b"v2\n", "save 2");
    save(&sor, "a.txt", b"v3\n", "save 3");

    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let old_sync_id = idx
        .ops()
        .iter()
        .find_map(|op| op.outputs.get(1))
        .expect("colocated repo should have at least one Git_Sync_Record output")
        .clone();
    let old_sync_path = repo.store().object_path(&old_sync_id);
    assert!(old_sync_path.is_file());
    drop(repo);

    // Remove the historical GitSyncRecord object while keeping .sor/index warm.
    fs::remove_file(&old_sync_path).unwrap();

    // Warm checkpoint hit must succeed without reading that historical object.
    let ro = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (warm_idx, _) = OpIndex::open_read_only(&ro).unwrap();
    assert_eq!(warm_idx.ops().len(), idx.ops().len());
    drop(ro);

    // Authoritative verify must still detect the missing object.
    let verify_out = sor_command(&sor, &["verify"]).output().unwrap();
    assert!(
        !verify_out.status.success(),
        "ord verify must still detect missing historical object"
    );
}

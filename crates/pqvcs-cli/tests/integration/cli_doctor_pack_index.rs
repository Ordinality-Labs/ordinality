//! Integration tests for typed pack index errors, read-only `ord doctor` /
//! `ord verify` diagnostics on corrupt or missing `.idx` files, and guarded
//! `.idx` rebuild via `ord doctor --fix` and `ord verify --repair`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_test_support::OrdHarness;

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = fs::read_dir(root) else {
        return out;
    };
    let mut stack = vec![root.to_path_buf()];
    drop(entries);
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

fn init_packed_repo(label: &str) -> (OrdHarness, PathBuf, PathBuf) {
    let ord = OrdHarness::shared(label);
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), "hello world\n".repeat(128)).unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "v1"]), "save v1");
    fs::write(ord.work().join("a.txt"), "hello world v2\n".repeat(128)).unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "v2"]), "save v2");

    // Pack all reachable objects and remove loose copies.
    assert_ok(&ord.run_in_process(["gc"]), "gc");

    let packs_dir = ord.work().join(".ord").join("objects").join("packs");
    let mut idx_paths = Vec::new();
    for entry in fs::read_dir(&packs_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("idx") {
            idx_paths.push(path);
        }
    }
    assert_eq!(
        idx_paths.len(),
        1,
        "expected exactly one published .idx file after gc"
    );
    let idx_path = idx_paths.pop().unwrap();
    let pack_path = idx_path.with_extension("pack");
    assert!(pack_path.exists());
    (ord, pack_path, idx_path)
}

#[test]
fn corrupt_pack_index_diagnosed_read_only_and_rebuilt_by_doctor_fix() {
    let (ord, _pack_path, idx_path) = init_packed_repo("corrupt-idx-doctor-fix");
    let packs_dir = ord.work().join(".ord").join("objects").join("packs");
    let idx_name = idx_path.file_name().unwrap().to_str().unwrap().to_owned();

    // Truncate `.idx` file to simulate disk corruption.
    fs::write(&idx_path, b"ORDPIDX").unwrap();
    let before_packs = snapshot_tree(&packs_dir);

    // 1. `ord status` reports the exact `.idx` path and suggests repair without writing.
    let status = ord.run_in_process(["status"]);
    assert_eq!(status.status.code(), Some(1));
    let status_stderr = String::from_utf8_lossy(&status.stderr);
    assert!(status_stderr.contains(&idx_name), "{status_stderr}");
    assert!(
        status_stderr.contains("ord doctor --fix") || status_stderr.contains("ord verify --repair"),
        "{status_stderr}"
    );
    assert_eq!(before_packs, snapshot_tree(&packs_dir));

    // 2. `ord verify` reports the exact `.idx` path (not a loose object path) without writing.
    let verify = ord.run_in_process(["verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let verify_stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(verify_stderr.contains(&idx_name), "{verify_stderr}");
    assert!(
        verify_stderr.contains("ord doctor --fix") || verify_stderr.contains("ord verify --repair"),
        "{verify_stderr}"
    );
    assert!(
        !verify_stderr.contains("/objects/sha384/"),
        "{verify_stderr}"
    );
    assert_eq!(before_packs, snapshot_tree(&packs_dir));

    // 3. `ord doctor` fails `pack_indexes`, does not blame `working_copy_cache` or claim healthy.
    let doctor = ord.run_in_process(["doctor"]);
    assert_eq!(doctor.status.code(), Some(1));
    let doctor_stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(doctor_stdout.contains("pack_indexes"), "{doctor_stdout}");
    assert!(doctor_stdout.contains(&idx_name), "{doctor_stdout}");
    assert!(
        !doctor_stdout.contains("[ok] repository: healthy"),
        "{doctor_stdout}"
    );
    assert!(
        !doctor_stdout.contains("working_copy_cache"),
        "{doctor_stdout}"
    );
    assert_eq!(before_packs, snapshot_tree(&packs_dir));

    // 4. `ord doctor --fix --dry-run` previews rebuild without modifying `.ord/objects/packs/`.
    let dry_run = ord.run_in_process(["doctor", "--fix", "--dry-run"]);
    assert_eq!(dry_run.status.code(), Some(1));
    let dry_stdout = String::from_utf8_lossy(&dry_run.stdout);
    assert!(dry_stdout.contains(&idx_name), "{dry_stdout}");
    assert!(dry_stdout.contains("dry-run"), "{dry_stdout}");
    assert_eq!(before_packs, snapshot_tree(&packs_dir));

    // 5. `ord doctor --fix --yes` rebuilds the `.idx` and restores full repository health.
    let fix = ord.run_in_process(["doctor", "--fix", "--yes"]);
    assert_ok(&fix, "doctor --fix --yes");
    let fix_stdout = String::from_utf8_lossy(&fix.stdout);
    assert!(fix_stdout.contains("[repaired]"), "{fix_stdout}");
    assert!(fix_stdout.contains(&idx_name), "{fix_stdout}");
    assert!(fix_stdout.contains("doctor: healthy"), "{fix_stdout}");

    assert_ok(&ord.run_in_process(["status"]), "status after doctor --fix");
    assert_ok(&ord.run_in_process(["log"]), "log after doctor --fix");
    assert_ok(&ord.run_in_process(["verify"]), "verify after doctor --fix");
    fs::write(ord.work().join("a.txt"), "hello world v3\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "v3"]),
        "save after doctor --fix",
    );
    assert_ok(&ord.run_in_process(["gc"]), "gc after doctor --fix");
}

#[test]
fn missing_pack_index_detected_and_rebuilt_by_verify_repair() {
    let (ord, pack_path, idx_path) = init_packed_repo("missing-idx-verify-repair");
    let packs_dir = ord.work().join(".ord").join("objects").join("packs");
    let pack_name = pack_path.file_name().unwrap().to_str().unwrap().to_owned();
    let idx_name = idx_path.file_name().unwrap().to_str().unwrap().to_owned();

    // Delete `.idx` while keeping `.pack`.
    fs::remove_file(&idx_path).unwrap();
    let before_packs = snapshot_tree(&packs_dir);

    // 1. `ord doctor` detects the orphaned `.pack` and missing `.idx` without writing.
    let doctor = ord.run_in_process(["doctor"]);
    assert_eq!(doctor.status.code(), Some(1));
    let doctor_stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(doctor_stdout.contains("pack_indexes"), "{doctor_stdout}");
    assert!(doctor_stdout.contains(&pack_name), "{doctor_stdout}");
    assert!(doctor_stdout.contains(&idx_name), "{doctor_stdout}");
    assert!(
        !doctor_stdout.contains("[ok] repository: healthy"),
        "{doctor_stdout}"
    );
    assert_eq!(before_packs, snapshot_tree(&packs_dir));

    // 2. `ord verify --repair --dry-run` plans rebuild without mutating `.ord/objects/packs/`.
    let dry_run = ord.run_in_process(["verify", "--repair", "--dry-run"]);
    assert_ok(&dry_run, "verify --repair --dry-run");
    let dry_stdout = String::from_utf8_lossy(&dry_run.stdout);
    assert!(dry_stdout.contains(&pack_name), "{dry_stdout}");
    assert!(dry_stdout.contains(&idx_name), "{dry_stdout}");
    assert!(dry_stdout.contains("dry-run"), "{dry_stdout}");
    assert_eq!(before_packs, snapshot_tree(&packs_dir));

    // 3. `ord verify --repair --yes` rebuilds `.idx` and verifies all reachable objects.
    let repair = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_ok(&repair, "verify --repair --yes");
    let repair_stdout = String::from_utf8_lossy(&repair.stdout);
    assert!(repair_stdout.contains(&idx_name), "{repair_stdout}");
    assert!(repair_stdout.contains(&pack_name), "{repair_stdout}");
    assert!(idx_path.exists());

    assert_ok(
        &ord.run_in_process(["status"]),
        "status after verify --repair",
    );
    assert_ok(&ord.run_in_process(["log"]), "log after verify --repair");
    assert_ok(
        &ord.run_in_process(["verify"]),
        "verify after verify --repair",
    );
    fs::write(ord.work().join("a.txt"), "hello world v3\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "v3"]),
        "save after verify --repair",
    );
    assert_ok(&ord.run_in_process(["gc"]), "gc after verify --repair");
}

#[test]
fn corrupt_pack_file_rejected_by_doctor_fix_and_verify_repair_without_mutation() {
    let (ord, pack_path, idx_path) = init_packed_repo("corrupt-pack-rejected");
    let packs_dir = ord.work().join(".ord").join("objects").join("packs");
    let pack_name = pack_path.file_name().unwrap().to_str().unwrap().to_owned();

    // Damage both `.idx` (delete) and `.pack` (flip a payload byte).
    fs::remove_file(&idx_path).unwrap();
    let mut pack_bytes = fs::read(&pack_path).unwrap();
    let mid = pack_bytes.len() / 2;
    pack_bytes[mid] ^= 0xFF;
    fs::write(&pack_path, &pack_bytes).unwrap();
    let before_packs = snapshot_tree(&packs_dir);

    // `ord doctor --fix --yes` refuses to publish a corrupt index and names `.pack`.
    let fix = ord.run_in_process(["doctor", "--fix", "--yes"]);
    assert_eq!(fix.status.code(), Some(1));
    let fix_stderr = String::from_utf8_lossy(&fix.stderr);
    assert!(fix_stderr.contains(&pack_name), "{fix_stderr}");
    assert_eq!(before_packs, snapshot_tree(&packs_dir));
    assert!(!idx_path.exists());

    // `ord verify --repair --yes` refuses to publish a corrupt index and names `.pack`.
    let repair = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_eq!(repair.status.code(), Some(1));
    let repair_stderr = String::from_utf8_lossy(&repair.stderr);
    assert!(repair_stderr.contains(&pack_name), "{repair_stderr}");
    assert_eq!(before_packs, snapshot_tree(&packs_dir));
    assert!(!idx_path.exists());
}

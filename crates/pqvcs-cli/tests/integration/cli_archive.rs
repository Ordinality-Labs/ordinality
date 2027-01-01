//! Integration tests for `ord archive` (`.tar`, `.tar.gz`, and `.zip` source archives).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use aws_lc_rs::digest::{digest, SHA256};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{stderr, stdout};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn op_count(repo_root: &std::path::Path) -> usize {
    let repo = Repo::open(repo_root, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

#[test]
fn archive_tar_targz_zip_extract_cleanly_and_are_byte_deterministic() {
    let mut b = Built::new_default("archive-formats-determinism");
    let readme = b.blob(b"# Hello Ordinality\n");
    let script = b.blob(b"#!/bin/sh\necho hi\n");
    let link_target = b.blob(b"README.md");
    let nested_app = b.blob(b"fn main() {}\n");
    let long_name = format!("{}.txt", "a".repeat(115));
    let long_blob = b.blob(b"long path payload\n");

    let app_tree = b.tree(&[(b"main.rs", EntryKind::File, &nested_app)]);
    let crates_tree = b.tree(&[(b"app", EntryKind::Directory, &app_tree)]);
    let root_tree = b.tree(&[
        (b"README.md", EntryKind::File, &readme),
        (b"bin.sh", EntryKind::Executable, &script),
        (b"crates", EntryKind::Directory, &crates_tree),
        (b"link.md", EntryKind::Symlink, &link_target),
        (long_name.as_bytes(), EntryKind::File, &long_blob),
    ]);
    let rev = b.change_with_parents(
        ChangeId([1; 16]),
        &[],
        &root_tree,
        b"release 1.0",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &rev);
    let rev_hex = hex::encode(rev.digest());

    let ord = b.finish();
    // Add an ignored/untracked file in the working copy to verify it is excluded when targeting rev.
    fs::write(ord.work().join("ignored.tmp"), b"should not appear").unwrap();
    let ops_before = op_count(&ord.work());

    // 1. Export .tar twice with --prefix and --json and verify byte-for-byte determinism.
    let tar1 = ord.work().join("out1.tar");
    let tar2 = ord.work().join("out2.tar");
    let out1 = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "--prefix",
        "rel-1.0/",
        "-o",
        tar1.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out1.status.code(), Some(0), "{}", stderr(&out1));
    let out2 = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "--prefix",
        "rel-1.0/",
        "-o",
        tar2.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out2.status.code(), Some(0), "{}", stderr(&out2));

    let tar1_bytes = fs::read(&tar1).unwrap();
    let tar2_bytes = fs::read(&tar2).unwrap();
    assert_eq!(
        tar1_bytes, tar2_bytes,
        "tar archives must be byte-identical"
    );
    let expected_tar_sha = sha256_hex(&tar1_bytes);

    let json_text = stdout(&out1);
    assert!(
        json_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_text}"
    );
    assert!(json_text.contains("\"command\":\"archive\""), "{json_text}");
    assert!(json_text.contains("\"ok\":true"), "{json_text}");
    assert!(
        json_text.contains(&format!("\"revision\":\"{rev_hex}\"")),
        "{json_text}"
    );
    assert!(json_text.contains("\"format\":\"tar\""), "{json_text}");
    assert!(json_text.contains("\"entry_count\":5"), "{json_text}");
    assert!(
        json_text.contains(&format!("\"bytes\":{}", tar1_bytes.len())),
        "{json_text}"
    );
    assert!(
        json_text.contains(&format!("\"sha256\":\"{expected_tar_sha}\"")),
        "{json_text}"
    );

    // 2. Export .tar.gz twice and verify byte-for-byte determinism + SHA-256.
    let gz1 = ord.work().join("out1.tar.gz");
    let gz2 = ord.work().join("out2.tar.gz");
    let g1 = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "--prefix",
        "rel-1.0/",
        "-o",
        gz1.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(g1.status.code(), Some(0), "{}", stderr(&g1));
    let g2 = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "--prefix",
        "rel-1.0/",
        "-o",
        gz2.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(g2.status.code(), Some(0), "{}", stderr(&g2));
    let gz1_bytes = fs::read(&gz1).unwrap();
    let gz2_bytes = fs::read(&gz2).unwrap();
    assert_eq!(
        gz1_bytes, gz2_bytes,
        "tar.gz archives must be byte-identical"
    );
    assert!(
        stdout(&g1).contains(&format!("\"sha256\":\"{}\"", sha256_hex(&gz1_bytes))),
        "{}",
        stdout(&g1)
    );

    // 3. Export .zip twice and verify byte-for-byte determinism + SHA-256.
    let zip1 = ord.work().join("out1.zip");
    let zip2 = ord.work().join("out2.zip");
    let z1 = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "--prefix",
        "rel-1.0/",
        "-o",
        zip1.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(z1.status.code(), Some(0), "{}", stderr(&z1));
    let z2 = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "--prefix",
        "rel-1.0/",
        "-o",
        zip2.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(z2.status.code(), Some(0), "{}", stderr(&z2));
    let zip1_bytes = fs::read(&zip1).unwrap();
    let zip2_bytes = fs::read(&zip2).unwrap();
    assert_eq!(
        zip1_bytes, zip2_bytes,
        "zip archives must be byte-identical"
    );
    assert!(
        stdout(&z1).contains(&format!("\"sha256\":\"{}\"", sha256_hex(&zip1_bytes))),
        "{}",
        stdout(&z1)
    );

    // 4. Verify read-only guarantee: no new operations recorded.
    assert_eq!(op_count(&ord.work()), ops_before);

    // 5. Extract .tar and .tar.gz with system `tar` on Unix and verify contents & permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let extract_tar = ord.work().join("extract_tar");
        fs::create_dir_all(&extract_tar).unwrap();
        let status = Command::new("tar")
            .args([
                "-xf",
                tar1.to_str().unwrap(),
                "-C",
                extract_tar.to_str().unwrap(),
            ])
            .status()
            .expect("tar must be available on Unix");
        assert!(status.success(), "tar -xf failed");

        let root = extract_tar.join("rel-1.0");
        assert_eq!(
            fs::read(root.join("README.md")).unwrap(),
            b"# Hello Ordinality\n"
        );
        assert_eq!(
            fs::read(root.join("crates/app/main.rs")).unwrap(),
            b"fn main() {}\n"
        );
        assert_eq!(
            fs::read(root.join(&long_name)).unwrap(),
            b"long path payload\n"
        );
        assert!(!root.join(".ord").exists());
        assert!(!root.join(".git").exists());
        assert!(!root.join("ignored.tmp").exists());

        let mode = fs::metadata(root.join("bin.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111, "bin.sh must remain executable");
        assert_eq!(
            fs::read_link(root.join("link.md")).unwrap(),
            std::path::Path::new("README.md")
        );

        let extract_gz = ord.work().join("extract_gz");
        fs::create_dir_all(&extract_gz).unwrap();
        let gz_status = Command::new("tar")
            .args([
                "-xzf",
                gz1.to_str().unwrap(),
                "-C",
                extract_gz.to_str().unwrap(),
            ])
            .status()
            .expect("tar -xzf must succeed");
        assert!(gz_status.success(), "tar -xzf failed");
        assert_eq!(
            fs::read(extract_gz.join("rel-1.0/README.md")).unwrap(),
            b"# Hello Ordinality\n"
        );

        if let Ok(unzip_status) = Command::new("unzip")
            .args([
                "-q",
                zip1.to_str().unwrap(),
                "-d",
                ord.work().join("extract_zip").to_str().unwrap(),
            ])
            .status()
        {
            assert!(unzip_status.success(), "unzip failed");
            let zroot = ord.work().join("extract_zip/rel-1.0");
            assert_eq!(
                fs::read(zroot.join("README.md")).unwrap(),
                b"# Hello Ordinality\n"
            );
            assert_eq!(
                fs::read(zroot.join("crates/app/main.rs")).unwrap(),
                b"fn main() {}\n"
            );
            let zmode = fs::metadata(zroot.join("bin.sh"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(zmode & 0o111, 0o111, "zip bin.sh must remain executable");
        }
    }
}

#[test]
fn archive_stdout_streaming_path_filter_and_path_not_found() {
    let mut b = Built::new_default("archive-stdout-and-filter");
    let app_file = b.blob(b"pub fn run() {}\n");
    let other_file = b.blob(b"other\n");
    let app_tree = b.tree(&[(b"lib.rs", EntryKind::File, &app_file)]);
    let crates_tree = b.tree(&[(b"app", EntryKind::Directory, &app_tree)]);
    let root_tree = b.tree(&[
        (b"crates", EntryKind::Directory, &crates_tree),
        (b"other.txt", EntryKind::File, &other_file),
    ]);
    let rev = b.change_with_parents(
        ChangeId([2; 16]),
        &[],
        &root_tree,
        b"workspace",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &rev);
    let rev_hex = hex::encode(rev.digest());
    let ord = b.finish();

    // Stream filtered subdirectory to stdout and compare byte-for-byte with `-o`.
    let streamed = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "--format",
        "tar",
        "crates/app",
    ]);
    assert_eq!(streamed.status.code(), Some(0), "{}", stderr(&streamed));
    assert!(
        stderr(&streamed).is_empty(),
        "unexpected stderr: {}",
        stderr(&streamed)
    );

    let file_out = ord.work().join("filtered.tar");
    let to_file = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "-o",
        file_out.to_str().unwrap(),
        "crates/app",
    ]);
    assert_eq!(to_file.status.code(), Some(0), "{}", stderr(&to_file));
    assert_eq!(streamed.stdout, fs::read(&file_out).unwrap());

    // Verify `other.txt` is NOT in the filtered tar.
    assert!(
        !streamed
            .stdout
            .windows(b"other.txt".len())
            .any(|w| w == b"other.txt"),
        "filtered archive should not include other.txt"
    );
    assert!(
        streamed
            .stdout
            .windows(b"crates/app/lib.rs".len())
            .any(|w| w == b"crates/app/lib.rs"),
        "filtered archive should include crates/app/lib.rs"
    );

    // Missing path filter fails cleanly with path not found.
    let missing = ord.run_in_process(["archive", "--rev", &rev_hex[..12], "does/not/exist"]);
    assert_ne!(missing.status.code(), Some(0));
    assert!(
        stderr(&missing).contains("path not found"),
        "{}",
        stderr(&missing)
    );
}

#[test]
fn archive_refuses_json_on_stdout_unsafe_prefix_and_conflicts_without_partial_output() {
    let mut b = Built::new_default("archive-errors");
    let side_a = b.blob(b"ours\n");
    let side_b = b.blob(b"theirs\n");
    let conflict_obj = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide {
            kind: None,
            target: None,
        },
        current: ConflictSide {
            kind: Some(EntryKind::File),
            target: Some(side_a),
        },
        other: ConflictSide {
            kind: Some(EntryKind::File),
            target: Some(side_b),
        },
    };
    let conflict_id = b.put(&conflict_obj);
    let sub_target = b.blob(b"gitlink");
    let clean_blob = b.blob(b"clean\n");

    let conflicted_tree = b.tree(&[
        (b"clean.txt", EntryKind::File, &clean_blob),
        (b"conflict.txt", EntryKind::Conflict, &conflict_id),
    ]);
    let conflicted_rev = b.change_with_parents(
        ChangeId([3; 16]),
        &[],
        &conflicted_tree,
        b"conflicted",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &conflicted_rev);
    let vendor_tree = b.tree(&[(b"sub", EntryKind::Submodule, &sub_target)]);
    let sub_tree = b.tree(&[
        (b"clean.txt", EntryKind::File, &clean_blob),
        (b"vendor", EntryKind::Directory, &vendor_tree),
    ]);
    let sub_rev = b.change_with_parents(
        ChangeId([4; 16]),
        &[&conflicted_rev],
        &sub_tree,
        b"with submodule",
        1_700_000_060_000,
    );
    b.record_wc(By::You, op_type::SNAPSHOT, &sub_rev);

    let conflicted_hex = hex::encode(conflicted_rev.digest());
    let sub_hex = hex::encode(sub_rev.digest());
    let ord = b.finish();

    // 1. --json without -o is refused before writing stdout.
    let json_stdout = ord.run_in_process(["archive", "--rev", &sub_hex[..12], "--json"]);
    assert_ne!(json_stdout.status.code(), Some(0));
    assert!(
        json_stdout.stdout.is_empty(),
        "stdout must remain empty on --json usage error"
    );
    let json_err = stderr(&json_stdout);
    assert!(
        json_err.contains("cannot combine --json with archive output to stdout"),
        "{json_err}"
    );

    // 2. Unsafe --prefix values are refused.
    let bad_prefix = ord.run_in_process([
        "archive",
        "--rev",
        &sub_hex[..12],
        "--prefix",
        "../escape/",
        "-o",
        ord.work().join("bad.tar").to_str().unwrap(),
    ]);
    assert_ne!(bad_prefix.status.code(), Some(0));
    assert!(!ord.work().join("bad.tar").exists());

    // 3. Conflicted revision fails with PathConflicted and writes NO partial output file.
    let partial_out = ord.work().join("should-not-exist.tar.gz");
    let conflicted = ord.run_in_process([
        "archive",
        "--rev",
        &conflicted_hex[..12],
        "-o",
        partial_out.to_str().unwrap(),
    ]);
    assert_ne!(conflicted.status.code(), Some(0));
    assert!(
        stderr(&conflicted).contains("path is conflicted")
            && stderr(&conflicted).contains("conflict.txt"),
        "{}",
        stderr(&conflicted)
    );
    assert!(
        !partial_out.exists(),
        "failed archive must not leave a partial output file"
    );

    // 4. Submodule entry exports as empty directory and is recorded in JSON summary.
    let sub_out = ord.work().join("with-sub.tar");
    let sub_res = ord.run_in_process([
        "archive",
        "--rev",
        &sub_hex[..12],
        "-o",
        sub_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(sub_res.status.code(), Some(0), "{}", stderr(&sub_res));
    let sub_json = stdout(&sub_res);
    assert!(
        sub_json.contains("\"submodules\":[\"vendor/sub\"]"),
        "{sub_json}"
    );
    assert!(sub_json.contains("\"entry_count\":2"), "{sub_json}");
}

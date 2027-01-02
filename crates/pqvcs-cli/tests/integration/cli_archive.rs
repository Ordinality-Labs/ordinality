//! Integration tests for `ord archive` (`.tar`, `.tar.gz`, and `.zip` source archives).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::io;

use aws_lc_rs::digest::{digest, SHA256};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::CliError;
use pqvcs_cli_inspect::commands::archive::{run_with_terminal_and_input_for_test, ArchiveArgs};
use pqvcs_cli_runtime::run_context::OutputBuffer;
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
    assert!(
        stderr(&sub_res).is_empty(),
        "unexpected stderr in --json mode: {}",
        stderr(&sub_res)
    );
}

#[test]
fn archive_tty_refusal_overwrite_confirmation_dry_run_and_submodule_warnings() {
    let mut b = Built::new_default("archive-safety-ux");
    let clean_blob = b.blob(b"hello archive\n");
    let sub_target = b.blob(b"gitlink");
    let vendor_tree = b.tree(&[(b"sub", EntryKind::Submodule, &sub_target)]);
    let root_tree = b.tree(&[
        (b"README.md", EntryKind::File, &clean_blob),
        (b"vendor", EntryKind::Directory, &vendor_tree),
    ]);
    let rev = b.change_with_parents(
        ChangeId([5; 16]),
        &[],
        &root_tree,
        b"with submodule",
        1_700_000_000_000,
    );
    b.record_wc(By::You, op_type::INIT, &rev);
    let rev_hex = hex::encode(rev.digest());
    let ord = b.finish();

    // 1. Bare `ord archive` on an interactive TTY refuses to write raw bytes.
    let tty_out = OutputBuffer::default();
    let tty_err = OutputBuffer::default();
    let tty_ctx = ord
        .run_context()
        .with_output_buffers(tty_out.clone(), tty_err.clone());
    let mut empty_in = io::Cursor::new(Vec::<u8>::new());
    let bare_args = ArchiveArgs {
        rev: Some(rev_hex[..12].to_owned()),
        ..ArchiveArgs::default()
    };
    let tty_res =
        run_with_terminal_and_input_for_test(&bare_args, &tty_ctx, true, true, &mut empty_in)
            .unwrap_err();
    assert!(matches!(tty_res, CliError::InvalidUsage(_)), "{tty_res:?}");
    assert!(
        tty_out.take_bytes().is_empty(),
        "TTY refusal must write zero bytes to stdout"
    );
    let tty_msg = tty_res.to_string();
    assert!(tty_msg.contains("-o <PATH>"), "{tty_msg}");
    assert!(tty_msg.contains("redirect stdout"), "{tty_msg}");

    // 2. Existing `-o` target: interactive `[y/N]` decline leaves file intact, `y` overwrites.
    let existing = ord.work().join("release.tar");
    fs::write(&existing, b"sentinel-old-release").unwrap();
    let overwrite_args = ArchiveArgs {
        rev: Some(rev_hex[..12].to_owned()),
        output: Some(existing.clone()),
        ..ArchiveArgs::default()
    };

    let decline_out = OutputBuffer::default();
    let decline_err = OutputBuffer::default();
    let decline_ctx = ord
        .run_context()
        .with_output_buffers(decline_out.clone(), decline_err.clone());
    let mut no_in = io::Cursor::new(b"n\n".to_vec());
    run_with_terminal_and_input_for_test(&overwrite_args, &decline_ctx, true, true, &mut no_in)
        .unwrap();
    assert_eq!(
        fs::read(&existing).unwrap(),
        b"sentinel-old-release",
        "declining overwrite must leave existing file intact"
    );
    let decline_text = String::from_utf8(decline_out.take_bytes()).unwrap();
    assert!(decline_text.contains("[y/N]"), "{decline_text}");
    assert!(decline_text.contains("Cancelled"), "{decline_text}");

    // Non-interactive and `--json` fail closed without `--force` or `--yes`.
    let non_int = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "-o",
        existing.to_str().unwrap(),
    ]);
    assert_ne!(non_int.status.code(), Some(0));
    assert_eq!(fs::read(&existing).unwrap(), b"sentinel-old-release");
    assert!(
        stderr(&non_int).contains("confirmation") || stderr(&non_int).contains("--yes"),
        "{}",
        stderr(&non_int)
    );

    let json_fail = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "-o",
        existing.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(json_fail.status.code(), Some(0));
    assert_eq!(fs::read(&existing).unwrap(), b"sentinel-old-release");
    assert!(
        json_fail.stdout.is_empty(),
        "stdout must be empty on --json overwrite refusal"
    );
    assert!(
        stderr(&json_fail).contains("confirmation_required"),
        "{}",
        stderr(&json_fail)
    );

    // Interactive `y` overwrites the file and emits human submodule warning on stderr.
    let accept_out = OutputBuffer::default();
    let accept_err = OutputBuffer::default();
    let accept_ctx = ord
        .run_context()
        .with_output_buffers(accept_out.clone(), accept_err.clone());
    let mut yes_in = io::Cursor::new(b"y\n".to_vec());
    run_with_terminal_and_input_for_test(&overwrite_args, &accept_ctx, true, true, &mut yes_in)
        .unwrap();
    let overwritten_bytes = fs::read(&existing).unwrap();
    assert_ne!(overwritten_bytes, b"sentinel-old-release");
    let accept_warn = String::from_utf8(accept_err.take_bytes()).unwrap();
    assert!(accept_warn.contains("vendor/sub"), "{accept_warn}");
    assert!(accept_warn.contains("empty directory"), "{accept_warn}");

    // `--force` and `--yes` overwrite non-interactively (including `--json`).
    fs::write(&existing, b"sentinel-before-force").unwrap();
    let forced = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "-o",
        existing.to_str().unwrap(),
        "--force",
    ]);
    assert_eq!(forced.status.code(), Some(0), "{}", stderr(&forced));
    assert_eq!(fs::read(&existing).unwrap(), overwritten_bytes);
    assert!(
        stderr(&forced).contains("vendor/sub") && stderr(&forced).contains("empty directory"),
        "{}",
        stderr(&forced)
    );

    fs::write(&existing, b"sentinel-before-yes").unwrap();
    let with_yes = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "-o",
        existing.to_str().unwrap(),
        "--yes",
        "--json",
    ]);
    assert_eq!(with_yes.status.code(), Some(0), "{}", stderr(&with_yes));
    assert_eq!(fs::read(&existing).unwrap(), overwritten_bytes);
    assert!(
        stdout(&with_yes).contains("\"submodules\":[\"vendor/sub\"]"),
        "{}",
        stdout(&with_yes)
    );
    assert!(stderr(&with_yes).is_empty(), "{}", stderr(&with_yes));

    // `--quiet` suppresses human summary and submodule warning.
    let quiet_out = ord.work().join("quiet.tar");
    let quiet_res = ord.run_in_process([
        "--quiet",
        "archive",
        "--rev",
        &rev_hex[..12],
        "-o",
        quiet_out.to_str().unwrap(),
    ]);
    assert_eq!(quiet_res.status.code(), Some(0), "{}", stderr(&quiet_res));
    assert!(stdout(&quiet_res).is_empty(), "{}", stdout(&quiet_res));
    assert!(stderr(&quiet_res).is_empty(), "{}", stderr(&quiet_res));

    // 3. `--dry-run` / `-n` writes no files and reports format, entry count, overwrite status, and submodules.
    let planned_new = ord.work().join("never-created.tar.gz");
    let dry_new = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "-o",
        planned_new.to_str().unwrap(),
        "-n",
    ]);
    assert_eq!(dry_new.status.code(), Some(0), "{}", stderr(&dry_new));
    assert!(
        !planned_new.exists(),
        "--dry-run must not create destination file"
    );
    assert!(
        stdout(&dry_new).contains("Dry-run: would write")
            && stdout(&dry_new).contains("tar.gz")
            && stdout(&dry_new).contains("2 entries"),
        "{}",
        stdout(&dry_new)
    );
    assert!(
        stderr(&dry_new).contains("vendor/sub") && stderr(&dry_new).contains("empty directory"),
        "{}",
        stderr(&dry_new)
    );

    // Dry-run against an existing target reports overwrite status without failing closed or modifying the file.
    fs::write(&existing, b"sentinel-dry-run").unwrap();
    let dry_existing = ord.run_in_process([
        "archive",
        "--rev",
        &rev_hex[..12],
        "-o",
        existing.to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(
        dry_existing.status.code(),
        Some(0),
        "{}",
        stderr(&dry_existing)
    );
    assert_eq!(fs::read(&existing).unwrap(), b"sentinel-dry-run");
    let dry_json = stdout(&dry_existing);
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"would_overwrite\":true"), "{dry_json}");
    assert!(dry_json.contains("\"format\":\"tar\""), "{dry_json}");
    assert!(dry_json.contains("\"entry_count\":2"), "{dry_json}");
    assert!(
        dry_json.contains("\"submodules\":[\"vendor/sub\"]"),
        "{dry_json}"
    );
}

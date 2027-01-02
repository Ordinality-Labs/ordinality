#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli_core::wc::portable::{NameFolding, Normalization};
use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::super::packed::{has_sorted_packed_df_conflict, parse_packed_header, SortedPackedDf};
use super::super::{fold_ref_key, fold_ref_key_into, parse_git_id, RefError, RefUpdate};
use super::packed::{has_packed_df_conflict, PackedLookup, PackedRefsLoader};
use super::{try_apply_files_transaction, FilesTxnOutcome};
use crate::git::binary::test_support::{real_git, TestDir};
use crate::git::binary::Git;
use crate::git::config::{read_uncached, RefStorage};

fn git_stdout(work: &Path, args: &[&str]) -> String {
    let out = real_git(work, args);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn init_repo_with_two_commits(label: &str) -> (TestDir, Git, GitId, GitId) {
    let dir = TestDir::new(label);
    let work = dir.path();
    git_stdout(work, &["init", "-q", "-b", "main"]);
    git_stdout(work, &["config", "user.name", "Test User"]);
    git_stdout(work, &["config", "user.email", "test@example.com"]);

    fs::write(work.join("a.txt"), "first\n").unwrap();
    git_stdout(work, &["add", "a.txt"]);
    git_stdout(work, &["commit", "-q", "-m", "first"]);
    let c1_hex = git_stdout(work, &["rev-parse", "HEAD"]);
    let c1 = parse_git_id(ObjectFormat::Sha1, c1_hex.as_bytes()).unwrap();

    fs::write(work.join("b.txt"), "second\n").unwrap();
    git_stdout(work, &["add", "b.txt"]);
    git_stdout(work, &["commit", "-q", "-m", "second"]);
    let c2_hex = git_stdout(work, &["rev-parse", "HEAD"]);
    let c2 = parse_git_id(ObjectFormat::Sha1, c2_hex.as_bytes()).unwrap();

    let git = Git::find(work).unwrap();
    (dir, git, c1, c2)
}

#[test]
fn in_process_delete_packed_branch_annotated_tag_and_shadowed_branch_preserves_headers_and_unmanaged(
) {
    let (dir, git, c1, c2) = init_repo_with_two_commits("files-txn-packed-rewrite");
    let work = dir.path();
    let common_dir = git.common_dir();
    let c1_hex = hex::encode(c1.bytes());
    let c2_hex = hex::encode(c2.bytes());

    // Create a packed branch, an annotated tag, a shadowed branch, and an unmanaged ref.
    git_stdout(work, &["branch", "packed-only", &c1_hex]);
    git_stdout(work, &["branch", "shadowed", &c1_hex]);
    git_stdout(work, &["tag", "-a", "v1.0", "-m", "release v1.0", &c1_hex]);
    git_stdout(work, &["update-ref", "refs/notes/commits", &c1_hex]);
    let tag_raw_hex = git_stdout(work, &["rev-parse", "refs/tags/v1.0"]);
    let tag_raw_id = parse_git_id(ObjectFormat::Sha1, tag_raw_hex.as_bytes()).unwrap();
    assert_ne!(tag_raw_id, c1, "annotated tag must have distinct tag OID");

    git_stdout(work, &["pack-refs", "--all"]);

    // Shadow `refs/heads/shadowed` with a newer loose OID `c2`.
    git_stdout(work, &["update-ref", "refs/heads/shadowed", &c2_hex]);
    assert!(common_dir.join("refs/heads/shadowed").is_file());
    assert!(!common_dir.join("refs/heads/packed-only").exists());
    assert!(!common_dir.join("refs/tags/v1.0").exists());

    let packed_before = fs::read_to_string(common_dir.join("packed-refs")).unwrap();
    assert!(packed_before.starts_with("# pack-refs with:"));
    assert!(packed_before.contains("refs/heads/packed-only\n"));
    assert!(packed_before.contains("refs/heads/shadowed\n"));
    assert!(packed_before.contains("refs/tags/v1.0\n"));
    assert!(packed_before.contains(&format!("^{c1_hex}\n")));
    assert!(packed_before.contains("refs/notes/commits\n"));

    let mut cfg = read_uncached(&git).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = false;
    cfg.normalization = Normalization::None;

    // Attempting to delete annotated tag with peeled commit OID must fail CAS (RefError::Moved).
    let wrong_tag_delete = [RefUpdate {
        name: b"refs/tags/v1.0".to_vec(),
        old: Some(c1.clone()),
        new: None,
    }];
    let err = try_apply_files_transaction(&cfg, &git, &wrong_tag_delete, None, "wrong tag oid")
        .err()
        .expect("peeled commit OID must not match annotated tag raw OID");
    assert!(matches!(err, RefError::Moved));

    // Delete packed branch, packed annotated tag (using raw tag OID), and shadowed loose+packed branch.
    let deletes = [
        RefUpdate {
            name: b"refs/heads/packed-only".to_vec(),
            old: Some(c1),
            new: None,
        },
        RefUpdate {
            name: b"refs/tags/v1.0".to_vec(),
            old: Some(tag_raw_id),
            new: None,
        },
        RefUpdate {
            name: b"refs/heads/shadowed".to_vec(),
            old: Some(c2),
            new: None,
        },
    ];
    let outcome =
        try_apply_files_transaction(&cfg, &git, &deletes, None, "delete packed batch").unwrap();
    assert!(matches!(outcome, FilesTxnOutcome::Applied));

    let packed_after = fs::read_to_string(common_dir.join("packed-refs")).unwrap();
    assert!(
        packed_after.starts_with("# pack-refs with:"),
        "header must be preserved verbatim; got:\n{packed_after}"
    );
    assert!(
        packed_after.contains("refs/notes/commits\n"),
        "unmanaged refs must be preserved verbatim; got:\n{packed_after}"
    );
    assert!(
        packed_after.contains("refs/heads/main\n"),
        "non-deleted refs must be preserved verbatim; got:\n{packed_after}"
    );
    assert!(!packed_after.contains("refs/heads/packed-only"));
    assert!(!packed_after.contains("refs/heads/shadowed"));
    assert!(!packed_after.contains("refs/tags/v1.0"));
    assert!(
        !packed_after.contains(&format!("^{c1_hex}")),
        "peeled ^ line for deleted annotated tag must be omitted; got:\n{packed_after}"
    );
    assert!(!common_dir.join("refs/heads/shadowed").exists());

    // git fsck must be completely clean.
    let fsck = Command::new("git")
        .current_dir(work)
        .args(["fsck", "--full", "--strict"])
        .output()
        .unwrap();
    assert!(
        fsck.status.success(),
        "git fsck failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fsck.stdout),
        String::from_utf8_lossy(&fsck.stderr)
    );
}

#[test]
fn packed_refs_loader_uses_zero_full_parses_on_sorted_packed_refs() {
    let dir = TestDir::new("packed-refs-loader-sorted-zero-parse");
    let common_dir = dir.path();
    let hex1 = "1111111111111111111111111111111111111111";
    let hex2 = "2222222222222222222222222222222222222222";
    let id1 = parse_git_id(ObjectFormat::Sha1, hex1.as_bytes()).unwrap();
    let packed_content = format!(
        "# pack-refs with: peeled fully-peeled sorted \n\
         {hex1} refs/heads/alpha\n\
         {hex1} refs/heads/dir/leaf\n\
         {hex1} refs/heads/main\n\
         {hex1} refs/tags/v1\n\
         ^{hex2}\n"
    );
    fs::write(common_dir.join("packed-refs"), packed_content).unwrap();

    let mut loader = PackedRefsLoader::new(common_dir, ObjectFormat::Sha1, NameFolding::default());

    // Ref create D/F checks (both clean and conflicting).
    assert_eq!(
        loader.has_df_conflict(b"refs/heads/beta").unwrap(),
        Some(false)
    );
    assert_eq!(
        loader.has_df_conflict(b"refs/heads/dir").unwrap(),
        Some(true)
    );
    assert_eq!(
        loader.has_df_conflict(b"refs/heads/alpha/child").unwrap(),
        Some(true)
    );

    // Loose deletion / missing-loose CAS lookups (exact, missing, and annotated tag raw OID).
    assert!(matches!(
        loader.lookup_oid(b"refs/heads/loose-only").unwrap(),
        PackedLookup::NotFound
    ));
    match loader.lookup_oid(b"refs/heads/main").unwrap() {
        PackedLookup::Found(id) => assert_eq!(id, id1),
        _ => panic!("expected Found for refs/heads/main"),
    }
    match loader.lookup_oid(b"refs/tags/v1").unwrap() {
        PackedLookup::Found(id) => assert_eq!(
            id, id1,
            "lookup_oid must return raw tag OID, not peeled commit OID"
        ),
        _ => panic!("expected Found for refs/tags/v1"),
    }

    assert_eq!(loader.raw_reads, 1);
    assert_eq!(
        loader.parse_calls, 0,
        "sorted packed-refs must not trigger any full BTreeMap parse"
    );
}

#[test]
fn has_sorted_packed_df_conflict_matches_btree_df_conflict_across_edge_cases() {
    let hex1 = "1111111111111111111111111111111111111111";
    let hex2 = "2222222222222222222222222222222222222222";
    let id1 = parse_git_id(ObjectFormat::Sha1, hex1.as_bytes()).unwrap();
    let sorted_refs: &[&[u8]] = &[
        b"refs/heads/bar-baz",
        b"refs/heads/bar.baz",
        b"refs/heads/bar0",
        b"refs/heads/dir/leaf",
        b"refs/heads/foo",
        b"refs/tags/v1",
    ];
    let mut raw = String::from("# pack-refs with: peeled fully-peeled sorted \n");
    let mut map = BTreeMap::new();
    for name in sorted_refs {
        raw.push_str(&format!("{hex1} {}\n", std::str::from_utf8(name).unwrap()));
        if *name == b"refs/tags/v1" {
            raw.push_str(&format!("^{hex2}\n"));
        }
        map.insert(name.to_vec(), id1.clone());
    }
    let header = parse_packed_header(raw.as_bytes());
    assert!(header.is_sorted && header.has_peeled);
    let body = &raw.as_bytes()[header.body_start..];

    let probes: &[&[u8]] = &[
        b"refs/heads/foo/bar",
        b"refs/heads/foo/a/b",
        b"refs/heads/dir",
        b"refs/heads/foo",
        b"refs/heads/dir/leaf",
        b"refs/heads/foobar",
        b"refs/heads/bar",
        b"refs/heads/fo",
        b"refs/heads/dir2",
        b"refs/heads/bar-baz/sub",
        b"refs/heads/bar.baz/sub",
        b"refs/heads/aaa",
        b"refs/heads/zzz",
        b"refs/tags/v1/sub",
        b"refs/tags/v10",
    ];
    for probe in probes {
        let expected = has_packed_df_conflict(&map, probe);
        let actual = match has_sorted_packed_df_conflict(body, ObjectFormat::Sha1, probe).unwrap() {
            SortedPackedDf::Conflict => true,
            SortedPackedDf::NoConflict => false,
            SortedPackedDf::FallbackLinear => panic!("unexpected FallbackLinear for {probe:?}"),
        };
        assert_eq!(
            actual,
            expected,
            "mismatch for probe {}",
            String::from_utf8_lossy(probe)
        );
    }
}

#[test]
fn ignorecase_exact_packed_delete_applies_while_case_collision_falls_back() {
    let (dir, git, c1, _) = init_repo_with_two_commits("files-txn-ic-packed-del");
    let work = dir.path();
    let common_dir = git.common_dir();
    let c1_hex = hex::encode(c1.bytes());

    git_stdout(work, &["branch", "ExactBranch", &c1_hex]);
    git_stdout(work, &["branch", "MixedCase", &c1_hex]);
    git_stdout(work, &["pack-refs", "--all"]);

    let mut cfg = read_uncached(&git).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;
    cfg.normalization = Normalization::None;

    // Case-colliding delete must fall back without modifying packed-refs.
    let packed_before = fs::read_to_string(common_dir.join("packed-refs")).unwrap();
    let colliding = [RefUpdate {
        name: b"refs/heads/mixedcase".to_vec(),
        old: Some(c1.clone()),
        new: None,
    }];
    let outcome =
        try_apply_files_transaction(&cfg, &git, &colliding, None, "case collide").unwrap();
    assert!(matches!(outcome, FilesTxnOutcome::FallbackToGit));
    assert_eq!(
        fs::read_to_string(common_dir.join("packed-refs")).unwrap(),
        packed_before
    );

    // Exact-spelling non-colliding packed delete applies in process even with ignorecase=true.
    let exact = [RefUpdate {
        name: b"refs/heads/ExactBranch".to_vec(),
        old: Some(c1),
        new: None,
    }];
    let outcome = try_apply_files_transaction(&cfg, &git, &exact, None, "exact ic delete").unwrap();
    assert!(matches!(outcome, FilesTxnOutcome::Applied));
    let packed_after = fs::read_to_string(common_dir.join("packed-refs")).unwrap();
    assert!(!packed_after.contains("refs/heads/ExactBranch"));
    assert!(packed_after.contains("refs/heads/MixedCase"));
}

#[test]
fn duplicate_or_malformed_packed_refs_falls_back_without_modifying_file() {
    let (_dir, git, c1, _) = init_repo_with_two_commits("files-txn-dup-packed");
    let common_dir = git.common_dir();
    let c1_hex = hex::encode(c1.bytes());

    let dup_packed = format!(
        "# pack-refs with: peeled fully-peeled sorted \n\
         {c1_hex} refs/heads/dup\n\
         {c1_hex} refs/heads/dup\n"
    );
    fs::write(common_dir.join("packed-refs"), &dup_packed).unwrap();

    let mut cfg = read_uncached(&git).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = false;
    cfg.normalization = Normalization::None;

    let delete_dup = [RefUpdate {
        name: b"refs/heads/dup".to_vec(),
        old: Some(c1),
        new: None,
    }];
    let outcome = try_apply_files_transaction(&cfg, &git, &delete_dup, None, "delete dup").unwrap();
    assert!(matches!(outcome, FilesTxnOutcome::FallbackToGit));
    assert_eq!(
        fs::read_to_string(common_dir.join("packed-refs")).unwrap(),
        dup_packed
    );
}

#[test]
fn fold_ref_key_into_matches_fold_ref_key_and_reuses_ascii_buffer() {
    let folding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    let mut scratch = Vec::with_capacity(128);
    let initial_ptr = scratch.as_ptr();
    let initial_cap = scratch.capacity();

    for name in [
        b"refs/heads/main".as_slice(),
        b"refs/heads/Feature/Sub-Branch",
        b"refs/tags/v1.2.3",
    ] {
        fold_ref_key_into(folding, name, &mut scratch);
        assert_eq!(scratch, fold_ref_key(folding, name));
        assert_eq!(scratch.as_ptr(), initial_ptr);
        assert_eq!(scratch.capacity(), initial_cap);
    }

    let unicode = "refs/heads/caf\u{00e9}".as_bytes();
    fold_ref_key_into(folding, unicode, &mut scratch);
    assert_eq!(scratch, fold_ref_key(folding, unicode));
}

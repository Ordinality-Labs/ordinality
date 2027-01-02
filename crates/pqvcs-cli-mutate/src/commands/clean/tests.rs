use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::helpers::dir_usage_no_follow;
use pqvcs_cli_core::wc::ignore::IgnoreRules;
use pqvcs_cli_core::wc::portable::NameFolding;

use super::{
    render_clean_human, total_candidate_bytes, CleanCandidate, CleanReason, CleanWalker,
    IgnoredDirInspection, ProtectedPaths,
};
use crate::term::{strip_ansi, Style};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ord-clean-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn candidate(rel_path: &[u8], is_dir: bool, reason: CleanReason, bytes: u64) -> CleanCandidate {
    CleanCandidate {
        rel_path: rel_path.to_vec(),
        disk_path: PathBuf::from("unused"),
        is_dir,
        reason,
        bytes,
    }
}

fn assert_parity(dry_run: bool, candidates: &[CleanCandidate], expected_plain: &str) {
    let plain = render_clean_human(dry_run, candidates, Style::plain());
    let colored = render_clean_human(dry_run, candidates, Style::colored());
    assert_eq!(plain, expected_plain);
    assert!(!plain.contains('\x1b'), "plain contained ESC: {plain:?}");
    assert!(
        colored.contains("\x1b["),
        "colored missing ANSI SGR: {colored:?}"
    );
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn render_clean_human_empty_state_parity() {
    assert_parity(true, &[], "nothing to clean\n");
    assert_parity(false, &[], "nothing to clean\n");
}

#[test]
fn render_clean_human_dry_run_and_force_parity() {
    let candidates = vec![
        candidate(b"big.bin", false, CleanReason::TooLarge, 2048),
        candidate(b"build", true, CleanReason::Ignored, 1536),
    ];

    assert_parity(
        true,
        &candidates,
        "would remove big.bin (too_large) 2 KiB\n\
         would remove build/ (ignored) 1.5 KiB\n\
         reclaimable: 3.5 KiB (2 paths)\n\
         hint: re-run with --force to delete these paths\n",
    );

    assert_parity(
        false,
        &candidates,
        "removed big.bin (too_large) 2 KiB\n\
         removed build/ (ignored) 1.5 KiB\n\
         reclaimed: 3.5 KiB (2 paths)\n",
    );

    let single = vec![candidate(b"debug.log", false, CleanReason::Ignored, 42)];
    assert_parity(
        false,
        &single,
        "removed debug.log (ignored) 42 B\n\
         reclaimed: 42 B (1 path)\n",
    );
}

#[test]
fn render_clean_human_escapes_control_sequences_in_untrusted_paths() {
    let candidates = vec![candidate(
        b"evil\x1b[31m\npath.log",
        false,
        CleanReason::Ignored,
        12,
    )];
    let plain = render_clean_human(true, &candidates, Style::plain());
    let colored = render_clean_human(true, &candidates, Style::colored());

    assert_eq!(
        plain,
        "would remove evil\\x1b[31m\\x0apath.log (ignored) 12 B\n\
         reclaimable: 12 B (1 path)\n\
         hint: re-run with --force to delete these paths\n"
    );
    assert!(!plain.contains('\x1b'));
    assert!(!colored.contains("evil\x1b[31m"));
    assert!(colored.contains("evil\\x1b[31m\\x0apath.log"));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn total_candidate_bytes_saturates_without_overflow() {
    let candidates = vec![
        candidate(b"a", false, CleanReason::Ignored, u64::MAX),
        candidate(b"b", true, CleanReason::Ignored, 1024),
    ];
    assert_eq!(total_candidate_bytes(&candidates), u64::MAX);
}

fn build_walker(ignore_contents: &[u8]) -> CleanWalker {
    let mut rules = IgnoreRules::with_ignore_case(false);
    rules.add_file(b"", ignore_contents);
    CleanWalker {
        rules,
        protected: ProtectedPaths::new(NameFolding::default()),
        filters: Vec::new(),
        folding: NameFolding::default(),
        max_new: 0,
        dry_run: true,
        include_ignored: true,
        include_too_large: false,
        candidates: Vec::new(),
        ignored_dir_cache: HashMap::new(),
        ignored_dir_read_counts: HashMap::new(),
        symlink_metadata_paths: Vec::new(),
        inspect_file_metadata_calls: 0,
        force_file_type_error: false,
    }
}

#[test]
fn clean_walker_memoizes_nested_repo_scans_across_deep_ignored_tree() {
    let tmp = TestDir::new("deep-memoize");
    let root = tmp.path();
    let depth = 50usize;
    let siblings_per_level = 5usize;

    let mut cur = root.join("deep");
    fs::create_dir_all(&cur).unwrap();
    for level in 0..depth {
        for sib in 0..siblings_per_level {
            let sib_dir = cur.join(format!("sib_{sib}")).join("sub").join("leaf");
            fs::create_dir_all(&sib_dir).unwrap();
            fs::write(sib_dir.join("junk.tmp"), "junk\n").unwrap();
        }
        cur = cur.join(format!("d{level:02}"));
        fs::create_dir_all(&cur).unwrap();
    }
    let nested_git = cur.join(".git");
    fs::create_dir_all(&nested_git).unwrap();
    fs::write(nested_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();

    let mut walker = build_walker(b"deep/\n");
    walker.walk_dir(root, b"", false).unwrap();

    assert!(
        !walker.ignored_dir_read_counts.is_empty(),
        "expected inspect_ignored_dir to scan ignored directories"
    );
    for (dir, &count) in &walker.ignored_dir_read_counts {
        assert_eq!(
            count,
            1,
            "directory {} was scanned {count} times by inspect_ignored_dir",
            dir.display()
        );
    }

    // Every clean sibling directory at every level should be collapsed into a single directory candidate
    // with exact cached byte totals ("junk\n" == 5 bytes).
    assert_eq!(walker.candidates.len(), depth * siblings_per_level);
    assert!(walker.candidates.iter().all(|c| c.is_dir));
    assert!(walker.candidates.iter().all(|c| c.bytes == 5));
    assert!(walker
        .candidates
        .iter()
        .all(|c| !c.rel_path.ends_with(b".git")));
}

#[cfg(unix)]
#[test]
fn clean_walker_caches_unreadable_directory_as_fail_closed() {
    use std::os::unix::fs::PermissionsExt as _;

    struct RestorePerm(PathBuf);
    impl Drop for RestorePerm {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    let tmp = TestDir::new("unreadable-memoize");
    let root = tmp.path();
    let unreadable = root.join("deep/a/b/locked");
    fs::create_dir_all(&unreadable).unwrap();
    fs::write(unreadable.join("secret.txt"), "keep\n").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = RestorePerm(unreadable.clone());

    // Root bypasses mode 0o000; skip only when `read_dir` still succeeds.
    if fs::read_dir(&unreadable).is_ok() {
        return;
    }

    let mut walker = build_walker(b"deep/\n");
    let err = walker
        .walk_dir(root, b"", false)
        .expect_err("walk_dir must fail closed and report I/O error on unreadable dir");
    assert!(
        err.to_string().contains("locked"),
        "unexpected error: {err}"
    );
    assert_eq!(
        walker.ignored_dir_cache.get(&unreadable),
        Some(&IgnoredDirInspection::Blocked)
    );
    for (dir, &count) in &walker.ignored_dir_read_counts {
        assert_eq!(
            count,
            1,
            "directory {} was scanned {count} times by inspect_ignored_dir",
            dir.display()
        );
    }
}

#[test]
fn clean_walker_single_pass_dry_run_bytes_match_dir_usage_no_follow() {
    let tmp = TestDir::new("single-pass-bytes");
    let root = tmp.path();

    // External target outside ignored tree containing a large file and a .git marker.
    let ext = TestDir::new("single-pass-ext");
    fs::create_dir_all(ext.path().join(".git")).unwrap();
    fs::write(ext.path().join("huge.bin"), vec![b'x'; 4096]).unwrap();

    let build = root.join("build");
    let sub_a = build.join("a/nested");
    let sub_b = build.join("b");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();
    fs::write(build.join("top.o"), vec![1u8; 100]).unwrap();
    fs::write(sub_a.join("leaf.o"), vec![2u8; 250]).unwrap();
    fs::write(sub_b.join("sib.o"), vec![3u8; 75]).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(ext.path().join("huge.bin"), build.join("file_link")).unwrap();
        symlink(ext.path(), sub_b.join("dir_link")).unwrap();
    }

    let expected_bytes = dir_usage_no_follow(&build).unwrap().0;
    assert_eq!(expected_bytes, 425);

    let mut walker = build_walker(b"build/\n");
    walker.walk_dir(root, b"", false).unwrap();

    assert_eq!(walker.candidates.len(), 1);
    assert_eq!(walker.candidates[0].rel_path, b"build");
    assert!(walker.candidates[0].is_dir);
    assert_eq!(walker.candidates[0].bytes, expected_bytes);

    for expected_dir in [&build, &build.join("a"), &sub_a, &sub_b] {
        assert_eq!(
            walker.ignored_dir_read_counts.get(expected_dir),
            Some(&1),
            "expected {} to be read exactly once",
            expected_dir.display()
        );
    }
    assert_eq!(
        walker.ignored_dir_cache.get(&build),
        Some(&IgnoredDirInspection::Clean {
            bytes: expected_bytes
        })
    );
}

#[test]
fn clean_walker_force_mode_skips_regular_file_byte_summation() {
    let tmp = TestDir::new("force-skip-bytes");
    let root = tmp.path();

    let clean_dir = root.join("target/debug");
    fs::create_dir_all(&clean_dir).unwrap();
    fs::write(clean_dir.join("app.o"), vec![7u8; 512]).unwrap();
    fs::write(clean_dir.join("lib.o"), vec![8u8; 256]).unwrap();

    let nested_parent = root.join("vendor");
    let nested_clean = nested_parent.join("clean_pkg");
    let nested_repo = nested_parent.join("sub_ord/.ord");
    fs::create_dir_all(&nested_clean).unwrap();
    fs::create_dir_all(&nested_repo).unwrap();
    fs::write(nested_clean.join("pkg.a"), vec![9u8; 128]).unwrap();

    let mut walker = build_walker(b"target/\nvendor/\n");
    walker.dry_run = false;
    walker.walk_dir(root, b"", false).unwrap();
    walker
        .candidates
        .sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    assert_eq!(walker.candidates.len(), 2);
    assert_eq!(walker.candidates[0].rel_path, b"target");
    assert_eq!(walker.candidates[0].bytes, 0);
    assert_eq!(walker.candidates[1].rel_path, b"vendor/clean_pkg");
    assert_eq!(walker.candidates[1].bytes, 0);
    assert_eq!(
        walker.inspect_file_metadata_calls, 0,
        "force mode must not stat regular files during ignored dir inspection"
    );
    for (dir, &count) in &walker.ignored_dir_read_counts {
        assert_eq!(
            count,
            1,
            "directory {} was scanned {count} times in force mode",
            dir.display()
        );
    }
}

#[test]
fn clean_walker_fast_skips_symlink_metadata_for_protected_and_ancestor_non_dirs() {
    let tmp = TestDir::new("fast-skip-metadata");
    let root = tmp.path();

    let tracked_file = root.join("tracked.rs");
    let tracked_link = root.join("tracked_link");
    let ignored_file = root.join("junk.log");
    let sub_dir = root.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(&tracked_file, "fn main() {}\n").unwrap();
    fs::write(&ignored_file, "temporary log\n").unwrap();
    fs::write(sub_dir.join("nested.log"), "nested log\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&tracked_file, &tracked_link).unwrap();
    }
    #[cfg(not(unix))]
    {
        fs::write(&tracked_link, "placeholder").unwrap();
    }

    let run_with = |force_file_type_error: bool, filters: Vec<Vec<u8>>| {
        let mut walker = build_walker(b"*.log\n");
        walker.protected.insert(b"tracked.rs".to_vec());
        walker.protected.insert(b"tracked_link".to_vec());
        walker.filters = filters;
        walker.force_file_type_error = force_file_type_error;
        walker.walk_dir(root, b"", false).unwrap();
        walker
            .candidates
            .sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        walker
    };

    // Fast path: DirEntry::file_type succeeds -> tracked regular file and tracked symlink skip symlink_metadata.
    let fast = run_with(false, Vec::new());
    let fast_paths: Vec<&[u8]> = fast
        .candidates
        .iter()
        .map(|c| c.rel_path.as_slice())
        .collect();
    assert_eq!(fast_paths, vec![&b"junk.log"[..], &b"sub/nested.log"[..]]);
    assert!(
        !fast.symlink_metadata_paths.contains(&tracked_file),
        "tracked regular file should skip fs::symlink_metadata"
    );
    assert!(
        !fast.symlink_metadata_paths.contains(&tracked_link),
        "tracked symlink should skip fs::symlink_metadata"
    );
    assert!(
        fast.symlink_metadata_paths.contains(&ignored_file),
        "unprotected in-scope file must call fs::symlink_metadata"
    );
    assert!(
        fast.symlink_metadata_paths.contains(&sub_dir),
        "directories must still call fs::symlink_metadata"
    );

    // Fallback path: DirEntry::file_type errors -> falls back to fs::symlink_metadata with identical candidates.
    let fallback = run_with(true, Vec::new());
    let fallback_paths: Vec<&[u8]> = fallback
        .candidates
        .iter()
        .map(|c| c.rel_path.as_slice())
        .collect();
    assert_eq!(fallback_paths, fast_paths);
    assert_eq!(
        fallback
            .candidates
            .iter()
            .map(|c| c.bytes)
            .collect::<Vec<_>>(),
        fast.candidates.iter().map(|c| c.bytes).collect::<Vec<_>>()
    );
    assert!(
        fallback.symlink_metadata_paths.contains(&tracked_file),
        "fallback must call fs::symlink_metadata when file_type errors"
    );
    assert!(
        fallback.symlink_metadata_paths.contains(&tracked_link),
        "fallback must call fs::symlink_metadata on symlinks when file_type errors"
    );

    // AncestorOnly filter: a non-directory whose path is a prefix of a filter skips fs::symlink_metadata.
    let ancestor = run_with(false, vec![b"junk.log/child".to_vec()]);
    assert!(ancestor.candidates.is_empty());
    assert!(
        !ancestor.symlink_metadata_paths.contains(&ignored_file),
        "non-directory with AncestorOnly filter_state should skip fs::symlink_metadata"
    );
}

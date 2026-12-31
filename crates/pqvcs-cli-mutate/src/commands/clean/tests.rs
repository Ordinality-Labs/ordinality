use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::wc::ignore::IgnoreRules;
use pqvcs_cli_core::wc::portable::NameFolding;

use super::{
    render_clean_human, total_candidate_bytes, CleanCandidate, CleanReason, CleanWalker,
    ProtectedPaths,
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
        nested_repo_cache: HashMap::new(),
        nested_repo_read_counts: HashMap::new(),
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
        !walker.nested_repo_read_counts.is_empty(),
        "expected contains_nested_repo to scan ignored directories"
    );
    for (dir, &count) in &walker.nested_repo_read_counts {
        assert_eq!(
            count,
            1,
            "directory {} was scanned {count} times by contains_nested_repo",
            dir.display()
        );
    }

    // Every clean sibling directory at every level should be collapsed into a single directory candidate.
    assert_eq!(walker.candidates.len(), depth * siblings_per_level);
    assert!(walker.candidates.iter().all(|c| c.is_dir));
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
    assert_eq!(walker.nested_repo_cache.get(&unreadable), Some(&true));
    for (dir, &count) in &walker.nested_repo_read_counts {
        assert_eq!(
            count,
            1,
            "directory {} was scanned {count} times by contains_nested_repo",
            dir.display()
        );
    }
}

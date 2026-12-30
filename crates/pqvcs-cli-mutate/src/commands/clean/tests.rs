use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::wc::ignore::IgnoreRules;
use pqvcs_cli_core::wc::portable::NameFolding;

use super::{
    contains_nested_repo_cached, render_clean_human, total_candidate_bytes, CleanCandidate,
    CleanReason, CleanWalker, ProtectedPaths,
};
use crate::term::{strip_ansi, Style};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ord-clean-unit-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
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

#[test]
fn contains_nested_repo_memoizes_deep_ignored_tree_reads_each_dir_at_most_once() {
    let tmp = TempTestDir::new("deep-memo");
    let depth = 50usize;
    let ignored_root = tmp.path().join("ignored_root");
    let mut spine_dirs = vec![ignored_root.clone()];
    let mut clean_siblings = Vec::new();

    let mut cur = ignored_root;
    for level in 0..depth {
        cur = cur.join(format!("d{level:02}"));
        let sibling = cur.join("clean_sibling");
        let sibling_leaf = sibling.join("sub");
        fs::create_dir_all(&sibling_leaf).unwrap();
        fs::write(sibling_leaf.join("junk.tmp"), "junk\n").unwrap();
        spine_dirs.push(cur.clone());
        clean_siblings.push(sibling);
    }

    let nested_git = cur.join(".git");
    fs::create_dir_all(&nested_git).unwrap();
    fs::write(nested_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();

    let mut cache = HashMap::new();
    let mut read_counts: HashMap<PathBuf, usize> = HashMap::new();
    let mut count_read = |p: &Path| {
        let entry = read_counts.entry(p.to_path_buf()).or_insert(0);
        *entry = entry.saturating_add(1);
    };

    // Simulate top-down CleanWalker::walk_dir descending through every spine directory
    // and checking every sibling directory along the way.
    for dir in &spine_dirs {
        assert!(
            contains_nested_repo_cached(dir, &mut cache, &mut count_read),
            "expected nested repo under {}",
            dir.display()
        );
    }
    for sibling in &clean_siblings {
        assert!(
            !contains_nested_repo_cached(sibling, &mut cache, &mut count_read),
            "expected clean sibling {}",
            sibling.display()
        );
    }

    // Re-querying any directory must be served entirely from cache.
    for dir in &spine_dirs {
        assert!(contains_nested_repo_cached(
            dir,
            &mut cache,
            &mut count_read
        ));
    }
    for sibling in &clean_siblings {
        assert!(!contains_nested_repo_cached(
            sibling,
            &mut cache,
            &mut count_read
        ));
    }

    assert!(!read_counts.is_empty());
    for (path, count) in &read_counts {
        assert_eq!(
            *count,
            1,
            "directory {} was scanned {count} times instead of once",
            path.display()
        );
    }
}

#[test]
fn clean_walker_collapses_siblings_and_caches_nested_repo_outcomes() {
    let tmp = TempTestDir::new("walker-memo");
    let depth = 20usize;
    let ignored_root = tmp.path().join("ignored_root");
    let mut spine_dirs = vec![ignored_root.clone()];
    let mut clean_siblings = Vec::new();

    let mut cur = ignored_root;
    for level in 0..depth {
        cur = cur.join(format!("d{level:02}"));
        let sibling = cur.join("clean_sibling");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(sibling.join("junk.tmp"), "junk\n").unwrap();
        spine_dirs.push(cur.clone());
        clean_siblings.push(sibling);
    }
    let leaf_repo = cur.join("leaf_repo");
    let nested_git = leaf_repo.join(".git");
    fs::create_dir_all(&nested_git).unwrap();
    fs::write(nested_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    spine_dirs.push(leaf_repo);

    let mut rules = IgnoreRules::with_ignore_case(false);
    rules.add_file(b"", b"ignored_root/\n");

    let mut walker = CleanWalker {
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
    };

    walker.walk_dir(tmp.path(), b"", false).unwrap();

    assert_eq!(walker.candidates.len(), depth);
    for cand in &walker.candidates {
        assert!(cand.is_dir);
        assert_eq!(cand.reason, CleanReason::Ignored);
        assert!(cand.rel_path.ends_with(b"/clean_sibling"));
    }
    for dir in &spine_dirs {
        assert_eq!(walker.nested_repo_cache.get(dir), Some(&true));
    }
    for sibling in &clean_siblings {
        assert_eq!(walker.nested_repo_cache.get(sibling), Some(&false));
    }
}

#[cfg(unix)]
#[test]
fn contains_nested_repo_caches_fail_closed_unreadable_directory() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempTestDir::new("unreadable-memo");
    let parent = tmp.path().join("ignored/mid");
    let locked = parent.join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::write(locked.join("secret.txt"), "secret\n").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    if fs::read_dir(&locked).is_err() {
        let mut cache = HashMap::new();
        let mut read_counts: HashMap<PathBuf, usize> = HashMap::new();
        let mut count_read = |p: &Path| {
            let entry = read_counts.entry(p.to_path_buf()).or_insert(0);
            *entry = entry.saturating_add(1);
        };

        assert!(contains_nested_repo_cached(
            &parent,
            &mut cache,
            &mut count_read
        ));
        assert!(contains_nested_repo_cached(
            &locked,
            &mut cache,
            &mut count_read
        ));
        assert!(contains_nested_repo_cached(
            &parent,
            &mut cache,
            &mut count_read
        ));
        assert_eq!(cache.get(&parent), Some(&true));
        assert_eq!(cache.get(&locked), Some(&true));
        for (path, count) in &read_counts {
            assert_eq!(
                *count,
                1,
                "directory {} was scanned {count} times instead of once",
                path.display()
            );
        }
    }

    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o700));
}

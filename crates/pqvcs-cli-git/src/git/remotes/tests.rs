use std::collections::HashMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel_test_support::CountingStore;

use super::{discover_ordered_stack_branches_from_store, reachable_children_from_view};

fn empty_tree(store: &CountingStore<MemoryStore>) -> ObjectId {
    let tree = Tree::new(Vec::new()).expect("empty tree");
    store
        .put(&tree.encode().expect("encode tree"))
        .expect("put tree")
}

fn commit(
    store: &CountingStore<MemoryStore>,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    desc: &str,
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().expect("change id"),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: desc.as_bytes().to_vec(),
        time,
    };
    store
        .put(&change.encode().expect("encode change"))
        .expect("put change")
}

#[test]
fn reachable_children_from_view_decodes_each_reachable_change_once() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    let mut trunk = commit(&store, &tree, Vec::new(), "root", 1);
    for i in 2..=120u64 {
        trunk = commit(&store, &tree, vec![trunk], &format!("trunk-{i}"), i);
    }
    let s1 = commit(&store, &tree, vec![trunk.clone()], "s1", 200);
    let s2 = commit(&store, &tree, vec![s1.clone()], "s2", 201);
    let wc = commit(&store, &tree, vec![s2.clone()], "wc", 202);

    let view = View::new(
        wc,
        vec![
            (b"main".to_vec(), trunk),
            (b"feat/1".to_vec(), s1.clone()),
            (b"feat/2".to_vec(), s2.clone()),
        ],
    )
    .expect("view");

    store.reset();
    let mut cache = HashMap::new();
    let children = reachable_children_from_view(&store, &view, &mut cache).expect("children");
    assert_eq!(children.get(&s1), Some(&vec![s2]));
    assert_eq!(
        store.get_count(),
        123,
        "reachable_children_from_view must decode each reachable Change once"
    );
    assert_eq!(store.max_gets_per_object(), 1);
}

#[test]
fn discover_ordered_stack_branches_handles_linear_diamond_and_unrelated_branches() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tree = empty_tree(&store);

    let mut trunk = commit(&store, &tree, Vec::new(), "root", 1);
    for i in 2..=150u64 {
        trunk = commit(&store, &tree, vec![trunk], &format!("trunk-{i}"), i);
    }

    let mut branches = vec![(b"main".to_vec(), trunk.clone())];
    for b in 0..10u64 {
        let mut tip = trunk.clone();
        for step in 0..2u64 {
            tip = commit(
                &store,
                &tree,
                vec![tip],
                &format!("other-{b}-{step}"),
                1000u64
                    .saturating_add(b.saturating_mul(10))
                    .saturating_add(step),
            );
        }
        branches.push((format!("other/{b}").into_bytes(), tip));
    }

    // Diamond stack: trunk -> base -> {z-left, a-right} -> top.
    let base = commit(&store, &tree, vec![trunk.clone()], "base", 500);
    let z_left = commit(&store, &tree, vec![base.clone()], "z-left", 501);
    let a_right = commit(&store, &tree, vec![base.clone()], "a-right", 502);
    let top = commit(
        &store,
        &tree,
        vec![z_left.clone(), a_right.clone()],
        "top",
        503,
    );
    let wc = commit(&store, &tree, vec![top.clone()], "wc", 504);

    branches.push((b"stack/base".to_vec(), base));
    branches.push((b"stack/z-left".to_vec(), z_left));
    branches.push((b"stack/a-right".to_vec(), a_right));
    branches.push((b"stack/top".to_vec(), top));

    let view = View::new(wc.clone(), branches).expect("view");
    store.reset();

    let ordered = discover_ordered_stack_branches_from_store(
        &store,
        &view,
        &wc,
        &[trunk],
        Some("main"),
        false,
    )
    .expect("discover ordered");
    let names: Vec<&str> = ordered.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec!["stack/base", "stack/a-right", "stack/z-left", "stack/top"],
        "diamond stack must order bottom-up with alphabetical tie-breaking"
    );
    // 150 trunk + 20 other + 4 stack + 1 wc = 175 reachable Changes, each read once.
    assert_eq!(store.get_count(), 175);
    assert_eq!(store.max_gets_per_object(), 1);
}

mod fast_read_parity_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::super::fast_read::{
        fast_collect_branch_ref_oids, fast_current_attached_branch, fast_resolve_push_remote,
        fast_resolve_remote_trunk,
    };
    use super::super::{
        collect_branch_ref_oids, collect_branch_ref_oids_git, current_attached_branch,
        current_attached_branch_git, resolve_push_remote, resolve_push_remote_git,
        resolve_remote_trunk, resolve_remote_trunk_git,
    };
    use crate::git::binary::Git;

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ord-remotes-fast-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create scratch dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@ord.invalid")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@ord.invalid")
            .env("LC_ALL", "C")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn assert_oids_parity(git: &Git, remote: Option<&str>, expect_fast: bool) {
        let fast = fast_collect_branch_ref_oids(git, remote);
        if expect_fast {
            assert!(
                fast.is_some(),
                "expected in-process fast path for collect_branch_ref_oids({remote:?})"
            );
        } else {
            assert!(
                fast.is_none(),
                "expected git fallback for collect_branch_ref_oids({remote:?})"
            );
        }
        let actual = collect_branch_ref_oids(git, remote);
        let expected = collect_branch_ref_oids_git(git, remote);
        assert_eq!(actual.local, expected.local, "local branch OID mismatch");
        assert_eq!(actual.remote, expected.remote, "remote branch OID mismatch");
    }

    fn assert_fast_paths_match_git_with_ignorecase(ignorecase: bool) {
        let label = if ignorecase {
            "loose-packed-ic-true"
        } else {
            "loose-packed-ic-false"
        };
        let dir = ScratchDir::new(label);
        let work = dir.path().join("work");
        fs::create_dir_all(&work).unwrap();
        run_git(&work, &["init", "-q", "-b", "main"]);
        run_git(
            &work,
            &[
                "config",
                "core.ignorecase",
                if ignorecase { "true" } else { "false" },
            ],
        );

        let git = Git::find(&work).expect("find git");

        // Unborn HEAD: fast path returns Some(Some("main")), matching git symbolic-ref.
        assert_eq!(
            fast_current_attached_branch(&git),
            Some(Some("main".to_owned()))
        );
        assert_eq!(
            current_attached_branch(&git),
            current_attached_branch_git(&git)
        );

        // No remotes configured yet.
        assert!(fast_resolve_push_remote(&git, Some("main")).is_some());
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).is_err(),
            resolve_push_remote_git(&git, Some("main")).is_err()
        );

        // Create initial commit, nested branch, and remotes.
        fs::write(work.join("a.txt"), "hello\n").unwrap();
        run_git(&work, &["add", "a.txt"]);
        run_git(&work, &["commit", "-q", "-m", "init"]);
        run_git(&work, &["branch", "feat/nested/one"]);
        run_git(
            &work,
            &["remote", "add", "upstream", "https://example.com/u/r.git"],
        );
        // Single non-origin remote.
        assert_eq!(
            fast_resolve_push_remote(&git, Some("main"))
                .unwrap()
                .unwrap(),
            "upstream"
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            resolve_push_remote_git(&git, Some("main")).unwrap()
        );

        // Add origin and branch.main.remote override.
        run_git(
            &work,
            &["remote", "add", "origin", "https://example.com/o/r.git"],
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            "origin"
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            resolve_push_remote_git(&git, Some("main")).unwrap()
        );
        run_git(&work, &["config", "branch.main.remote", "upstream"]);
        assert_eq!(
            fast_resolve_push_remote(&git, Some("main"))
                .unwrap()
                .unwrap(),
            "upstream"
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            resolve_push_remote_git(&git, Some("main")).unwrap()
        );

        // Create remote-tracking refs and refs/remotes/origin/HEAD.
        let head_oid = String::from_utf8(
            git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD")], b"")
                .unwrap(),
        )
        .unwrap()
        .trim()
        .to_owned();
        run_git(
            &work,
            &["update-ref", "refs/remotes/origin/main", &head_oid],
        );
        run_git(
            &work,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );

        assert_eq!(
            fast_resolve_remote_trunk(&git, "origin"),
            Some(Some("main".to_owned()))
        );
        assert_eq!(
            resolve_remote_trunk(&git, "origin"),
            resolve_remote_trunk_git(&git, "origin")
        );
        assert_eq!(fast_resolve_remote_trunk(&git, "upstream"), Some(None));
        assert_eq!(
            resolve_remote_trunk(&git, "upstream"),
            resolve_remote_trunk_git(&git, "upstream")
        );

        // Loose refs parity (including symbolic refs/remotes/origin/HEAD).
        assert_oids_parity(&git, Some("origin"), true);

        // Pack all refs, then advance main as a loose ref shadowing packed-refs.
        run_git(&work, &["pack-refs", "--all"]);
        fs::write(work.join("b.txt"), "world\n").unwrap();
        run_git(&work, &["add", "b.txt"]);
        run_git(&work, &["commit", "-q", "-m", "second"]);
        assert_oids_parity(&git, Some("origin"), true);

        // Detached HEAD parity.
        run_git(&work, &["checkout", "-q", "--detach", "HEAD"]);
        assert_eq!(fast_current_attached_branch(&git), Some(None));
        assert_eq!(
            current_attached_branch(&git),
            current_attached_branch_git(&git)
        );

        // Symbolic branch ref forces fallback to git for-each-ref with exact parity.
        run_git(
            &work,
            &["symbolic-ref", "refs/heads/alias-main", "refs/heads/main"],
        );
        assert_oids_parity(&git, Some("origin"), false);
    }

    #[test]
    fn fast_paths_match_git_for_loose_packed_detached_unborn_and_remotes() {
        assert_fast_paths_match_git_with_ignorecase(false);
        assert_fast_paths_match_git_with_ignorecase(true);
    }

    #[test]
    fn ignorecase_packed_loose_case_collision_falls_back_with_exact_parity() {
        let dir = ScratchDir::new("ignorecase-collision");
        let work = dir.path().join("work");
        fs::create_dir_all(&work).unwrap();
        run_git(&work, &["init", "-q", "-b", "main"]);
        run_git(&work, &["config", "core.ignorecase", "true"]);

        fs::write(work.join("a.txt"), "one\n").unwrap();
        run_git(&work, &["add", "a.txt"]);
        run_git(&work, &["commit", "-q", "-m", "first"]);
        run_git(&work, &["pack-refs", "--all"]);

        let git = Git::find(&work).expect("find git");
        let first_oid = String::from_utf8(
            git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD")], b"")
                .unwrap(),
        )
        .unwrap()
        .trim()
        .to_owned();

        // Advance `main` as a loose ref and add a differently-cased packed entry `Main`.
        fs::write(work.join("b.txt"), "two\n").unwrap();
        run_git(&work, &["add", "b.txt"]);
        run_git(&work, &["commit", "-q", "-m", "second"]);
        let packed_path = git.common_dir().join("packed-refs");
        let mut packed = fs::read_to_string(&packed_path).unwrap();
        packed.push_str(&format!("{first_oid} refs/heads/Main\n"));
        fs::write(&packed_path, packed).unwrap();

        assert_oids_parity(&git, None, false);
    }

    #[test]
    fn include_if_config_falls_back_to_git_with_exact_parity() {
        let dir = ScratchDir::new("includeif");
        let work = dir.path().join("work");
        fs::create_dir_all(&work).unwrap();
        run_git(&work, &["init", "-q", "-b", "main"]);
        run_git(
            &work,
            &["remote", "add", "origin", "https://example.com/o/r.git"],
        );
        run_git(
            &work,
            &["remote", "add", "fork", "https://example.com/f/r.git"],
        );

        let extra_cfg = dir.path().join("extra.gitconfig");
        fs::write(&extra_cfg, "[branch \"main\"]\n\tremote = fork\n").unwrap();
        let extra_str = extra_cfg.to_string_lossy().replace('\\', "/");
        let mut cfg = fs::read_to_string(work.join(".git/config")).unwrap();
        cfg.push_str(&format!(
            "\n[includeIf \"gitdir:**\"]\n\tpath = {extra_str}\n"
        ));
        fs::write(work.join(".git/config"), cfg).unwrap();

        let git = Git::find(&work).expect("find git");
        assert!(
            fast_resolve_push_remote(&git, Some("main")).is_none(),
            "includeIf must trigger git fallback"
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            "fork"
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            resolve_push_remote_git(&git, Some("main")).unwrap()
        );
    }

    #[test]
    fn linked_worktree_and_worktree_config_extension_parity() {
        let dir = ScratchDir::new("worktree");
        let main_wt = dir.path().join("main");
        let linked_wt = dir.path().join("linked");
        fs::create_dir_all(&main_wt).unwrap();
        run_git(&main_wt, &["init", "-q", "-b", "main"]);
        fs::write(main_wt.join("f.txt"), "1\n").unwrap();
        run_git(&main_wt, &["add", "f.txt"]);
        run_git(&main_wt, &["commit", "-q", "-m", "init"]);
        run_git(
            &main_wt,
            &["remote", "add", "origin", "https://example.com/o/r.git"],
        );
        run_git(
            &main_wt,
            &["remote", "add", "wtremote", "https://example.com/w/r.git"],
        );
        run_git(
            &main_wt,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                linked_wt.to_str().unwrap(),
            ],
        );

        let linked_git = Git::find(&linked_wt).expect("find git in linked worktree");
        assert_ne!(linked_git.git_dir(), linked_git.common_dir());

        // Without extensions.worktreeConfig, fast paths work in-process and match git.
        assert_eq!(
            fast_current_attached_branch(&linked_git),
            Some(Some("wt-branch".to_owned()))
        );
        assert_eq!(
            current_attached_branch(&linked_git),
            current_attached_branch_git(&linked_git)
        );
        assert_eq!(
            fast_resolve_push_remote(&linked_git, Some("wt-branch"))
                .unwrap()
                .unwrap(),
            "origin"
        );
        assert_oids_parity(&linked_git, Some("origin"), true);

        // With extensions.worktreeConfig, resolve_push_remote must fall back to git.
        run_git(&main_wt, &["config", "extensions.worktreeConfig", "true"]);
        run_git(
            &linked_wt,
            &[
                "config",
                "--worktree",
                "branch.wt-branch.remote",
                "wtremote",
            ],
        );
        assert!(
            fast_resolve_push_remote(&linked_git, Some("wt-branch")).is_none(),
            "extensions.worktreeConfig must trigger git fallback"
        );
        assert_eq!(
            resolve_push_remote(&linked_git, None, Some("wt-branch")).unwrap(),
            "wtremote"
        );
        assert_eq!(
            resolve_push_remote(&linked_git, None, Some("wt-branch")).unwrap(),
            resolve_push_remote_git(&linked_git, Some("wt-branch")).unwrap()
        );
    }

    #[test]
    fn reftable_repository_falls_back_to_git_with_exact_parity() {
        let dir = ScratchDir::new("reftable");
        let work = dir.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let init = Command::new("git")
            .current_dir(&work)
            .args(["init", "-q", "--ref-format=reftable", "-b", "main"])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .expect("spawn git");
        if !init.status.success() {
            // Installed Git is older than 2.45 (no reftable support); skip gracefully.
            return;
        }
        fs::write(work.join("r.txt"), "reftable\n").unwrap();
        run_git(&work, &["add", "r.txt"]);
        run_git(&work, &["commit", "-q", "-m", "init"]);
        run_git(
            &work,
            &["remote", "add", "origin", "https://example.com/o/r.git"],
        );

        let git = Git::find(&work).expect("find git in reftable repo");
        let head_oid = String::from_utf8(
            git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD")], b"")
                .unwrap(),
        )
        .unwrap()
        .trim()
        .to_owned();
        run_git(
            &work,
            &["update-ref", "refs/remotes/origin/main", &head_oid],
        );
        run_git(
            &work,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );

        // All RefStorage::Files fast paths must return None on reftable.
        assert!(fast_current_attached_branch(&git).is_none());
        assert!(fast_resolve_remote_trunk(&git, "origin").is_none());
        assert_oids_parity(&git, Some("origin"), false);

        // Public APIs fall back to git and return identical results.
        assert_eq!(current_attached_branch(&git), Some("main".to_owned()));
        assert_eq!(
            current_attached_branch(&git),
            current_attached_branch_git(&git)
        );
        assert_eq!(
            resolve_remote_trunk(&git, "origin"),
            Some("main".to_owned())
        );
        assert_eq!(
            resolve_remote_trunk(&git, "origin"),
            resolve_remote_trunk_git(&git, "origin")
        );
    }
}

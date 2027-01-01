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

mod parity {
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel_test_support::CountingStore;

    use crate::git::binary::Git;
    use crate::git::mapping::Mapping;
    use crate::git::remotes::{
        collect_branch_ref_oids, collect_branch_ref_oids_via_git, current_attached_branch,
        current_attached_branch_via_git, local_read, resolve_push_remote,
        resolve_push_remote_via_git, resolve_remote_trunk, resolve_remote_trunk_via_git,
    };

    use super::{commit, empty_tree};

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "pqvcs-remotes-test-{label}-{}-{n}",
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

    fn git_cmd(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".xdg"))
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} in {} failed: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .expect("utf8")
            .trim()
            .to_owned()
    }

    fn init_repo_with_commit(dir: &Path) {
        fs::create_dir_all(dir).expect("mkdir");
        git_cmd(dir, &["init", "-q", "--template=", "-b", "main"]);
        git_cmd(dir, &["commit", "-q", "--allow-empty", "-m", "initial"]);
    }

    #[test]
    fn attached_and_detached_head_parity() {
        let tmp = ScratchDir::new("head-parity");
        let repo_dir = tmp.path().join("repo");
        init_repo_with_commit(&repo_dir);
        let git = Git::find(&repo_dir).expect("find git");

        assert_eq!(
            local_read::read_current_attached_branch_in_process(&git),
            Some(Some("main".to_owned()))
        );
        assert_eq!(
            current_attached_branch(&git),
            current_attached_branch_via_git(&git)
        );

        git_cmd(&repo_dir, &["checkout", "-q", "--detach", "HEAD"]);
        assert_eq!(
            local_read::read_current_attached_branch_in_process(&git),
            Some(None)
        );
        assert_eq!(current_attached_branch(&git), None);
        assert_eq!(
            current_attached_branch(&git),
            current_attached_branch_via_git(&git)
        );
    }

    #[test]
    fn packed_refs_and_remote_trunk_parity() {
        let tmp = ScratchDir::new("packed-refs");
        let bare_dir = tmp.path().join("origin.git");
        fs::create_dir_all(&bare_dir).expect("mkdir bare");
        git_cmd(
            &bare_dir,
            &["init", "-q", "--bare", "--template=", "-b", "main"],
        );

        let repo_dir = tmp.path().join("repo");
        init_repo_with_commit(&repo_dir);
        git_cmd(
            &repo_dir,
            &["remote", "add", "origin", bare_dir.to_str().unwrap()],
        );
        git_cmd(&repo_dir, &["push", "-q", "-u", "origin", "main"]);
        git_cmd(&repo_dir, &["checkout", "-q", "-b", "feat/packed"]);
        git_cmd(
            &repo_dir,
            &["commit", "-q", "--allow-empty", "-m", "feat 1"],
        );
        git_cmd(&repo_dir, &["push", "-q", "origin", "feat/packed"]);

        // Pack all refs, then update one branch loosely to test loose-over-packed precedence.
        git_cmd(&repo_dir, &["pack-refs", "--all"]);
        git_cmd(
            &repo_dir,
            &["commit", "-q", "--allow-empty", "-m", "feat 2"],
        );

        let git = Git::find(&repo_dir).expect("find git");

        // Without refs/remotes/origin/HEAD set.
        assert_eq!(
            local_read::read_remote_trunk_in_process(&git, "origin"),
            Some(None)
        );
        assert_eq!(
            resolve_remote_trunk(&git, "origin"),
            resolve_remote_trunk_via_git(&git, "origin")
        );

        // With refs/remotes/origin/HEAD set symbolically.
        git_cmd(
            &repo_dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
        assert_eq!(
            local_read::read_remote_trunk_in_process(&git, "origin"),
            Some(Some("main".to_owned()))
        );
        assert_eq!(
            resolve_remote_trunk(&git, "origin"),
            resolve_remote_trunk_via_git(&git, "origin")
        );

        let fast = local_read::collect_branch_ref_oids_in_process(&git, Some("origin"))
            .expect("in-process collect_branch_ref_oids must succeed on packed + loose refs");
        let sub = collect_branch_ref_oids_via_git(&git, Some("origin"));
        for branch in ["main", "feat/packed"] {
            assert_eq!(
                fast.local_oid(branch),
                sub.local_oid(branch),
                "local {branch}"
            );
            assert_eq!(
                fast.remote_oid(branch),
                sub.remote_oid(branch),
                "remote {branch}"
            );
        }
        assert_eq!(fast.remote_oid("HEAD"), sub.remote_oid("HEAD"));
        assert_eq!(
            collect_branch_ref_oids(&git, Some("origin")).local_oid("feat/packed"),
            sub.local_oid("feat/packed")
        );
    }

    #[test]
    fn resolve_push_remote_and_include_if_fallback_parity() {
        let tmp = ScratchDir::new("include-if");
        let repo_dir = tmp.path().join("repo");
        init_repo_with_commit(&repo_dir);
        git_cmd(
            &repo_dir,
            &["remote", "add", "upstream", "https://example.invalid/u.git"],
        );
        let git = Git::find(&repo_dir).expect("find git");

        // Single non-origin remote resolved in-process.
        assert_eq!(
            local_read::resolve_push_remote_in_process(&git, Some("main")),
            Some("upstream".to_owned())
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            resolve_push_remote_via_git(&git, Some("main")).unwrap()
        );

        // Add origin + branch.main.remote override.
        git_cmd(
            &repo_dir,
            &["remote", "add", "origin", "https://example.invalid/o.git"],
        );
        assert_eq!(
            local_read::resolve_push_remote_in_process(&git, Some("main")),
            Some("origin".to_owned())
        );
        git_cmd(&repo_dir, &["config", "branch.main.remote", "upstream"]);
        assert_eq!(
            local_read::resolve_push_remote_in_process(&git, Some("main")),
            Some("upstream".to_owned())
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            resolve_push_remote_via_git(&git, Some("main")).unwrap()
        );

        // Add an `includeIf` directive overriding `branch.main.remote` -> must fall back to Git.
        let extra = tmp.path().join("extra.gitconfig");
        fs::write(&extra, "[branch \"main\"]\n\tremote = origin\n").expect("write extra config");
        let mut cfg = fs::read_to_string(repo_dir.join(".git/config")).expect("read config");
        cfg.push_str(&format!(
            "\n[includeIf \"gitdir:{}/\"]\n\tpath = {}\n",
            repo_dir.to_str().unwrap().replace('\\', "/"),
            extra.to_str().unwrap().replace('\\', "/")
        ));
        fs::write(repo_dir.join(".git/config"), cfg).expect("write config");

        assert_eq!(
            local_read::resolve_push_remote_in_process(&git, Some("main")),
            None,
            "includeIf must trigger subprocess fallback"
        );
        assert_eq!(
            resolve_push_remote(&git, None, Some("main")).unwrap(),
            resolve_push_remote_via_git(&git, Some("main")).unwrap()
        );
    }

    #[test]
    fn linked_worktree_parity() {
        let tmp = ScratchDir::new("linked-worktree");
        let main_dir = tmp.path().join("main");
        init_repo_with_commit(&main_dir);
        git_cmd(
            &main_dir,
            &["remote", "add", "origin", "https://example.invalid/o.git"],
        );
        git_cmd(
            &main_dir,
            &["update-ref", "refs/remotes/origin/main", "HEAD"],
        );
        git_cmd(
            &main_dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );

        let wt_dir = tmp.path().join("wt");
        git_cmd(
            &main_dir,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                wt_dir.to_str().unwrap(),
            ],
        );
        let wt_git = Git::find(&wt_dir).expect("find git in worktree");
        assert_ne!(wt_git.git_dir(), wt_git.common_dir());

        assert_eq!(
            local_read::read_current_attached_branch_in_process(&wt_git),
            Some(Some("wt-branch".to_owned()))
        );
        assert_eq!(
            current_attached_branch(&wt_git),
            current_attached_branch_via_git(&wt_git)
        );
        assert_eq!(
            resolve_remote_trunk(&wt_git, "origin"),
            resolve_remote_trunk_via_git(&wt_git, "origin")
        );
        assert_eq!(
            resolve_push_remote(&wt_git, None, Some("wt-branch")).unwrap(),
            resolve_push_remote_via_git(&wt_git, Some("wt-branch")).unwrap()
        );
        let fast = collect_branch_ref_oids(&wt_git, Some("origin"));
        let sub = collect_branch_ref_oids_via_git(&wt_git, Some("origin"));
        assert_eq!(fast.local_oid("wt-branch"), sub.local_oid("wt-branch"));
        assert_eq!(fast.remote_oid("main"), sub.remote_oid("main"));
    }

    #[test]
    fn reftable_repo_falls_back_cleanly_with_parity() {
        let tmp = ScratchDir::new("reftable-parity");
        let repo_dir = tmp.path().join("repo");
        init_repo_with_commit(&repo_dir);
        git_cmd(
            &repo_dir,
            &["remote", "add", "origin", "https://example.invalid/o.git"],
        );
        git_cmd(
            &repo_dir,
            &["update-ref", "refs/remotes/origin/main", "HEAD"],
        );
        git_cmd(
            &repo_dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
        // Migrate to reftable (requires Git >= 2.45; skip if unsupported).
        let migrate = Command::new("git")
            .current_dir(&repo_dir)
            .args(["refs", "migrate", "--ref-format=reftable"])
            .output()
            .expect("spawn git refs migrate");
        if !migrate.status.success() {
            return;
        }

        let git = Git::find(&repo_dir).expect("find git");
        assert_eq!(
            local_read::read_current_attached_branch_in_process(&git),
            None,
            "reftable HEAD must fall back"
        );
        assert_eq!(
            local_read::read_remote_trunk_in_process(&git, "origin"),
            None,
            "reftable remote trunk must fall back"
        );
        assert!(
            local_read::collect_branch_ref_oids_in_process(&git, Some("origin")).is_none(),
            "reftable ref scan must fall back"
        );

        assert_eq!(
            current_attached_branch(&git),
            current_attached_branch_via_git(&git)
        );
        assert_eq!(
            resolve_remote_trunk(&git, "origin"),
            resolve_remote_trunk_via_git(&git, "origin")
        );
        let oids = collect_branch_ref_oids(&git, Some("origin"));
        let sub = collect_branch_ref_oids_via_git(&git, Some("origin"));
        assert_eq!(oids.local_oid("main"), sub.local_oid("main"));
        assert_eq!(oids.remote_oid("main"), sub.remote_oid("main"));
    }

    #[test]
    fn ordinality_graph_ancestor_check_handles_linear_and_observed_boundary() {
        let store = CountingStore::memory(HashAlgorithm::Sha384);
        let tree = empty_tree(&store);
        let c1 = commit(&store, &tree, Vec::new(), "c1", 1);
        let c2 = commit(&store, &tree, vec![c1.clone()], "c2", 2);
        let c3 = commit(&store, &tree, vec![c2.clone()], "c3", 3);
        let boundary = commit(&store, &tree, Vec::new(), "observed-boundary", 4);

        let mut mapping = Mapping::empty();
        let fake_rec_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rec");
        mapping
            .observed_records
            .insert(boundary.clone(), fake_rec_id);

        let mut cache = HashMap::new();
        assert_eq!(
            local_read::is_ancestor_in_ordinality_graph(&store, &mapping, &c1, &c3, &mut cache),
            Some(true)
        );
        assert_eq!(
            local_read::is_ancestor_in_ordinality_graph(&store, &mapping, &c3, &c1, &mut cache),
            Some(false)
        );
        assert_eq!(
            local_read::is_ancestor_in_ordinality_graph(
                &store, &mapping, &c1, &boundary, &mut cache
            ),
            None,
            "observed boundary commit with no parents must fall back to git merge-base"
        );
    }
}

//! Integration tests for `SparseCheckoutMatcher`-backed sparse prefetch and
//! `WcState` hydration in partial-clone repositories.

use std::fs;
use std::path::{Path, PathBuf};

use crate::in_process_runner::ok_ord_in_process;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::wc::state::{PathState, WcState};
use pqvcs_cli_git::git::promisor::try_load_promisor_ref;
use pqvcs_cli_test_support::git::disable_git_maintenance_at;
use pqvcs_cli_test_support::OrdHarness;

use super::{git_missing_oids, git_stdout, run_git};

fn assert_wc_state_materialized(dest: &Path, paths: &[&[u8]]) {
    let repo = Repo::open(dest, LockMode::Read).expect("open colocated repo");
    let wc_state = WcState::load(&repo).expect("load WcState");
    for &path in paths {
        let rec = wc_state.records.get(path).unwrap_or_else(|| {
            panic!(
                "expected WcState record for {:?}",
                String::from_utf8_lossy(path)
            )
        });
        let PathState::Normal(entry) = &rec.state else {
            panic!(
                "expected PathState::Normal for {:?}, got {:?}",
                String::from_utf8_lossy(path),
                rec.state
            );
        };
        let promisor = try_load_promisor_ref(repo.store(), &entry.target)
            .expect("probe WcState target object");
        assert!(
            promisor.is_none(),
            "WcState target for {:?} must be materialized content, not GitPromisorRef",
            String::from_utf8_lossy(path)
        );
    }
}

fn build_nested_partial_fixture(root: &Path) -> PathBuf {
    let bare = root.join("nested-upstream.git");
    let seed = root.join("nested-seed");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();

    run_git(
        &bare,
        &["init", "--bare", "--quiet", "--template=", "-b", "main"],
    );
    disable_git_maintenance_at(&bare);
    run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    run_git(&seed, &["init", "--quiet", "--template=", "-b", "main"]);
    disable_git_maintenance_at(&seed);
    run_git(&seed, &["config", "core.autocrlf", "false"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);

    fs::write(seed.join("README.md"), b"root\n").unwrap();
    fs::create_dir_all(seed.join("a/b/c")).unwrap();
    fs::create_dir_all(seed.join("a/other")).unwrap();
    fs::create_dir_all(seed.join("x/y")).unwrap();
    fs::write(seed.join("a/a_immediate.txt"), b"a immediate\n").unwrap();
    fs::write(seed.join("a/b/b_immediate.txt"), b"b immediate\n").unwrap();
    fs::write(seed.join("a/b/c/c_deep.txt"), b"c deep\n").unwrap();
    fs::write(seed.join("a/other/skip.txt"), b"skip\n").unwrap();
    fs::write(seed.join("x/y/z.rs"), b"fn z() {}\n").unwrap();
    fs::write(seed.join("x/y/ignore.txt"), b"ignore\n").unwrap();
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let non_utf8 = seed.join(OsStr::from_bytes(b"a/b/c/bad-\xff-name.txt"));
        fs::write(&non_utf8, b"non utf8 content\n").unwrap();
    }

    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "nested tree"]);
    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-q", "-u", "origin", "main"]);
    bare
}

fn clone_partial_sparse(ord: &OrdHarness, bare: &Path, dest: &Path) {
    let remote_url = format!("file://{}", bare.display());
    ok_ord_in_process(
        ord,
        &[
            "clone",
            "--filter=blob:none",
            "--sparse",
            "--single-branch",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(dest);
}

#[test]
fn sparse_set_add_non_cone_ignorecase_and_wc_state_hydration() {
    let ord = OrdHarness::shared("sparse-matcher-hydration");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = build_nested_partial_fixture(&scratch);

    // 1. Nested cone `set a/b/c`: prefetches immediate files in `a/` and `a/b/`,
    //    succeeds under GIT_NO_LAZY_FETCH=1, and stores materialized WcState targets
    //    (including non-UTF-8 Unix paths).
    let dest_set = scratch.join("clone-set");
    clone_partial_sparse(&ord, &bare, &dest_set);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_set.to_str().unwrap(),
            "git",
            "sparse",
            "set",
            "a/b/c",
        ],
    );
    assert!(dest_set.join("a/a_immediate.txt").is_file());
    assert!(dest_set.join("a/b/b_immediate.txt").is_file());
    assert!(dest_set.join("a/b/c/c_deep.txt").is_file());
    assert!(!dest_set.join("a/other/skip.txt").exists());
    assert_wc_state_materialized(
        &dest_set,
        &[
            b"a/a_immediate.txt",
            b"a/b/b_immediate.txt",
            b"a/b/c/c_deep.txt",
        ],
    );
    #[cfg(all(unix, not(target_os = "macos")))]
    assert_wc_state_materialized(&dest_set, &[b"a/b/c/bad-\xff-name.txt"]);

    // `disable` hydrates remaining deferred files with materialized WcState targets.
    ok_ord_in_process(
        &ord,
        &["-C", dest_set.to_str().unwrap(), "git", "sparse", "disable"],
    );
    assert!(dest_set.join("a/other/skip.txt").is_file());
    assert_wc_state_materialized(&dest_set, &[b"a/other/skip.txt", b"x/y/z.rs"]);

    // 2. Nested cone `add a/b/c` from root-only cone prefetches ancestor files.
    let dest_add = scratch.join("clone-add");
    clone_partial_sparse(&ord, &bare, &dest_add);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_add.to_str().unwrap(),
            "git",
            "sparse",
            "add",
            "a/b/c",
        ],
    );
    assert!(dest_add.join("a/a_immediate.txt").is_file());
    assert!(dest_add.join("a/b/b_immediate.txt").is_file());
    assert!(dest_add.join("a/b/c/c_deep.txt").is_file());
    assert_wc_state_materialized(
        &dest_add,
        &[
            b"a/a_immediate.txt",
            b"a/b/b_immediate.txt",
            b"a/b/c/c_deep.txt",
        ],
    );

    // 3. Non-cone `add '*.rs'` prefetches matching blobs across subdirectories.
    let dest_non_cone = scratch.join("clone-non-cone");
    clone_partial_sparse(&ord, &bare, &dest_non_cone);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_non_cone.to_str().unwrap(),
            "git",
            "sparse",
            "init",
            "--no-cone",
        ],
    );
    let oid_ignore = git_stdout(&dest_non_cone, &["rev-parse", "HEAD:x/y/ignore.txt"]);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_non_cone.to_str().unwrap(),
            "git",
            "sparse",
            "add",
            "*.rs",
        ],
    );
    assert!(dest_non_cone.join("x/y/z.rs").is_file());
    assert!(!dest_non_cone.join("x/y/ignore.txt").exists());
    assert!(
        git_missing_oids(&dest_non_cone).contains(&oid_ignore),
        "non-matching x/y/ignore.txt should stay deferred"
    );
    assert_wc_state_materialized(&dest_non_cone, &[b"x/y/z.rs"]);

    // 4. Case-insensitive `set A/B/C` under core.ignorecase=true prefetches and hydrates.
    let dest_icase = scratch.join("clone-icase");
    clone_partial_sparse(&ord, &bare, &dest_icase);
    run_git(&dest_icase, &["config", "core.ignorecase", "true"]);
    ok_ord_in_process(
        &ord,
        &[
            "-C",
            dest_icase.to_str().unwrap(),
            "git",
            "sparse",
            "set",
            "A/B/C",
        ],
    );
    assert!(dest_icase.join("a/a_immediate.txt").is_file());
    assert!(dest_icase.join("a/b/b_immediate.txt").is_file());
    assert!(dest_icase.join("a/b/c/c_deep.txt").is_file());
    assert_wc_state_materialized(
        &dest_icase,
        &[
            b"a/a_immediate.txt",
            b"a/b/b_immediate.txt",
            b"a/b/c/c_deep.txt",
        ],
    );
}

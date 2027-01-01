use std::fs;
use std::path::PathBuf;

use crate::in_process_runner::{ok_ord_in_process, run_ord_in_process};
use pqvcs_cli_test_support::git::{git_ok, git_text};
use pqvcs_cli_test_support::{stderr, OrdHarness};

use super::{setup_colocated_pair, snapshot_dir_tree, trust_alice_on_bob};

fn create_branch_bundle(
    alice: &OrdHarness,
    branch: &str,
    file: &str,
    tag: Option<(&str, Option<&str>)>,
    bundle_name: &str,
) -> PathBuf {
    ok_ord_in_process(alice, &["branch", "create", branch, "-r", "main"]);
    ok_ord_in_process(alice, &["switch", branch]);
    fs::write(alice.work().join(file), format!("{branch}\n")).unwrap();
    ok_ord_in_process(alice, &["save", "-m", &format!("{branch} commit")]);
    if let Some((tag_name, msg)) = tag {
        if let Some(m) = msg {
            ok_ord_in_process(alice, &["tag", "set", tag_name, "-m", m, "-r", branch]);
        } else {
            ok_ord_in_process(alice, &["tag", "set", tag_name, "-r", branch]);
        }
    }
    let path = alice.dir().join(bundle_name);
    let revset = format!("main..{branch}");
    ok_ord_in_process(
        alice,
        &["bundle", "create", &revset, "-o", path.to_str().unwrap()],
    );
    path
}

#[test]
fn colocated_bundle_import_exports_branches_and_annotated_tags_immediately() {
    let (alice, bob) = setup_colocated_pair("bundle-v2-colocated-export");
    trust_alice_on_bob(&alice, &bob);
    let bundle = create_branch_bundle(
        &alice,
        "feature/v2",
        "feat.txt",
        Some(("rel-v2", Some("release v2"))),
        "colocated.ordb",
    );

    ok_ord_in_process(&bob, &["bundle", "import", bundle.to_str().unwrap()]);

    let branch_oid = git_text(&bob, &["rev-parse", "--verify", "refs/heads/feature/v2"]);
    let tag_type = git_text(&bob, &["cat-file", "-t", "refs/tags/rel-v2"]);
    let tag_commit = git_text(
        &bob,
        &["rev-parse", "--verify", "refs/tags/rel-v2^{commit}"],
    );
    assert_eq!(tag_type, "tag");
    assert_eq!(tag_commit, branch_oid);
    ok_ord_in_process(&bob, &["verify"]);
}

#[test]
fn colocated_bundle_import_rejects_non_ff_against_unimported_git_commit() {
    let (alice, bob) = setup_colocated_pair("bundle-v2-colocated-nonff");
    trust_alice_on_bob(&alice, &bob);
    let bundle = create_branch_bundle(&alice, "feature/v2", "alice.txt", None, "nonff.ordb");

    // Create an unimported Git commit on Bob's `feature/v2` directly via Git.
    git_ok(&bob, &["checkout", "-b", "feature/v2"]);
    fs::write(bob.work().join("bob.txt"), "bob git commit\n").unwrap();
    git_ok(&bob, &["add", "bob.txt"]);
    git_ok(&bob, &["commit", "-m", "bob unimported git commit"]);
    let bob_git_head = git_text(&bob, &["rev-parse", "refs/heads/feature/v2"]);

    let out = run_ord_in_process(&bob, &["bundle", "import", bundle.to_str().unwrap()]);
    assert!(!out.status.success(), "expected non-ff rejection: {out:?}");
    let err = stderr(&out);
    assert!(
        err.contains("feature/v2") && err.contains("--force"),
        "{err}"
    );
    assert_eq!(
        git_text(&bob, &["rev-parse", "refs/heads/feature/v2"]),
        bob_git_head
    );
    ok_ord_in_process(&bob, &["verify"]);
}

#[test]
fn colocated_bundle_import_rejects_folded_refs_under_ignorecase() {
    let (alice, bob) = setup_colocated_pair("bundle-v2-colocated-fold");
    trust_alice_on_bob(&alice, &bob);

    // Make Alice non-colocated so mixed-case refs can be authored on any OS.
    fs::remove_dir_all(alice.work().join(".ord").join("git")).unwrap();
    fs::remove_dir_all(alice.work().join(".git")).unwrap();

    // Configure Bob as a case-insensitive files ref backend with existing refs.
    git_ok(&bob, &["config", "--local", "core.ignorecase", "true"]);
    ok_ord_in_process(&bob, &["branch", "create", "foo/bar", "-r", "main"]);
    ok_ord_in_process(&bob, &["tag", "set", "rel/1", "-r", "main"]);

    let exact = create_branch_bundle(&alice, "Main", "case.txt", None, "exact-fold.ordb");
    let df = create_branch_bundle(&alice, "Foo", "df.txt", None, "df-fold.ordb");
    let tag_df = create_branch_bundle(
        &alice,
        "ok-branch",
        "tagdf.txt",
        Some(("Rel", None)),
        "tag-fold.ordb",
    );

    let before_objects = snapshot_dir_tree(&bob.work().join(".ord").join("objects"));
    for (bundle, left, right) in [
        (&exact, "Main", "main"),
        (&df, "Foo", "foo/bar"),
        (&tag_df, "Rel", "rel/1"),
    ] {
        let out = run_ord_in_process(&bob, &["bundle", "import", bundle.to_str().unwrap()]);
        assert!(!out.status.success(), "expected folded rejection: {out:?}");
        let err = stderr(&out);
        assert!(err.contains(left) && err.contains(right), "{err}");
    }
    assert_eq!(
        snapshot_dir_tree(&bob.work().join(".ord").join("objects")),
        before_objects
    );
}

#[test]
fn colocated_bundle_import_fails_untrusted_before_prepare_runs() {
    let (alice, bob) = setup_colocated_pair("bundle-v2-colocated-untrusted");
    let bundle = create_branch_bundle(
        &alice,
        "feat-untrusted",
        "untrusted.txt",
        None,
        "untrusted.ordb",
    );

    // Create both an unimported Git commit and a dirty working-copy file on Bob.
    fs::write(bob.work().join("local-git.txt"), "unimported git\n").unwrap();
    git_ok(&bob, &["add", "local-git.txt"]);
    git_ok(&bob, &["commit", "-m", "unimported git commit"]);
    fs::write(bob.work().join("dirty.txt"), "dirty working copy\n").unwrap();

    let before_ord = snapshot_dir_tree(&bob.work().join(".ord"));
    let out = run_ord_in_process(&bob, &["bundle", "import", bundle.to_str().unwrap()]);
    assert!(!out.status.success(), "expected untrusted failure: {out:?}");
    assert_eq!(
        snapshot_dir_tree(&bob.work().join(".ord")),
        before_ord,
        "untrusted bundle import must fail before prepare imports Git or snapshots WC"
    );
}

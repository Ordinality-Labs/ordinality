//! Integration tests for expanded `ord doctor --fix` repairs:
//! - `ResumeInterruptedCheckout` (valid `.ord/checkout-pending`)
//! - `ResumeInterruptedGitExport` (valid `.ord/git/export-pending`)
//! - `CloseDeadAgentRun` (open `RUN_START` with unheld active lock)
//! - `PruneStaleGitTracking` (orphaned `[branch "<name>"]` tracking sections)
//!
//! Plus verification that corrupt markers remain skipped.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;

use crate::in_process_runner::{ok_ord_in_process, run_ord_in_process};
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout;
use pqvcs_cli_test_support::git::{colocated_repo, git_ok};
use pqvcs_cli_test_support::{self as common, stdout, OrdHarness};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

fn git_config_get(work: &Path, key: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["config", "--local", "--get", key])
        .current_dir(work)
        .output()
        .unwrap();
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        None
    }
}

#[test]
fn doctor_fix_dry_run_and_yes_repair_all_four_new_kinds() {
    let ord = colocated_repo("doctor-expanded-repairs");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    // Configure tracking for both active `main` and a stale deleted branch `ghost/old`.
    git_ok(&ord, &["config", "--local", "branch.main.remote", "origin"]);
    git_ok(
        &ord,
        &["config", "--local", "branch.main.merge", "refs/heads/main"],
    );
    git_ok(
        &ord,
        &["config", "--local", "branch.ghost/old.remote", "origin"],
    );
    git_ok(
        &ord,
        &[
            "config",
            "--local",
            "branch.ghost/old.merge",
            "refs/heads/ghost/old",
        ],
    );

    // Plant:
    // 1. Dead agent run (`RUN_START` open + unlocked `.ord/runs/<run>/active`).
    // 2. Valid interrupted checkout marker (`.ord/checkout-pending`).
    // 3. Valid interrupted Git export marker (`.ord/git/export-pending`).
    let dead_run = [0x5au8; 16];
    let dead_run_hex = hex::encode(dead_run);
    let dead_run_short = &dead_run_hex[..8];
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let ks = KeyStore::file(ord.key_dir());
        let mut stderr = Vec::new();
        let device = device_signer(&repo, &ks, &mut stderr).unwrap();

        let agent = common::agent_signer(&repo, &device, dead_run, b"test-agent", true);
        let view = common::current_view(&repo, &idx);
        record(
            &repo,
            &mut idx,
            &agent,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
        let run_dir = repo.dir().join("runs").join(&dead_run_hex);
        fs::create_dir_all(&run_dir).unwrap();
        File::create(run_dir.join("active")).unwrap();

        // Valid checkout-pending marker pointing at the current working-copy tree.
        let wc_rev = repo.workspace_working_copy(&view).unwrap();
        let wc_change = Change::decode(&repo.store().get(wc_rev).unwrap()).unwrap();
        checkout::begin(&repo, &wc_change.tree, &wc_change.tree).unwrap();

        // Valid export-pending marker pointing at the latest recorded GitSyncRecord.
        let mapping = pqvcs_cli::git::mapping::load_read_only(&repo, &idx).unwrap();
        let sync_point = mapping
            .sync_point()
            .expect("colocated save must record a GitSyncRecord");
        let sync_id = pqvcs_kernel::hash::ObjectId::of_encoded(
            repo.config().hash,
            &sync_point.encode().unwrap(),
        );
        let git_meta = repo.dir().join("git");
        fs::create_dir_all(&git_meta).unwrap();
        fs::write(
            git_meta.join("export-pending"),
            format!("sync = {}\nfrom = none\n", sync_id.render()),
        )
        .unwrap();
    }

    // 1. Read-only `ord doctor --json` detects all 4 issues including `stale_git_tracking`.
    let doc_json = stdout(&ok_ord_in_process(&ord, &["doctor", "--json"]));
    assert!(
        doc_json.contains("\"class\":\"stale_git_tracking\"")
            && doc_json.contains("\"id\":\"git-tracking:ghost/old\"")
            && doc_json.contains("\"stale_git_tracking\":1"),
        "expected stale_git_tracking in doctor JSON:\n{doc_json}"
    );
    assert!(
        !doc_json.contains("git-tracking:main"),
        "active branch tracking must not be flagged as stale:\n{doc_json}"
    );

    // 2. `ord doctor --fix --dry-run --json` plans all 4 repairs without mutating anything.
    let dry_json = stdout(&ok_ord_in_process(
        &ord,
        &["doctor", "--fix", "--dry-run", "--json"],
    ));
    assert!(
        dry_json.contains("\"kind\":\"resume_interrupted_checkout\""),
        "expected resume_interrupted_checkout in dry-run:\n{dry_json}"
    );
    assert!(
        dry_json.contains("\"kind\":\"resume_interrupted_git_export\""),
        "expected resume_interrupted_git_export in dry-run:\n{dry_json}"
    );
    assert!(
        dry_json.contains("\"kind\":\"close_dead_agent_run\"")
            && dry_json.contains(&format!("\"id\":\"{dead_run_short}\"")),
        "expected close_dead_agent_run in dry-run:\n{dry_json}"
    );
    assert!(
        dry_json.contains("\"kind\":\"prune_stale_git_tracking\"")
            && dry_json.contains("\"id\":\"git-tracking:ghost/old\""),
        "expected prune_stale_git_tracking in dry-run:\n{dry_json}"
    );
    assert!(ord.work().join(".ord/checkout-pending").is_file());
    assert!(ord.work().join(".ord/git/export-pending").is_file());
    assert_eq!(
        git_config_get(&ord.work(), "branch.ghost/old.remote").as_deref(),
        Some("origin")
    );

    // 3. `ord doctor --fix --yes --json` applies all 4 repairs cleanly.
    let fix_json = stdout(&ok_ord_in_process(
        &ord,
        &["doctor", "--fix", "--yes", "--json"],
    ));
    assert!(
        fix_json.contains("\"repaired\":[")
            && fix_json.contains("\"kind\":\"resume_interrupted_checkout\"")
            && fix_json.contains("\"kind\":\"resume_interrupted_git_export\"")
            && fix_json.contains("\"kind\":\"close_dead_agent_run\"")
            && fix_json.contains("\"kind\":\"prune_stale_git_tracking\""),
        "expected all 4 repairs in doctor --fix --yes JSON:\n{fix_json}"
    );
    assert!(
        fix_json.contains("\"healthy\":true"),
        "repo should be healthy after doctor --fix --yes:\n{fix_json}"
    );
    assert!(!ord.work().join(".ord/checkout-pending").exists());
    assert!(!ord.work().join(".ord/git/export-pending").exists());
    assert!(git_config_get(&ord.work(), "branch.ghost/old.remote").is_none());
    assert!(git_config_get(&ord.work(), "branch.ghost/old.merge").is_none());
    // Active branch `main` tracking must remain intact.
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.merge").as_deref(),
        Some("refs/heads/main")
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn doctor_fix_skips_corrupt_checkout_and_export_markers() {
    let ord = OrdHarness::shared("doctor-corrupt-markers-skip");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    let checkout_marker = ord.work().join(".ord/checkout-pending");
    let export_marker = ord.work().join(".ord/git/export-pending");
    fs::create_dir_all(export_marker.parent().unwrap()).unwrap();
    fs::write(&checkout_marker, b"corrupt-checkout-marker\n").unwrap();
    fs::write(&export_marker, b"corrupt-export-marker\n").unwrap();

    let fix_out = run_ord_in_process(&ord, &["doctor", "--fix", "--yes", "--json"]);
    let fix_json = stdout(&fix_out);
    assert!(
        fix_json.contains("\"planned\":[]") && fix_json.contains("\"repaired\":[]"),
        "corrupt markers must not be auto-repaired by doctor --fix:\n{fix_json}"
    );
    assert!(
        fix_json.contains("\"id\":\"checkout-pending\"")
            && fix_json.contains("\"id\":\"export-pending\"")
            && fix_json.contains("ord verify --repair"),
        "corrupt markers must be skipped with verify --repair guidance:\n{fix_json}"
    );
    assert!(checkout_marker.is_file());
    assert!(export_marker.is_file());
}

#[test]
fn doctor_stale_tracking_handles_empty_values_special_names_and_global_exclusion() {
    let ord = colocated_repo("doctor-stale-tracking-edges");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    // Local stale branches:
    // 1. Empty tracking value (`branch.empty/val.remote = ""`).
    // 2. Dotted/slashed/quoted branch name with merge-only tracking.
    git_ok(&ord, &["config", "--local", "branch.empty/val.remote", ""]);
    git_ok(
        &ord,
        &[
            "config",
            "--local",
            "branch.feat.v1/sub.merge",
            "refs/heads/feat.v1/sub",
        ],
    );
    git_ok(
        &ord,
        &[
            "config",
            "--local",
            "branch.quote\"space name.remote",
            "origin",
        ],
    );

    // Global `[branch ...]` tracking must NOT be flagged or pruned by `ord doctor`.
    let global_cfg = ord.dir().join("global.gitconfig");
    fs::write(
        &global_cfg,
        "[branch \"global/only\"]\n\tremote = origin\n\tmerge = refs/heads/global/only\n",
    )
    .unwrap();
    let env = [("GIT_CONFIG_GLOBAL", Some(global_cfg.as_os_str()))];

    // Warm `.ord/git/config-cache` via a normal write command so `ord doctor` exercises
    // the cached `local_tracking_branches` path without spawning `git`.
    let warm_out = ord.run_in_process_with_env(&ord.work(), ["status"], &env);
    assert!(
        warm_out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );

    let doc_out = ord.run_in_process_with_env(&ord.work(), ["doctor", "--json"], &env);
    assert!(
        doc_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json = stdout(&doc_out);
    assert!(
        doc_json.contains("\"id\":\"git-tracking:empty/val\"")
            && doc_json.contains("\"id\":\"git-tracking:feat.v1/sub\"")
            && doc_json.contains("\"id\":\"git-tracking:quote\\\"space name\"")
            && doc_json.contains("\"stale_git_tracking\":3"),
        "expected all 3 local stale tracking entries in doctor JSON:\n{doc_json}"
    );
    assert!(
        !doc_json.contains("global/only"),
        "global [branch ...] tracking must be excluded from doctor:\n{doc_json}"
    );

    let fix_out =
        ord.run_in_process_with_env(&ord.work(), ["doctor", "--fix", "--yes", "--json"], &env);
    assert!(
        fix_out.status.success(),
        "doctor --fix failed: {}",
        String::from_utf8_lossy(&fix_out.stderr)
    );
    let fix_json = stdout(&fix_out);
    assert!(
        fix_json.contains("\"healthy\":true"),
        "repo should be healthy after pruning local stale tracking:\n{fix_json}"
    );
    assert!(git_config_get(&ord.work(), "branch.empty/val.remote").is_none());
    assert!(git_config_get(&ord.work(), "branch.feat.v1/sub.merge").is_none());
    assert!(git_config_get(&ord.work(), "branch.quote\"space name.remote").is_none());
    // Global config file must remain untouched.
    assert!(fs::read_to_string(&global_cfg)
        .unwrap()
        .contains("global/only"));
}

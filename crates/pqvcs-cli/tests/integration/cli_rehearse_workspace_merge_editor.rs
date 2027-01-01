//! Interactive editor and non-interactive guard integration tests for
//! `ord merge --from-rehearsal <PATH> --wave <N>`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use pqvcs_cli::commands::merge::MergeArgs;
use pqvcs_cli::commands::{merge_from_rehearsal_with_terminal_for_test as merge_tty, RunContext};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli_test_support::{ok_output as ok, TestDir};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::cli_rehearse_workspace_merge::{
    current_view, setup_workspace_fixture, WorkspaceFixture,
};

fn setup_merge_plan(name: &str) -> (WorkspaceFixture, PathBuf, RunContext, KeyStore) {
    let fx = setup_workspace_fixture(name);
    let plan = fx.ord.work().parent().unwrap().join("plan.json");
    let out = ok(fx
        .ord
        .run_in_process(["rehearse", "plan", "--json", "--base", "main"]));
    fs::write(&plan, &out.stdout).unwrap();
    let ctx = RunContext::resolve_from(&fx.ord.work(), &[], None).unwrap();
    let ks = KeyStore::file(fx.ord.key_dir());
    (fx, plan, ctx, ks)
}

fn wave_merge_args(plan: &Path, message: Option<&str>, dry_run: bool) -> MergeArgs {
    MergeArgs {
        revisions: Vec::new(),
        from_rehearsal: Some(plan.to_path_buf()),
        wave: Some(1),
        strict_all_candidates: false,
        message: (message.map(str::to_owned)).into(),
        no_ff: false,
        force: false,
        dry_run,
        no_reuse_resolutions: false,
    }
}

fn write_editor_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn merge_from_rehearsal_empty_editor_message_and_dry_run_skip_editor() {
    let helper_dir = TestDir::new("m9-ws-editor-empty-dry");
    let (fx, plan_path, ctx, ks) = setup_merge_plan("m9-ws-editor-empty-dry-repo");
    let mut env = EnvGuard::new();
    env.remove("VISUAL");

    // 1. Empty message from $EDITOR aborts cleanly with zero oplog mutations.
    let empty_script = write_editor_script(
        helper_dir.path(),
        "empty.sh",
        "#!/bin/sh\nprintf '\\n# comment\\n' > \"$1\"\n",
    );
    env.set("EDITOR", empty_script.as_os_str());
    let oplog_before = fs::read(fx.ord.work().join(".ord/oplog")).unwrap();
    let err = merge_tty(
        &wave_merge_args(&plan_path, None, false),
        &ctx,
        &ks,
        true,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("empty"), "unexpected error: {err}");
    assert_eq!(
        oplog_before,
        fs::read(fx.ord.work().join(".ord/oplog")).unwrap()
    );

    // 2. `--dry-run` never launches $EDITOR even on a TTY without `-m`.
    let fail_marker = helper_dir.path().join("editor-invoked");
    let fail_script = write_editor_script(
        helper_dir.path(),
        "fail.sh",
        &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", fail_marker.display()),
    );
    env.set("EDITOR", fail_script.as_os_str());
    merge_tty(
        &wave_merge_args(&plan_path, None, true),
        &ctx,
        &ks,
        true,
        None,
    )
    .unwrap();
    assert!(!fail_marker.exists(), "--dry-run must not launch $EDITOR");
}

#[test]
fn merge_from_rehearsal_interactive_editor_releases_lock_and_records_message() {
    let (fx, plan_path, ctx, ks) = setup_merge_plan("m9-ws-editor-ok");
    let mut env = EnvGuard::new();
    env.remove("VISUAL");

    // Interactive editor callback verifies prompt template, proves the repository
    // lock was released before prompting (via write-lock open + in-process status),
    // and returns the entered message without spawning the `ord` binary.
    let mut observed_template = String::new();
    let mut on_editor = |template: &str| {
        observed_template = template.to_owned();
        // Acquiring a write lock proves the read lock was released before prompting.
        let write_repo = Repo::open(&fx.ord.work(), LockMode::Write).unwrap();
        drop(write_repo);
        ok(fx.ord.run_in_process(["status"]));
        Ok("Interactive wave 1 landing\n# ignored\n".to_owned())
    };
    merge_tty(
        &wave_merge_args(&plan_path, None, false),
        &ctx,
        &ks,
        true,
        Some(&mut on_editor),
    )
    .unwrap();

    assert!(
        observed_template.contains("# Landing rehearsal wave 1:\n"),
        "{observed_template}"
    );
    assert!(
        observed_template.contains("# Merging parents:\n"),
        "{observed_template}"
    );
    let view = current_view(&fx.ord);
    let repo = Repo::open(&fx.ord.work(), LockMode::Read).unwrap();
    let merge_change =
        Change::decode(&repo.store().get(view.branch(b"main").unwrap()).unwrap()).unwrap();
    assert_eq!(merge_change.description, b"Interactive wave 1 landing");
    ok(fx.ord.run_in_process(["verify"]));
}

#[test]
fn merge_from_rehearsal_editor_drift_aborts_without_merge_op() {
    // Wave member drift while editor is open aborts cleanly under write lock with zero merge op.
    let (fx2, plan2, ctx2, ks2) = setup_merge_plan("m9-ws-editor-drift");
    let mut env = EnvGuard::new();
    env.remove("VISUAL");

    let mut on_editor = |_template: &str| {
        fs::write(fx2.ws_a.join("alpha.txt"), b"drifted during editor\n").unwrap();
        ok(fx2.ord.run_in_process_in(&fx2.ws_a, ["status"]));
        Ok("Should abort on post-editor drift\n".to_owned())
    };
    let err2 = merge_tty(
        &wave_merge_args(&plan2, None, false),
        &ctx2,
        &ks2,
        true,
        Some(&mut on_editor),
    )
    .unwrap_err();
    assert!(
        err2.to_string().contains("ord workspace 'agent-a' moved"),
        "{err2}"
    );
    let repo2 = Repo::open(&fx2.ord.work(), LockMode::Read).unwrap();
    let (idx2, _) = OpIndex::open_read_only(&repo2).unwrap();
    assert_ne!(idx2.ops().last().unwrap().op_type, op_type::MERGE);
}

#[test]
fn merge_from_rehearsal_non_tty_skips_editor() {
    let helper_dir = TestDir::new("m9-ws-non-tty-helpers");
    let fail_marker = helper_dir.path().join("editor-invoked");
    let fail_script = write_editor_script(
        helper_dir.path(),
        "fail.sh",
        &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", fail_marker.display()),
    );
    let mut env = EnvGuard::new();
    env.remove("VISUAL");
    env.set("EDITOR", fail_script.as_os_str());

    let (fx3, plan3, ctx3, ks3) = setup_merge_plan("m9-ws-non-tty");
    merge_tty(
        &wave_merge_args(&plan3, None, false),
        &ctx3,
        &ks3,
        false,
        None,
    )
    .unwrap();
    assert!(!fail_marker.exists(), "non-TTY must not launch $EDITOR");
    ok(fx3.ord.run_in_process(["verify"]));
}

#[test]
fn merge_from_rehearsal_non_interactive_env_skips_editor() {
    let helper_dir = TestDir::new("m9-ws-non-interactive-helpers");
    let fail_marker = helper_dir.path().join("editor-invoked");
    let fail_script = write_editor_script(
        helper_dir.path(),
        "fail.sh",
        &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", fail_marker.display()),
    );
    let mut env = EnvGuard::new();
    env.remove("VISUAL");
    env.set("EDITOR", fail_script.as_os_str());
    env.set("ORD_NON_INTERACTIVE", "1");

    let (fx4, plan4, ctx4, ks4) = setup_merge_plan("m9-ws-non-interactive");
    merge_tty(
        &wave_merge_args(&plan4, None, false),
        &ctx4,
        &ks4,
        true,
        None,
    )
    .unwrap();
    assert!(
        !fail_marker.exists(),
        "ORD_NON_INTERACTIVE=1 must not launch $EDITOR"
    );
    ok(fx4.ord.run_in_process(["verify"]));
}

#[test]
fn merge_from_rehearsal_json_skips_editor() {
    let helper_dir = TestDir::new("m9-ws-json-no-editor-helpers");
    let fail_marker = helper_dir.path().join("editor-invoked");
    let fail_script = write_editor_script(
        helper_dir.path(),
        "fail.sh",
        &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", fail_marker.display()),
    );
    let mut env = EnvGuard::new();
    env.remove("VISUAL");
    env.set("EDITOR", fail_script.as_os_str());

    let (fx5, plan5, ctx5, ks5) = setup_merge_plan("m9-ws-json-no-editor");
    merge_tty(
        &wave_merge_args(&plan5, None, false),
        &ctx5.with_json(true),
        &ks5,
        true,
        None,
    )
    .unwrap();
    assert!(!fail_marker.exists(), "--json must not launch $EDITOR");
    ok(fx5.ord.run_in_process(["verify"]));
}

//! Integration tests for deferred output, `RecordedThenFailed` error envelopes,
//! Ordinality re-sync, and no-op pull skipping when `git.auto_sync_lfs` or
//! `git.auto_sync_submodules` is enabled.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use crate::in_process_runner::{ok_ord_in_process as ok_ord, run_ord_in_process};
use pqvcs_cli_test_support::git::{
    disable_git_maintenance_at, git_executable, init_git, isolate_git,
};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn assert_single_recorded_then_failed_json(out: &Output, expected_cmd: &str) {
    assert!(
        !out.status.success(),
        "expected failure for {expected_cmd}, got stdout={} stderr={}",
        stdout(out),
        stderr(out)
    );
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on failed {expected_cmd} --json, got: {}",
        stdout(out)
    );
    let err = stderr(out);
    let json_lines: Vec<&str> = err.lines().filter(|line| line.starts_with('{')).collect();
    assert_eq!(
        json_lines.len(),
        1,
        "expected exactly one JSON error envelope on stderr for {expected_cmd}, got:\n{err}"
    );
    let envelope = json_lines[0];
    assert!(
        envelope.contains("\"schema\":\"ordinality.cli.v1\""),
        "missing schema in stderr: {envelope}"
    );
    assert!(
        envelope.contains(&format!("\"command\":\"{expected_cmd}\"")),
        "missing command '{expected_cmd}' in stderr: {envelope}"
    );
    assert!(
        envelope.contains("\"ok\":false"),
        "missing ok:false: {envelope}"
    );
    assert!(
        envelope.contains("\"kind\":\"recorded_then_failed\""),
        "expected recorded_then_failed kind in stderr: {envelope}"
    );
    assert!(
        envelope.contains("recorded operation "),
        "expected recorded op ID in stderr: {envelope}"
    );
    assert!(
        envelope.contains("run 'ord undo' to take it back"),
        "expected ord undo recovery hint in stderr: {envelope}"
    );
}

fn assert_single_success_json(out: &Output, expected_cmd: &str) -> String {
    assert!(
        out.status.success(),
        "expected success for {expected_cmd}, got stdout={} stderr={}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
    assert!(
        !err.contains("\"schema\":\"ordinality.cli.v1\""),
        "expected no JSON envelope on stderr for successful {expected_cmd} --json, got: {err}"
    );
    let text = stdout(out);
    assert_eq!(
        text.lines().count(),
        1,
        "expected exactly one JSON success envelope on stdout for {expected_cmd}, got:\n{text}"
    );
    assert!(
        text.contains("\"schema\":\"ordinality.cli.v1\""),
        "missing schema: {text}"
    );
    assert!(
        text.contains(&format!("\"command\":\"{expected_cmd}\"")),
        "missing command '{expected_cmd}': {text}"
    );
    assert!(text.contains("\"ok\":true"), "missing ok:true: {text}");
    text
}

fn git_file_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> String {
    let mut command = Command::new(git_executable());
    command
        .current_dir(dir)
        .args(["-c", "protocol.file.allow=always"])
        .args(args);
    isolate_git(&mut command, ord);
    let out = command.output().unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    stdout(&out).trim().to_owned()
}

#[cfg(not(windows))]
#[test]
fn auto_sync_lfs_defers_output_wraps_failures_resyncs_and_skips_noop_pulls() {
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt;

    use crate::git_commands::{git_in, setup_colocated_with_bare_remote};

    const OID_A: &str = "aaaaaaaaaaaa1111111111111111111111111111111111111111222222222222";
    const OID_B: &str = "bbbbbbbbbbbb1111111111111111111111111111111111111111222222222222";
    let pointer_a =
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{OID_A}\nsize 123\n");
    let pointer_b =
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{OID_B}\nsize 456\n");

    let (ord, _bare, peer) = setup_colocated_with_bare_remote("auto-sync-lfs");

    // Seed LFS attributes and a linear stack on `main` plus a second branch `other`.
    fs::write(
        ord.work().join(".gitattributes"),
        "*.bin filter=lfs diff=lfs merge=lfs -text\n",
    )
    .unwrap();
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord(&ord, &["save", "-m", "base commit"]);
    ok_ord(&ord, &["push"]);

    ok_ord(&ord, &["switch", "-c", "other"]);
    fs::write(ord.work().join("a.bin"), &pointer_a).unwrap();
    ok_ord(&ord, &["save", "-m", "other lfs pointer"]);

    ok_ord(&ord, &["switch", "main"]);
    fs::write(ord.work().join("step2.txt"), b"step2\n").unwrap();
    ok_ord(&ord, &["save", "-m", "step two"]);
    fs::write(ord.work().join("step3.txt"), b"step3\n").unwrap();
    ok_ord(&ord, &["save", "-m", "step three"]);
    ok_ord(&ord, &["push"]);

    // Enable opt-in LFS auto-sync.
    ok_ord(&ord, &["config", "set", "git.auto_sync_lfs", "true"]);

    // Install a fake `git-lfs` executable on PATH.
    let fake_bin = ord.dir().join("fake-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let args_log = ord.dir().join("git-lfs-args.log");
    let ord_bin = pqvcs_cli_test_support::binary();
    let script = format!(
        "#!/bin/sh\nset -e\n\
         printf '%s\\n' \"$*\" >> '{}'\n\
         '{}' log -n 1 >/dev/null\n\
         if [ \"${{ORD_TEST_LFS_FAIL:-0}}\" = \"1\" ]; then\n\
           printf 'simulated lfs network failure\\n' >&2\n\
           exit 1\n\
         fi\n\
         if [ \"$1\" = \"pull\" ]; then\n\
           mkdir -p .git/lfs/objects/aa/aa .git/lfs/objects/bb/bb\n\
           printf 'fetched-a' > .git/lfs/objects/aa/aa/{OID_A}\n\
           printf 'fetched-b' > .git/lfs/objects/bb/bb/{OID_B}\n\
         fi\n",
        args_log.display(),
        ord_bin.display(),
    );
    let fake_lfs = fake_bin.join("git-lfs");
    fs::write(&fake_lfs, script).unwrap();
    fs::set_permissions(&fake_lfs, fs::Permissions::from_mode(0o755)).unwrap();

    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![fake_bin];
    paths.extend(std::env::split_paths(&existing_path));
    let new_path = std::env::join_paths(paths).unwrap();

    let run_lfs = |args: &[&str], fail: bool| -> Output {
        let fail_val = if fail { "1" } else { "0" };
        crate::in_process_runner::run_ord_in_process_with_env(
            &ord,
            &ord.work(),
            args,
            &[
                ("PATH", Some(new_path.as_os_str())),
                ("ORD_TEST_LFS_FAIL", Some(OsStr::new(fail_val))),
            ],
        )
    };

    // 1. Failing `git lfs pull` on `ord switch --json` emits single error envelope, no stdout.
    let sw_fail = run_lfs(&["switch", "other", "--json"], true);
    assert_single_recorded_then_failed_json(&sw_fail, "switch");
    ok_ord(&ord, &["undo"]);

    // 2. Failing `git lfs pull` on `ord edit --json` emits single error envelope, no stdout.
    // Edit `@--` (the base commit, not a branch tip) with `--force` so Git export has no branch-ref warning.
    let edit_fail = run_lfs(&["edit", "@--", "--force", "--json"], true);
    assert_single_recorded_then_failed_json(&edit_fail, "edit");
    ok_ord(&ord, &["undo"]);

    // 3. Failing `git lfs pull` on `ord prev --json` emits single error envelope, no stdout.
    let prev_fail = run_lfs(&["prev", "--json"], true);
    assert_single_recorded_then_failed_json(&prev_fail, "prev");
    ok_ord(&ord, &["undo"]);

    // Step back cleanly, then fail on `ord next --json`.
    let prev_ok = run_lfs(&["prev", "--json"], false);
    assert_single_success_json(&prev_ok, "prev");
    let next_fail = run_lfs(&["next", "--json"], true);
    assert_single_recorded_then_failed_json(&next_fail, "next");
    ok_ord(&ord, &["undo"]);
    let next_ok = run_lfs(&["next", "--json"], false);
    assert_single_success_json(&next_ok, "next");

    // 4. Successful `ord switch other --json` runs `git lfs pull` and re-syncs Ordinality.
    let _ = fs::remove_dir_all(ord.work().join(".git/lfs"));
    let sw_ok = run_lfs(&["switch", "other", "--json"], false);
    assert_single_success_json(&sw_ok, "switch");
    let status_after_switch = stdout(&ok_ord(&ord, &["status"]));
    assert!(
        !status_after_switch.contains("lfs objects missing"),
        "expected clean LFS status after auto-synced switch:\n{status_after_switch}"
    );
    assert!(
        status_after_switch.contains("changes: none"),
        "expected clean working copy after auto-synced switch:\n{status_after_switch}"
    );

    // Return to `main` and push a new LFS commit from `peer`.
    let sw_main = run_lfs(&["switch", "main", "--json"], false);
    assert_single_success_json(&sw_main, "switch");

    git_in(&peer, &ord, &["pull", "--ff-only", "origin", "main"]);
    fs::write(peer.join("b.bin"), &pointer_b).unwrap();
    git_in(&peer, &ord, &["add", "b.bin"]);
    git_in(&peer, &ord, &["commit", "-q", "-m", "peer lfs commit"]);
    git_in(&peer, &ord, &["push", "-q", "origin", "main"]);

    // 5. Failing `git lfs pull` on `ord pull --json` and `ord git pull --json`.
    let pull_fail = run_lfs(&["pull", "--json"], true);
    assert_single_recorded_then_failed_json(&pull_fail, "pull");
    ok_ord(&ord, &["undo"]);

    let git_pull_fail = run_lfs(&["git", "pull", "--json"], true);
    assert_single_recorded_then_failed_json(&git_pull_fail, "git pull");
    ok_ord(&ord, &["undo"]);

    // 6. Successful `ord pull --json` populates LFS and re-syncs Ordinality.
    let _ = fs::remove_dir_all(ord.work().join(".git/lfs"));
    let pull_ok = run_lfs(&["pull", "--json"], false);
    let pull_json = assert_single_success_json(&pull_ok, "pull");
    assert!(
        pull_json.contains("\"action\":\"fast_forward\""),
        "{pull_json}"
    );
    let status_after_pull = stdout(&ok_ord(&ord, &["status"]));
    assert!(
        !status_after_pull.contains("lfs objects missing"),
        "expected clean LFS status after auto-synced pull:\n{status_after_pull}"
    );
    assert!(
        status_after_pull.contains("changes: none"),
        "expected clean working copy after auto-synced pull:\n{status_after_pull}"
    );

    // 7. No-op pulls and dry-run pulls must not invoke `git lfs pull`.
    fs::write(&args_log, b"").unwrap();
    let noop_pull = run_lfs(&["pull", "--json"], true);
    let noop_json = assert_single_success_json(&noop_pull, "pull");
    assert!(
        noop_json.contains("\"action\":\"up_to_date\""),
        "{noop_json}"
    );

    let noop_git_pull = run_lfs(&["git", "pull", "--json"], true);
    let noop_git_json = assert_single_success_json(&noop_git_pull, "git pull");
    assert!(
        noop_git_json.contains("\"action\":\"up_to_date\""),
        "{noop_git_json}"
    );

    let dry_pull = run_lfs(&["pull", "--dry-run", "--json"], true);
    let dry_json = assert_single_success_json(&dry_pull, "pull");
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");

    let dry_git_pull = run_lfs(&["git", "pull", "--dry-run", "--json"], true);
    let dry_git_json = assert_single_success_json(&dry_git_pull, "git pull");
    assert!(dry_git_json.contains("\"dry_run\":true"), "{dry_git_json}");

    let recorded = fs::read_to_string(&args_log).unwrap();
    assert!(
        recorded.is_empty(),
        "expected zero git-lfs invocations on up-to-date/dry-run pulls, got:\n{recorded}"
    );
}

#[test]
fn auto_sync_submodules_updates_resyncs_skips_noop_and_wraps_failures() {
    let ord = OrdHarness::shared("auto-sync-submodules");

    // Create a local submodule source repository with two commits.
    let sub_src = ord.dir().join("subsrc");
    fs::create_dir_all(&sub_src).unwrap();
    git_file_in(
        &ord,
        &sub_src,
        &["init", "--quiet", "--template=", "-b", "main"],
    );
    disable_git_maintenance_at(&sub_src);
    fs::write(sub_src.join("f.txt"), b"v1\n").unwrap();
    git_file_in(&ord, &sub_src, &["add", "f.txt"]);
    git_file_in(&ord, &sub_src, &["commit", "--quiet", "-m", "sub v1"]);
    let sub_v1 = git_file_in(&ord, &sub_src, &["rev-parse", "HEAD"]);

    fs::write(sub_src.join("f.txt"), b"v2\n").unwrap();
    git_file_in(&ord, &sub_src, &["add", "f.txt"]);
    git_file_in(&ord, &sub_src, &["commit", "--quiet", "-m", "sub v2"]);
    let sub_v2 = git_file_in(&ord, &sub_src, &["rev-parse", "HEAD"]);

    // Create a bare remote and initialize the colocated superproject.
    let bare = ord.dir().join("remote.git");
    fs::create_dir_all(&bare).unwrap();
    git_file_in(
        &ord,
        &bare,
        &["init", "--quiet", "--bare", "--template=", "-b", "main"],
    );
    disable_git_maintenance_at(&bare);

    init_git(&ord, "false");
    git_file_in(
        &ord,
        &ord.work(),
        &["config", "protocol.file.allow", "always"],
    );
    let sub_url = sub_src.to_string_lossy().into_owned();
    git_file_in(
        &ord,
        &ord.work(),
        &["submodule", "add", "--quiet", &sub_url, "libs/sub"],
    );
    // Pin submodule at v1 on `main`.
    git_file_in(
        &ord,
        &ord.work().join("libs/sub"),
        &["checkout", "-q", &sub_v1],
    );
    git_file_in(&ord, &ord.work(), &["add", "-A"]);
    git_file_in(&ord, &ord.work(), &["commit", "--quiet", "-m", "seed v1"]);

    let bare_url = bare.to_string_lossy().into_owned();
    git_file_in(&ord, &ord.work(), &["remote", "add", "origin", &bare_url]);
    git_file_in(&ord, &ord.work(), &["push", "-q", "-u", "origin", "main"]);

    // Create branch `bump` pointing `libs/sub` at v2, then return to `main` (v1).
    git_file_in(&ord, &ord.work(), &["checkout", "-q", "-b", "bump"]);
    git_file_in(
        &ord,
        &ord.work().join("libs/sub"),
        &["checkout", "-q", &sub_v2],
    );
    git_file_in(&ord, &ord.work(), &["add", "libs/sub"]);
    git_file_in(
        &ord,
        &ord.work(),
        &["commit", "--quiet", "-m", "bump to v2"],
    );
    git_file_in(&ord, &ord.work(), &["checkout", "-q", "main"]);
    git_file_in(
        &ord,
        &ord.work(),
        &["submodule", "update", "--init", "--recursive", "--quiet"],
    );

    ok_ord(&ord, &["init"]);
    ok_ord(&ord, &["config", "set", "git.auto_sync_submodules", "true"]);

    let pre_status = stdout(&ok_ord(&ord, &["status"]));
    assert!(
        pre_status.contains("changes: none"),
        "expected clean status after init:\n{pre_status}"
    );

    // 1. `ord switch bump --json` updates the submodule to v2 and re-syncs Ordinality.
    let sw_bump = run_ord_in_process(&ord, &["switch", "bump", "--json"]);
    assert_single_success_json(&sw_bump, "switch");
    assert_eq!(
        fs::read_to_string(ord.work().join("libs/sub/f.txt")).unwrap(),
        "v2\n"
    );
    let status = stdout(&ok_ord(&ord, &["status"]));
    assert!(
        !status.contains("submodules"),
        "expected clean submodule status after auto-synced switch:\n{status}"
    );
    assert!(
        status.contains("changes: none"),
        "expected clean working copy after auto-synced switch:\n{status}"
    );

    // Switch back to `main` (v1).
    let sw_main = run_ord_in_process(&ord, &["switch", "main", "--json"]);
    assert_single_success_json(&sw_main, "switch");
    assert_eq!(
        fs::read_to_string(ord.work().join("libs/sub/f.txt")).unwrap(),
        "v1\n"
    );

    // 2. Advance `origin/main` from a peer clone to `sub_v2` and pull with auto-sync.
    let peer = ord.dir().join("peer");
    git_file_in(
        &ord,
        ord.dir(),
        &["clone", "-q", &bare_url, peer.to_str().unwrap()],
    );
    disable_git_maintenance_at(&peer);
    git_file_in(&ord, &peer, &["config", "protocol.file.allow", "always"]);
    git_file_in(
        &ord,
        &peer,
        &["submodule", "update", "--init", "--recursive", "--quiet"],
    );
    git_file_in(&ord, &peer.join("libs/sub"), &["checkout", "-q", &sub_v2]);
    git_file_in(&ord, &peer, &["add", "libs/sub"]);
    git_file_in(&ord, &peer, &["commit", "-q", "-m", "peer bump to v2"]);
    git_file_in(&ord, &peer, &["push", "-q", "origin", "main"]);

    let pull_ok = run_ord_in_process(&ord, &["pull", "--json"]);
    let pull_json = assert_single_success_json(&pull_ok, "pull");
    assert!(
        pull_json.contains("\"action\":\"fast_forward\""),
        "{pull_json}"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("libs/sub/f.txt")).unwrap(),
        "v2\n"
    );
    let status_after_pull = stdout(&ok_ord(&ord, &["status"]));
    assert!(
        !status_after_pull.contains("submodules"),
        "expected clean submodule status after auto-synced pull:\n{status_after_pull}"
    );

    // 3. Break the submodule checkout so `git submodule update --init --recursive` will fail.
    git_file_in(
        &ord,
        &ord.work(),
        &["submodule", "deinit", "--quiet", "-f", "libs/sub"],
    );
    let missing_url = ord.dir().join("does-not-exist-submodule");
    git_file_in(
        &ord,
        &ord.work(),
        &[
            "config",
            "submodule.libs/sub.url",
            missing_url.to_str().unwrap(),
        ],
    );
    let _ = fs::remove_dir_all(ord.work().join(".git/modules"));

    // No-op `ord pull --json` and `ord git pull --json` must skip `git submodule update`
    // and succeed despite the broken submodule URL.
    let noop_pull = run_ord_in_process(&ord, &["pull", "--json"]);
    let noop_json = assert_single_success_json(&noop_pull, "pull");
    assert!(
        noop_json.contains("\"action\":\"up_to_date\""),
        "{noop_json}"
    );

    let noop_git_pull = run_ord_in_process(&ord, &["git", "pull", "--json"]);
    let noop_git_json = assert_single_success_json(&noop_git_pull, "git pull");
    assert!(
        noop_git_json.contains("\"action\":\"up_to_date\""),
        "{noop_git_json}"
    );

    // 4. Failing `git submodule update` on `ord switch --json` emits single error envelope.
    let sw_fail = run_ord_in_process(&ord, &["switch", "bump", "--json"]);
    assert_single_recorded_then_failed_json(&sw_fail, "switch");
    ok_ord(&ord, &["undo"]);

    // 5. Failing `git submodule update` on `ord pull --json` emits single error envelope.
    fs::write(peer.join("note.txt"), b"another commit\n").unwrap();
    git_file_in(&ord, &peer, &["add", "note.txt"]);
    git_file_in(&ord, &peer, &["commit", "-q", "-m", "peer note"]);
    git_file_in(&ord, &peer, &["push", "-q", "origin", "main"]);

    let pull_fail = run_ord_in_process(&ord, &["pull", "--json"]);
    assert_single_recorded_then_failed_json(&pull_fail, "pull");
}

#[test]
fn standalone_repo_switch_ignores_git_auto_sync_preferences() {
    let ord = OrdHarness::shared("standalone-auto-sync-noop");
    ok_ord(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    ok_ord(&ord, &["save", "-m", "first"]);
    ok_ord(&ord, &["config", "set", "git.auto_sync_lfs", "true"]);
    ok_ord(&ord, &["config", "set", "git.auto_sync_submodules", "true"]);

    let sw = run_ord_in_process(&ord, &["switch", "-c", "feature", "--json"]);
    assert_single_success_json(&sw, "switch");
}

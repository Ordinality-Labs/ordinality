//! Integration tests for deferred output, `RecordedThenFailed` error envelopes,
//! Ordinality re-sync, and no-op pull skipping when `git.auto_sync_lfs` or
//! `git.auto_sync_submodules` is enabled.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
use pqvcs_cli_test_support::git::{
    append_git_config_at, disable_git_maintenance_at, git_executable, init_git, isolate_git,
    ok_ord_in_process as ok_ord, rebase_config_cache_paths, rewrite_origin_url, run_ord_in_process,
    RepoTemplate,
};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[cfg(not(windows))]
const OID_A: &str = "aaaaaaaaaaaa1111111111111111111111111111111111111111222222222222";
#[cfg(not(windows))]
const OID_B: &str = "bbbbbbbbbbbb1111111111111111111111111111111111111111222222222222";

#[cfg(not(windows))]
fn lfs_pointer(oid: &str, size: usize) -> String {
    format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n")
}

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

fn rewrite_git_config_section_url(config_path: &Path, section_header: &str, url: &str) {
    let normalized = url.replace('\\', "/");
    let contents = fs::read_to_string(config_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", config_path.display()));
    let mut out = String::with_capacity(contents.len() + normalized.len());
    let mut in_section = false;
    let mut replaced = false;
    for line in contents.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_section = trimmed == section_header;
            out.push_str(line);
        } else if in_section
            && (trimmed.starts_with("url =")
                || trimmed.starts_with("url=")
                || trimmed.starts_with("url\t="))
        {
            out.push_str("\turl = ");
            out.push_str(&normalized);
            out.push('\n');
            replaced = true;
        } else {
            out.push_str(line);
        }
    }
    assert!(
        replaced,
        "failed to rewrite {section_header} url in {}",
        config_path.display()
    );
    fs::write(config_path, out).unwrap_or_else(|e| panic!("write {}: {e}", config_path.display()));
}

fn refresh_rebased_config_cache(template: &RepoTemplate, ord: &OrdHarness) {
    let src_cache = template.work().join(".ord/git/config-cache");
    let dst_cache = ord.work().join(".ord/git/config-cache");
    if src_cache.is_file() {
        let _ = fs::copy(&src_cache, &dst_cache);
        rebase_config_cache_paths(&template.work(), &ord.work(), template.dir(), ord.dir());
    }
}

#[cfg(not(windows))]
static AUTO_SYNC_LFS_TEMPLATE: OnceLock<RepoTemplate> = OnceLock::new();

#[cfg(not(windows))]
fn auto_sync_lfs_fixture(name: &str) -> (OrdHarness, PathBuf, PathBuf, std::ffi::OsString) {
    use std::os::unix::fs::PermissionsExt;

    let template = AUTO_SYNC_LFS_TEMPLATE.get_or_init(|| {
        RepoTemplate::cached("cli-monorepo-auto-sync-lfs", |ord| {
            let pointer_a = lfs_pointer(OID_A, 123);

            init_git(ord, "false");
            ok_ord(ord, &["init"]);
            fs::write(
                ord.work().join(".gitattributes"),
                "*.bin filter=lfs diff=lfs merge=lfs -text\n",
            )
            .unwrap();
            fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
            ok_ord(ord, &["save", "-m", "base commit"]);

            let bare = ord.dir().join("remote.git");
            fs::create_dir_all(&bare).unwrap();
            git_file_in(
                ord,
                &bare,
                &["init", "--quiet", "--bare", "--template=", "-b", "main"],
            );
            disable_git_maintenance_at(&bare);

            git_file_in(
                ord,
                &ord.work(),
                &["remote", "add", "origin", bare.to_str().unwrap()],
            );
            git_file_in(ord, &ord.work(), &["push", "-q", "-u", "origin", "main"]);
            ok_ord(ord, &["git", "sync"]);

            ok_ord(ord, &["switch", "-c", "other"]);
            fs::write(ord.work().join("a.bin"), &pointer_a).unwrap();
            ok_ord(ord, &["save", "-m", "other lfs pointer"]);

            ok_ord(ord, &["switch", "main"]);
            fs::write(ord.work().join("step2.txt"), b"step2\n").unwrap();
            ok_ord(ord, &["save", "-m", "step two"]);
            fs::write(ord.work().join("step3.txt"), b"step3\n").unwrap();
            ok_ord(ord, &["save", "-m", "step three"]);
            ok_ord(ord, &["push"]);

            let peer = ord.dir().join("peer");
            git_file_in(
                ord,
                ord.dir(),
                &[
                    "-c",
                    "maintenance.auto=false",
                    "-c",
                    "gc.auto=0",
                    "clone",
                    "--quiet",
                    "--template=",
                    bare.to_str().unwrap(),
                    peer.to_str().unwrap(),
                ],
            );
            disable_git_maintenance_at(&peer);
            append_git_config_at(
                &peer,
                "\n[user]\n\tname = Peer\n\temail = peer@example.com\n",
            );

            ok_ord(ord, &["config", "set", "git.auto_sync_lfs", "true"]);
        })
    });

    let ord = template.instantiate(name);
    let bare = ord.dir().join("remote.git");
    let peer = ord.dir().join("peer");
    copy_dir_linking_objects(&template.dir().join("remote.git"), &bare);
    copy_dir_linking_objects(&template.dir().join("peer"), &peer);
    rewrite_origin_url(&ord.work(), &bare);
    rewrite_origin_url(&peer, &bare);
    refresh_rebased_config_cache(template, &ord);

    // Install a lightweight fake `git-lfs` on PATH that verifies `.ord/lock`
    // is released via `.ord/lock.info` truncation and a non-blocking shared
    // `flock` probe (without spawning the debug `ord` binary).
    let fake_bin = ord.dir().join("fake-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let args_log = ord.dir().join("git-lfs-args.log");
    let script = format!(
        "#!/bin/sh\nset -e\n\
         printf '%s\\n' \"$*\" >> '{}'\n\
         [ -f .ord/lock ]\n\
         if [ -s .ord/lock.info ]; then\n\
           printf '.ord/lock.info is non-empty while git-lfs is running\\n' >&2\n\
           exit 1\n\
         fi\n\
         if command -v flock >/dev/null 2>&1; then\n\
           flock -n -s 9 9<.ord/lock || {{\n\
             printf '.ord/lock is still exclusively held while git-lfs is running\\n' >&2\n\
             exit 1\n\
           }}\n\
         fi\n\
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
    );
    let fake_lfs = fake_bin.join("git-lfs");
    fs::write(&fake_lfs, script).unwrap();
    fs::set_permissions(&fake_lfs, fs::Permissions::from_mode(0o755)).unwrap();

    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![fake_bin];
    paths.extend(std::env::split_paths(&existing_path));
    let new_path = std::env::join_paths(paths).unwrap();

    (ord, peer, args_log, new_path)
}

#[cfg(not(windows))]
fn run_lfs_cmd(ord: &OrdHarness, new_path: &std::ffi::OsStr, args: &[&str], fail: bool) -> Output {
    let fail_val = if fail { "1" } else { "0" };
    pqvcs_cli_test_support::git::run_ord_in_process_with_env(
        ord,
        &ord.work(),
        args,
        &[
            ("PATH", Some(new_path)),
            ("ORD_TEST_LFS_FAIL", Some(std::ffi::OsStr::new(fail_val))),
        ],
    )
}

#[cfg(not(windows))]
#[test]
fn auto_sync_lfs_wraps_navigation_failures() {
    let (ord, _peer, _args_log, new_path) = auto_sync_lfs_fixture("auto-sync-lfs-nav-failures");

    // 1. Failing `git lfs pull` on `ord switch --json` emits single error envelope, no stdout.
    let sw_fail = run_lfs_cmd(&ord, &new_path, &["switch", "other", "--json"], true);
    assert_single_recorded_then_failed_json(&sw_fail, "switch");
    ok_ord(&ord, &["undo"]);

    // 2. Failing `git lfs pull` on `ord edit --json` emits single error envelope, no stdout.
    // Edit `@--` (the base commit, not a branch tip) with `--force` so Git export has no branch-ref warning.
    let edit_fail = run_lfs_cmd(&ord, &new_path, &["edit", "@--", "--force", "--json"], true);
    assert_single_recorded_then_failed_json(&edit_fail, "edit");
    ok_ord(&ord, &["undo"]);

    // 3. Failing `git lfs pull` on `ord prev --json` emits single error envelope, no stdout.
    let prev_fail = run_lfs_cmd(&ord, &new_path, &["prev", "--json"], true);
    assert_single_recorded_then_failed_json(&prev_fail, "prev");
    ok_ord(&ord, &["undo"]);

    // Step back cleanly, then fail on `ord next --json`.
    let prev_ok = run_lfs_cmd(&ord, &new_path, &["prev", "--json"], false);
    assert_single_success_json(&prev_ok, "prev");
    let next_fail = run_lfs_cmd(&ord, &new_path, &["next", "--json"], true);
    assert_single_recorded_then_failed_json(&next_fail, "next");
    ok_ord(&ord, &["undo"]);
    let next_ok = run_lfs_cmd(&ord, &new_path, &["next", "--json"], false);
    assert_single_success_json(&next_ok, "next");
}

#[cfg(not(windows))]
#[test]
fn auto_sync_lfs_switch_resyncs_ordinality() {
    let (ord, _peer, _args_log, new_path) = auto_sync_lfs_fixture("auto-sync-lfs-switch-resync");

    let _ = fs::remove_dir_all(ord.work().join(".git/lfs"));
    let sw_ok = run_lfs_cmd(&ord, &new_path, &["switch", "other", "--json"], false);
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

    let sw_main = run_lfs_cmd(&ord, &new_path, &["switch", "main", "--json"], false);
    assert_single_success_json(&sw_main, "switch");
}

#[cfg(not(windows))]
#[test]
fn auto_sync_lfs_pull_wraps_failures_and_resyncs() {
    use crate::git_commands::git_in;

    let (ord, peer, _args_log, new_path) = auto_sync_lfs_fixture("auto-sync-lfs-pull");
    let pointer_b = lfs_pointer(OID_B, 456);

    fs::write(peer.join("b.bin"), &pointer_b).unwrap();
    git_in(&peer, &ord, &["add", "b.bin"]);
    git_in(&peer, &ord, &["commit", "-q", "-m", "peer lfs commit"]);
    git_in(&peer, &ord, &["push", "-q", "origin", "main"]);

    // Failing `git lfs pull` on `ord pull --json` and `ord git pull --json`.
    let pull_fail = run_lfs_cmd(&ord, &new_path, &["pull", "--json"], true);
    assert_single_recorded_then_failed_json(&pull_fail, "pull");
    ok_ord(&ord, &["undo"]);

    let git_pull_fail = run_lfs_cmd(&ord, &new_path, &["git", "pull", "--json"], true);
    assert_single_recorded_then_failed_json(&git_pull_fail, "git pull");
    ok_ord(&ord, &["undo"]);

    // Successful `ord pull --json` populates LFS and re-syncs Ordinality.
    let _ = fs::remove_dir_all(ord.work().join(".git/lfs"));
    let pull_ok = run_lfs_cmd(&ord, &new_path, &["pull", "--json"], false);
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
}

#[cfg(not(windows))]
#[test]
fn auto_sync_lfs_skips_noop_and_dry_run_pulls() {
    let (ord, _peer, args_log, new_path) = auto_sync_lfs_fixture("auto-sync-lfs-noop-dry-run");

    fs::write(&args_log, b"").unwrap();
    let noop_pull = run_lfs_cmd(&ord, &new_path, &["pull", "--json"], true);
    let noop_json = assert_single_success_json(&noop_pull, "pull");
    assert!(
        noop_json.contains("\"action\":\"up_to_date\""),
        "{noop_json}"
    );

    let noop_git_pull = run_lfs_cmd(&ord, &new_path, &["git", "pull", "--json"], true);
    let noop_git_json = assert_single_success_json(&noop_git_pull, "git pull");
    assert!(
        noop_git_json.contains("\"action\":\"up_to_date\""),
        "{noop_git_json}"
    );

    let dry_pull = run_lfs_cmd(&ord, &new_path, &["pull", "--dry-run", "--json"], true);
    let dry_json = assert_single_success_json(&dry_pull, "pull");
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");

    let dry_git_pull = run_lfs_cmd(
        &ord,
        &new_path,
        &["git", "pull", "--dry-run", "--json"],
        true,
    );
    let dry_git_json = assert_single_success_json(&dry_git_pull, "git pull");
    assert!(dry_git_json.contains("\"dry_run\":true"), "{dry_git_json}");

    let recorded = fs::read_to_string(&args_log).unwrap();
    assert!(
        recorded.is_empty(),
        "expected zero git-lfs invocations on up-to-date/dry-run pulls, got:\n{recorded}"
    );
}

static AUTO_SYNC_SUBMODULES_TEMPLATE: OnceLock<(RepoTemplate, String)> = OnceLock::new();

fn auto_sync_submodule_fixture(name: &str) -> (OrdHarness, PathBuf, String) {
    let (template, sub_v2) = AUTO_SYNC_SUBMODULES_TEMPLATE.get_or_init(|| {
        RepoTemplate::cached_with_metadata(
            "cli-monorepo-auto-sync-submodules",
            |ord| {
                // Create a local submodule source repository with two commits.
                let sub_src = ord.dir().join("subsrc");
                fs::create_dir_all(&sub_src).unwrap();
                git_file_in(
                    ord,
                    &sub_src,
                    &["init", "--quiet", "--template=", "-b", "main"],
                );
                disable_git_maintenance_at(&sub_src);
                fs::write(sub_src.join("f.txt"), b"v1\n").unwrap();
                git_file_in(ord, &sub_src, &["add", "f.txt"]);
                git_file_in(ord, &sub_src, &["commit", "--quiet", "-m", "sub v1"]);
                let sub_v1 = git_file_in(ord, &sub_src, &["rev-parse", "HEAD"]);

                fs::write(sub_src.join("f.txt"), b"v2\n").unwrap();
                git_file_in(ord, &sub_src, &["add", "f.txt"]);
                git_file_in(ord, &sub_src, &["commit", "--quiet", "-m", "sub v2"]);
                let sub_v2 = git_file_in(ord, &sub_src, &["rev-parse", "HEAD"]);

                // Create a bare remote and initialize the colocated superproject.
                let bare = ord.dir().join("remote.git");
                fs::create_dir_all(&bare).unwrap();
                git_file_in(
                    ord,
                    &bare,
                    &["init", "--quiet", "--bare", "--template=", "-b", "main"],
                );
                disable_git_maintenance_at(&bare);

                init_git(ord, "false");
                git_file_in(
                    ord,
                    &ord.work(),
                    &["config", "protocol.file.allow", "always"],
                );
                let bare_url = bare.to_string_lossy().into_owned();
                git_file_in(ord, &ord.work(), &["remote", "add", "origin", &bare_url]);
                // Use relative URL `../subsrc` so committed `.gitmodules` resolves
                // against each instantiated worktree's isolated `origin` remote.
                git_file_in(
                    ord,
                    &ord.work(),
                    &["submodule", "add", "--quiet", "../subsrc", "libs/sub"],
                );
                // Pin submodule at v1 on `main`.
                git_file_in(
                    ord,
                    &ord.work().join("libs/sub"),
                    &["checkout", "-q", &sub_v1],
                );
                git_file_in(ord, &ord.work(), &["add", "-A"]);
                git_file_in(ord, &ord.work(), &["commit", "--quiet", "-m", "seed v1"]);
                git_file_in(ord, &ord.work(), &["push", "-q", "-u", "origin", "main"]);

                // Create branch `bump` pointing `libs/sub` at v2 via plumbing,
                // keeping `libs/sub` checked out at v1 on `main`.
                git_file_in(ord, &ord.work(), &["checkout", "-q", "-b", "bump"]);
                git_file_in(
                    ord,
                    &ord.work(),
                    &[
                        "update-index",
                        "--cacheinfo",
                        &format!("160000,{sub_v2},libs/sub"),
                    ],
                );
                git_file_in(ord, &ord.work(), &["commit", "--quiet", "-m", "bump to v2"]);
                git_file_in(ord, &ord.work(), &["checkout", "-q", "main"]);

                // Pre-clone `peer` so pull tests can push commits without re-cloning.
                let peer = ord.dir().join("peer");
                git_file_in(
                    ord,
                    ord.dir(),
                    &[
                        "-c",
                        "maintenance.auto=false",
                        "-c",
                        "gc.auto=0",
                        "clone",
                        "--quiet",
                        "--template=",
                        &bare_url,
                        peer.to_str().unwrap(),
                    ],
                );
                disable_git_maintenance_at(&peer);
                append_git_config_at(
                    &peer,
                    "\n[user]\n\tname = Peer\n\temail = peer@example.com\n",
                );

                ok_ord(ord, &["init"]);
                ok_ord(ord, &["config", "set", "git.auto_sync_submodules", "true"]);
                sub_v2
            },
            |sub_v2| sub_v2.as_bytes().to_vec(),
            |bytes| String::from_utf8(bytes.to_vec()).unwrap(),
        )
    });

    let ord = template.instantiate(name);
    let sub_src = ord.dir().join("subsrc");
    let bare = ord.dir().join("remote.git");
    let peer = ord.dir().join("peer");
    copy_dir_linking_objects(&template.dir().join("subsrc"), &sub_src);
    copy_dir_linking_objects(&template.dir().join("remote.git"), &bare);
    copy_dir_linking_objects(&template.dir().join("peer"), &peer);

    // Rebase all stored absolute URLs so instantiated worktrees remain isolated.
    let sub_url = sub_src.to_string_lossy().into_owned();
    rewrite_origin_url(&ord.work(), &bare);
    rewrite_origin_url(&peer, &bare);
    rewrite_git_config_section_url(
        &ord.work().join(".git/config"),
        "[submodule \"libs/sub\"]",
        &sub_url,
    );
    rewrite_git_config_section_url(
        &ord.work().join(".git/modules/libs/sub/config"),
        "[remote \"origin\"]",
        &sub_url,
    );
    refresh_rebased_config_cache(template, &ord);

    (ord, peer, sub_v2.clone())
}

fn break_submodule_checkout(ord: &OrdHarness) {
    let sub_dir = ord.work().join("libs/sub");
    let _ = fs::remove_dir_all(&sub_dir);
    fs::create_dir_all(&sub_dir).unwrap();
    let _ = fs::remove_dir_all(ord.work().join(".git/modules"));
    let missing_url = ord.dir().join("does-not-exist-submodule");
    rewrite_git_config_section_url(
        &ord.work().join(".git/config"),
        "[submodule \"libs/sub\"]",
        missing_url.to_str().unwrap(),
    );
}

#[test]
fn auto_sync_submodules_switch_updates_and_resyncs() {
    let (ord, _peer, _sub_v2) = auto_sync_submodule_fixture("auto-sync-submodules-switch");

    let pre_status = stdout(&ok_ord(&ord, &["status"]));
    assert!(
        pre_status.contains("changes: none"),
        "expected clean status after init:\n{pre_status}"
    );

    // `ord switch bump --json` updates the submodule to v2 and re-syncs Ordinality.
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
}

#[test]
fn auto_sync_submodules_pull_updates_and_resyncs() {
    let (ord, peer, sub_v2) = auto_sync_submodule_fixture("auto-sync-submodules-pull");

    // Advance `origin/main` from `peer` to `sub_v2` via gitlink plumbing and pull with auto-sync.
    git_file_in(
        &ord,
        &peer,
        &[
            "update-index",
            "--cacheinfo",
            &format!("160000,{sub_v2},libs/sub"),
        ],
    );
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
}

#[test]
fn auto_sync_submodules_skips_noop_pulls_on_broken_url() {
    let (ord, _peer, _sub_v2) = auto_sync_submodule_fixture("auto-sync-submodules-noop");
    break_submodule_checkout(&ord);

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
}

#[test]
fn auto_sync_submodules_wraps_switch_and_pull_failures() {
    let (ord, peer, _sub_v2) = auto_sync_submodule_fixture("auto-sync-submodules-failures");
    break_submodule_checkout(&ord);

    // Failing `git submodule update` on `ord switch --json` emits single error envelope.
    let sw_fail = run_ord_in_process(&ord, &["switch", "bump", "--json"]);
    assert_single_recorded_then_failed_json(&sw_fail, "switch");
    ok_ord(&ord, &["undo"]);

    // Failing `git submodule update` on `ord pull --json` emits single error envelope.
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

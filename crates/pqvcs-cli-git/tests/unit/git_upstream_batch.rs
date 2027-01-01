//! Unit tests for batch in-process upstream tracking resolution
//! (`observe_all_upstreams_in_process`).

#[cfg(unix)]
#[test]
fn observe_all_upstreams_in_process_matches_git_for_each_ref_with_zero_spawns() {
    use std::collections::HashMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use pqvcs_cli_core::env::EnvGuard;
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::config;
    use pqvcs_cli_git::git::refs;
    use pqvcs_cli_git::git::remotes::{
        observe_all_upstreams, observe_all_upstreams_in_process, BranchUpstream,
    };

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-batch-upstream-zero-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let root = dir.join("repo");
    fs::create_dir_all(&root).unwrap();

    let run_git = |args: &[&str], ts: &str| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_AUTHOR_DATE", format!("{ts} +0000"))
            .env("GIT_COMMITTER_DATE", format!("{ts} +0000"))
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    run_git(&["init", "--initial-branch=main"], "1700000000");
    run_git(&["config", "user.name", "Tester"], "1700000000");
    run_git(
        &["config", "user.email", "tester@example.invalid"],
        "1700000000",
    );
    run_git(
        &[
            "remote",
            "add",
            "origin",
            "https://example.invalid/repo.git",
        ],
        "1700000000",
    );

    fs::write(root.join("base.txt"), "base\n").unwrap();
    run_git(&["add", "base.txt"], "1700000001");
    run_git(&["commit", "-m", "base"], "1700000001");
    let base_sha = run_git(&["rev-parse", "HEAD"], "1700000001");

    // 1. Up-to-date branch: main -> origin/main.
    run_git(
        &["update-ref", "refs/remotes/origin/main", &base_sha],
        "1700000001",
    );
    run_git(
        &["branch", "--set-upstream-to=origin/main", "main"],
        "1700000001",
    );

    // 2. Ahead-only branch: ahead-only -> origin/ahead-only (ahead 2, behind 0).
    run_git(&["checkout", "-b", "ahead-only", &base_sha], "1700000002");
    run_git(
        &["update-ref", "refs/remotes/origin/ahead-only", &base_sha],
        "1700000002",
    );
    fs::write(root.join("a1.txt"), "a1\n").unwrap();
    run_git(&["add", "a1.txt"], "1700000003");
    run_git(&["commit", "-m", "a1"], "1700000003");
    fs::write(root.join("a2.txt"), "a2\n").unwrap();
    run_git(&["add", "a2.txt"], "1700000004");
    run_git(&["commit", "-m", "a2"], "1700000004");
    run_git(
        &[
            "branch",
            "--set-upstream-to=origin/ahead-only",
            "ahead-only",
        ],
        "1700000004",
    );

    // 3. Behind-only branch: behind-only -> origin/behind-only (ahead 0, behind 2).
    run_git(&["checkout", "-b", "behind-only", &base_sha], "1700000005");
    fs::write(root.join("b1.txt"), "b1\n").unwrap();
    run_git(&["add", "b1.txt"], "1700000006");
    run_git(&["commit", "-m", "b1"], "1700000006");
    fs::write(root.join("b2.txt"), "b2\n").unwrap();
    run_git(&["add", "b2.txt"], "1700000007");
    run_git(&["commit", "-m", "b2"], "1700000007");
    let behind_remote_sha = run_git(&["rev-parse", "HEAD"], "1700000007");
    run_git(
        &[
            "update-ref",
            "refs/remotes/origin/behind-only",
            &behind_remote_sha,
        ],
        "1700000007",
    );
    run_git(&["reset", "--hard", &base_sha], "1700000007");
    run_git(
        &[
            "branch",
            "--set-upstream-to=origin/behind-only",
            "behind-only",
        ],
        "1700000007",
    );

    // 4. Diverged branch: diverged -> origin/diverged (ahead 2, behind 1).
    run_git(&["checkout", "-b", "diverged", &base_sha], "1700000008");
    fs::write(root.join("d-rem.txt"), "rem\n").unwrap();
    run_git(&["add", "d-rem.txt"], "1700000009");
    run_git(&["commit", "-m", "d-rem"], "1700000009");
    let div_rem_sha = run_git(&["rev-parse", "HEAD"], "1700000009");
    run_git(
        &["update-ref", "refs/remotes/origin/diverged", &div_rem_sha],
        "1700000009",
    );
    run_git(&["reset", "--hard", &base_sha], "1700000009");
    fs::write(root.join("d-loc1.txt"), "loc1\n").unwrap();
    run_git(&["add", "d-loc1.txt"], "1700000010");
    run_git(&["commit", "-m", "d-loc1"], "1700000010");
    fs::write(root.join("d-loc2.txt"), "loc2\n").unwrap();
    run_git(&["add", "d-loc2.txt"], "1700000011");
    run_git(&["commit", "-m", "d-loc2"], "1700000011");
    run_git(
        &["branch", "--set-upstream-to=origin/diverged", "diverged"],
        "1700000011",
    );

    // 5. Gone upstream: gone-branch -> origin/gone-branch (ref deleted).
    run_git(&["checkout", "-b", "gone-branch", &base_sha], "1700000012");
    run_git(
        &["config", "branch.gone-branch.remote", "origin"],
        "1700000012",
    );
    run_git(
        &[
            "config",
            "branch.gone-branch.merge",
            "refs/heads/gone-branch",
        ],
        "1700000012",
    );

    // 6. Local '.' upstream: local-track -> main (ahead 1, behind 0).
    run_git(&["checkout", "-b", "local-track", &base_sha], "1700000013");
    fs::write(root.join("lt.txt"), "lt\n").unwrap();
    run_git(&["add", "lt.txt"], "1700000014");
    run_git(&["commit", "-m", "lt"], "1700000014");
    run_git(
        &["branch", "--set-upstream-to=main", "local-track"],
        "1700000014",
    );

    // 7. Untracked branch and stale config for a deleted branch.
    run_git(&["checkout", "-b", "untracked", &base_sha], "1700000015");
    run_git(
        &["config", "branch.deleted-branch.remote", "origin"],
        "1700000015",
    );
    run_git(
        &[
            "config",
            "branch.deleted-branch.merge",
            "refs/heads/deleted-branch",
        ],
        "1700000015",
    );

    let log_file = dir.join("git.log");
    let wrapper = dir.join("git-wrapper.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexec git \"$@\"\n",
            log_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env_guard = EnvGuard::new();
    env_guard.set("ORD_GIT", &wrapper);
    let git = Git::find(&root).expect("find wrapped git");
    let cfg = config::read_uncached(&git).expect("read config");
    let state = refs::read_state(git.git_dir(), &cfg, &git).expect("read state");

    // Ground truth from `git for-each-ref`.
    let expected = observe_all_upstreams(&git);

    // In-process batch resolution must match ground truth with 0 Git spawns.
    let _ = fs::remove_file(&log_file);
    let actual = observe_all_upstreams_in_process(&git, &cfg, &state);
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        log.is_empty(),
        "expected 0 Git spawns for batch in-process resolution, log={log}"
    );
    assert_eq!(actual, expected);
    assert_eq!(
        actual.get(b"ahead-only".as_slice()),
        Some(&BranchUpstream {
            name: b"origin/ahead-only".to_vec(),
            full_ref: b"refs/remotes/origin/ahead-only".to_vec(),
            ahead: 2,
            behind: 0,
            gone: false,
        })
    );
    assert_eq!(
        actual.get(b"behind-only".as_slice()),
        Some(&BranchUpstream {
            name: b"origin/behind-only".to_vec(),
            full_ref: b"refs/remotes/origin/behind-only".to_vec(),
            ahead: 0,
            behind: 2,
            gone: false,
        })
    );
    assert!(!actual.contains_key(b"untracked".as_slice()));
    assert!(!actual.contains_key(b"deleted-branch".as_slice()));

    // Case-folded lookup (`core.ignorecase = true`): `refs/remotes/origin/MAIN`
    // matches `refs/remotes/origin/main` in `GitState` with 0 spawns.
    let mut folded_cfg = cfg.clone();
    folded_cfg.ignorecase = true;
    folded_cfg.branch_remotes.clear();
    folded_cfg.branch_merges.clear();
    folded_cfg
        .branch_remotes
        .insert(b"main".to_vec(), b"origin".to_vec());
    folded_cfg
        .branch_merges
        .insert(b"main".to_vec(), b"refs/heads/MAIN".to_vec());
    let _ = fs::remove_file(&log_file);
    let folded_res = observe_all_upstreams_in_process(&git, &folded_cfg, &state);
    assert!(
        fs::read_to_string(&log_file).unwrap_or_default().is_empty(),
        "expected 0 spawns for case-folded lookup"
    );
    assert_eq!(
        folded_res,
        HashMap::from([(
            b"main".to_vec(),
            BranchUpstream {
                name: b"origin/MAIN".to_vec(),
                full_ref: b"refs/remotes/origin/MAIN".to_vec(),
                ahead: 0,
                behind: 0,
                gone: false,
            }
        )])
    );

    // Empty branch tracking maps return immediately with 0 spawns.
    let mut empty_cfg = cfg;
    empty_cfg.branch_remotes.clear();
    let _ = fs::remove_file(&log_file);
    assert!(observe_all_upstreams_in_process(&git, &empty_cfg, &state).is_empty());
    assert!(fs::read_to_string(&log_file).unwrap_or_default().is_empty());

    drop(env_guard);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn observe_all_upstreams_in_process_batches_multiple_fallbacks_into_one_for_each_ref() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use pqvcs_cli_core::env::EnvGuard;
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::config;
    use pqvcs_cli_git::git::refs;
    use pqvcs_cli_git::git::remotes::{observe_all_upstreams, observe_all_upstreams_in_process};

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-batch-upstream-fallback-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let root = dir.join("repo");
    fs::create_dir_all(&root).unwrap();

    let run_git = |args: &[&str], ts: &str| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_AUTHOR_DATE", format!("{ts} +0000"))
            .env("GIT_COMMITTER_DATE", format!("{ts} +0000"))
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    run_git(&["init", "--initial-branch=main"], "1700000000");
    run_git(&["config", "user.name", "Tester"], "1700000000");
    run_git(
        &["config", "user.email", "tester@example.invalid"],
        "1700000000",
    );
    run_git(
        &[
            "remote",
            "add",
            "origin",
            "https://example.invalid/repo.git",
        ],
        "1700000000",
    );
    run_git(
        &[
            "remote",
            "add",
            "exotic",
            "https://example.invalid/exotic.git",
        ],
        "1700000000",
    );
    run_git(
        &[
            "config",
            "--add",
            "remote.exotic.fetch",
            "^refs/heads/excluded",
        ],
        "1700000000",
    );

    fs::write(root.join("base.txt"), "base\n").unwrap();
    run_git(&["add", "base.txt"], "1700001000");
    run_git(&["commit", "-m", "base"], "1700001000");
    let base_sha = run_git(&["rev-parse", "HEAD"], "1700001000");
    run_git(
        &["update-ref", "refs/remotes/origin/main", &base_sha],
        "1700001000",
    );
    run_git(
        &["branch", "--set-upstream-to=origin/main", "main"],
        "1700001000",
    );

    // Fallback 1 & 2: two branches with negative refspecs.
    for name in ["exotic-1", "exotic-2"] {
        run_git(&["checkout", "-b", name, &base_sha], "1700001001");
        let remote_ref = format!("refs/remotes/exotic/{name}");
        let upstream_arg = format!("exotic/{name}");
        run_git(&["update-ref", &remote_ref, &base_sha], "1700001001");
        run_git(
            &["branch", &format!("--set-upstream-to={upstream_arg}"), name],
            "1700001001",
        );
    }

    // Fallback 3: clock-skewed commit (child committer time < parent committer time).
    run_git(&["checkout", "-b", "skewed", &base_sha], "1700001000");
    run_git(
        &["update-ref", "refs/remotes/origin/skewed", &base_sha],
        "1700001000",
    );
    fs::write(root.join("skew.txt"), "skew\n").unwrap();
    run_git(&["add", "skew.txt"], "1700000500");
    run_git(&["commit", "-m", "skewed-child"], "1700000500");
    run_git(
        &["branch", "--set-upstream-to=origin/skewed", "skewed"],
        "1700001000",
    );

    // Fallback 4: deep divergence (> MAX_COMMIT_VISITS = 1024 commits ahead) via fast-import.
    run_git(&["checkout", "-b", "deep", &base_sha], "1700001000");
    run_git(
        &["update-ref", "refs/remotes/origin/deep", &base_sha],
        "1700001000",
    );
    let mut fast_import_script = String::new();
    for i in 1..=1030u64 {
        let ts = 1_700_002_000u64 + i;
        fast_import_script.push_str(&format!(
            "commit refs/heads/deep\ncommitter Tester <tester@example.invalid> {ts} +0000\ndata 4\ndep\n"
        ));
        if i == 1 {
            fast_import_script.push_str(&format!("from {base_sha}\n"));
        }
    }
    let mut fi = Command::new("git")
        .args(["fast-import", "--quiet"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("spawn git fast-import");
    {
        use std::io::Write;
        fi.stdin
            .as_mut()
            .unwrap()
            .write_all(fast_import_script.as_bytes())
            .unwrap();
    }
    assert!(fi.wait().unwrap().success(), "git fast-import failed");
    run_git(
        &["branch", "--set-upstream-to=origin/deep", "deep"],
        "1700004000",
    );

    let log_file = dir.join("git.log");
    let wrapper = dir.join("git-wrapper.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexec git \"$@\"\n",
            log_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env_guard = EnvGuard::new();
    env_guard.set("ORD_GIT", &wrapper);
    let git = Git::find(&root).expect("find wrapped git");
    let cfg = config::read_uncached(&git).expect("read config");
    let state = refs::read_state(git.git_dir(), &cfg, &git).expect("read state");

    let expected = observe_all_upstreams(&git);

    let _ = fs::remove_file(&log_file);
    let actual = observe_all_upstreams_in_process(&git, &cfg, &state);
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected at most 1 batched git for-each-ref spawn for 4 fallback branches, log={log}"
    );
    assert!(
        lines[0].contains("for-each-ref"),
        "expected batched for-each-ref, log={log}"
    );
    assert_eq!(actual, expected);
    assert_eq!(actual.get(b"deep".as_slice()).map(|u| u.ahead), Some(1030));

    drop(env_guard);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn observe_all_upstreams_in_process_handles_reftable_and_replacement_refs() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use pqvcs_cli_core::env::EnvGuard;
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::config;
    use pqvcs_cli_git::git::refs;
    use pqvcs_cli_git::git::remotes::{observe_all_upstreams, observe_all_upstreams_in_process};

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-batch-upstream-reftable-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));

    // Part A: replacement refs force a single batched fallback for diverged branches.
    let replace_root = dir.join("replace-repo");
    fs::create_dir_all(&replace_root).unwrap();
    let run_in = |repo: &std::path::Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(repo)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_in(&replace_root, &["init", "--initial-branch=main"]);
    run_in(&replace_root, &["config", "user.name", "Tester"]);
    run_in(
        &replace_root,
        &["config", "user.email", "tester@example.invalid"],
    );
    run_in(
        &replace_root,
        &[
            "remote",
            "add",
            "origin",
            "https://example.invalid/repo.git",
        ],
    );
    fs::write(replace_root.join("f.txt"), "1\n").unwrap();
    run_in(&replace_root, &["add", "f.txt"]);
    run_in(&replace_root, &["commit", "-m", "c1"]);
    let c1 = run_in(&replace_root, &["rev-parse", "HEAD"]);
    fs::write(replace_root.join("f.txt"), "2\n").unwrap();
    run_in(&replace_root, &["add", "f.txt"]);
    run_in(&replace_root, &["commit", "-m", "c2"]);
    let c2 = run_in(&replace_root, &["rev-parse", "HEAD"]);
    run_in(
        &replace_root,
        &["update-ref", "refs/remotes/origin/main", &c1],
    );
    run_in(
        &replace_root,
        &["branch", "--set-upstream-to=origin/main", "main"],
    );
    // Create a second diverged branch and a replacement ref.
    run_in(&replace_root, &["checkout", "-b", "feat", &c2]);
    run_in(
        &replace_root,
        &["update-ref", "refs/remotes/origin/feat", &c1],
    );
    run_in(
        &replace_root,
        &["branch", "--set-upstream-to=origin/feat", "feat"],
    );
    run_in(&replace_root, &["replace", &c2, &c2]);

    let log_file = dir.join("git.log");
    let wrapper = dir.join("git-wrapper.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexec git \"$@\"\n",
            log_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env_guard = EnvGuard::new();
    env_guard.set("ORD_GIT", &wrapper);
    let git = Git::find(&replace_root).expect("find wrapped git");
    let cfg = config::read_uncached(&git).expect("read config");
    let state = refs::read_state(git.git_dir(), &cfg, &git).expect("read state");
    let expected = observe_all_upstreams(&git);

    let _ = fs::remove_file(&log_file);
    let actual = observe_all_upstreams_in_process(&git, &cfg, &state);
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    assert_eq!(
        log.lines().count(),
        1,
        "expected 1 batched for-each-ref when replacement refs exist, log={log}"
    );
    assert_eq!(actual, expected);

    // Part B: reftable repository (when supported by installed Git).
    let reftable_root = dir.join("reftable-repo");
    fs::create_dir_all(&reftable_root).unwrap();
    let rt_init = Command::new("git")
        .args(["init", "--ref-format=reftable", "--initial-branch=main"])
        .current_dir(&reftable_root)
        .output()
        .expect("run git init reftable");
    if rt_init.status.success() {
        run_in(&reftable_root, &["config", "user.name", "Tester"]);
        run_in(
            &reftable_root,
            &["config", "user.email", "tester@example.invalid"],
        );
        run_in(
            &reftable_root,
            &[
                "remote",
                "add",
                "origin",
                "https://example.invalid/repo.git",
            ],
        );
        fs::write(reftable_root.join("r.txt"), "1\n").unwrap();
        run_in(&reftable_root, &["add", "r.txt"]);
        run_in(&reftable_root, &["commit", "-m", "c1"]);
        let sha1 = run_in(&reftable_root, &["rev-parse", "HEAD"]);
        run_in(
            &reftable_root,
            &["update-ref", "refs/remotes/origin/main", &sha1],
        );
        run_in(
            &reftable_root,
            &["branch", "--set-upstream-to=origin/main", "main"],
        );

        let rt_git = Git::find(&reftable_root).expect("find wrapped git for reftable");
        let rt_cfg = config::read_uncached(&rt_git).expect("read reftable config");
        let rt_state = refs::read_state(rt_git.git_dir(), &rt_cfg, &rt_git).expect("read state");
        let rt_expected = observe_all_upstreams(&rt_git);

        let _ = fs::remove_file(&log_file);
        let rt_actual = observe_all_upstreams_in_process(&rt_git, &rt_cfg, &rt_state);
        let rt_log = fs::read_to_string(&log_file).unwrap_or_default();
        assert_eq!(
            rt_log.lines().count(),
            1,
            "expected 1 batched for-each-ref on reftable, log={rt_log}"
        );
        assert_eq!(rt_actual, rt_expected);
    }

    drop(env_guard);
    let _ = fs::remove_dir_all(&dir);
}

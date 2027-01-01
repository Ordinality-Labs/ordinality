//! Unit tests for `pqvcs_cli_git::git::remotes` upstream-tracking helpers.

use pqvcs_cli_git::git::remotes::{has_configured_branch_upstream, parse_upstream_track};

#[test]
fn parse_upstream_track_handles_all_git_track_variants() {
    assert_eq!(parse_upstream_track(""), (0, 0, false));
    assert_eq!(parse_upstream_track("   "), (0, 0, false));
    assert_eq!(parse_upstream_track("gone"), (0, 0, true));
    assert_eq!(parse_upstream_track(" gone "), (0, 0, true));
    assert_eq!(parse_upstream_track("ahead 3"), (3, 0, false));
    assert_eq!(parse_upstream_track("behind 7"), (0, 7, false));
    assert_eq!(parse_upstream_track("ahead 2, behind 5"), (2, 5, false));
    assert_eq!(parse_upstream_track("behind 4, ahead 1"), (1, 4, false));
    // Malformed / unknown values do not panic and default safely.
    assert_eq!(parse_upstream_track("ahead nope"), (0, 0, false));
    assert_eq!(parse_upstream_track("something else"), (0, 0, false));
}

#[test]
fn has_configured_branch_upstream_preserves_fast_path_and_detects_tracking() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-git-remotes-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");

    // Missing config falls through to `true` so linked worktrees / unusual layouts are not skipped.
    assert!(has_configured_branch_upstream(&dir));

    // Config without `[branch ...]` section triggers zero-child-process fast path (`false`).
    std::fs::write(
        dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = /tmp/remote.git\n",
    )
    .expect("write config");
    assert!(!has_configured_branch_upstream(&dir));

    // Config with `[branch ...]` but no `merge` key also skips spawning Git.
    std::fs::write(
        dir.join("config"),
        "[core]\n\tbare = false\n[branch \"main\"]\n\tremote = origin\n",
    )
    .expect("write config");
    assert!(!has_configured_branch_upstream(&dir));

    // Config with both `[branch ...]` and `merge` (case-insensitive) returns `true`.
    std::fs::write(
        dir.join("config"),
        "[core]\n\tbare = false\n[Branch \"main\"]\n\tremote = origin\n\tMerge = refs/heads/main\n",
    )
    .expect("write config");
    assert!(has_configured_branch_upstream(&dir));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn stack_ref_checks_use_single_for_each_ref_and_skip_merge_base_when_oids_match() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use pqvcs_cli_core::env::EnvGuard;
    use pqvcs_cli_core::ops::record;
    use pqvcs_cli_core::ops::test_support::{fixture, init, revision};
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::remotes::{branches_needing_export, filter_pushable_stack_branches};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{
        GitCommitRecord, GitId, GitSyncRecord, HeadState, ObjectFormat, Origin,
    };
    use pqvcs_kernel::history::{ChangeId, View};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    let mut f = fixture();
    let wc = init(&mut f);
    let root = f.repo.root().to_path_buf();

    // Initialize a real Git repo in the fixture root with 3 branches:
    // - feat/synced: exported and matches origin/feat/synced (OIDs equal -> no merge-base)
    // - feat/ahead: exported and ahead of origin/feat/ahead (OIDs differ -> calls merge-base)
    // - feat/stale: unexported in Git (OID mismatch -> needs export, no merge-base)
    let run_real_git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&root)
            .output()
            .expect("run real git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    run_real_git(&["init", "--initial-branch=main"]);
    run_real_git(&["config", "user.name", "Tester"]);
    run_real_git(&["config", "user.email", "tester@example.invalid"]);
    fs::write(root.join("a.txt"), "base\n").unwrap();
    run_real_git(&["add", "a.txt"]);
    run_real_git(&["commit", "-m", "initial"]);

    run_real_git(&["checkout", "--orphan", "feat/synced"]);
    run_real_git(&["rm", "-rf", "."]);
    fs::write(root.join("synced.txt"), "synced\n").unwrap();
    run_real_git(&["add", "synced.txt"]);
    run_real_git(&["commit", "-m", "synced"]);
    let synced_sha = run_real_git(&["rev-parse", "HEAD"]);
    run_real_git(&["update-ref", "refs/remotes/origin/feat/synced", &synced_sha]);

    run_real_git(&["checkout", "--orphan", "feat/ahead"]);
    run_real_git(&["rm", "-rf", "."]);
    fs::write(root.join("ahead1.txt"), "ahead1\n").unwrap();
    run_real_git(&["add", "ahead1.txt"]);
    run_real_git(&["commit", "-m", "ahead1"]);
    let ahead_remote_sha = run_real_git(&["rev-parse", "HEAD"]);
    run_real_git(&[
        "update-ref",
        "refs/remotes/origin/feat/ahead",
        &ahead_remote_sha,
    ]);
    fs::write(root.join("ahead2.txt"), "ahead2\n").unwrap();
    run_real_git(&["add", "ahead2.txt"]);
    run_real_git(&["commit", "-m", "ahead2"]);
    let ahead_local_sha = run_real_git(&["rev-parse", "HEAD"]);

    run_real_git(&["checkout", "--orphan", "feat/stale"]);
    run_real_git(&["rm", "-rf", "."]);
    fs::write(root.join("stale.txt"), "stale\n").unwrap();
    run_real_git(&["add", "stale.txt"]);
    run_real_git(&["commit", "-m", "stale"]);

    // Record Ordinality revisions and Git mapping records for synced & ahead (matching local SHAs),
    // while leaving feat/stale mapped to an older root SHA.
    let rev_synced = revision(&f.repo, ChangeId([1; 16]), None, b"synced");
    let rev_ahead_base = revision(&f.repo, ChangeId([2; 16]), None, b"ahead1");
    let rev_ahead = revision(&f.repo, ChangeId([3; 16]), Some(&rev_ahead_base), b"ahead2");
    let rev_stale = revision(&f.repo, ChangeId([4; 16]), None, b"stale");

    let parse_git_id = |hex_str: &str| -> GitId {
        let bytes = hex::decode(hex_str).expect("valid hex sha");
        GitId::new(ObjectFormat::Sha1, &bytes).expect("valid git id")
    };

    let read_commit_body = |sha: &str| -> Vec<u8> {
        let out = Command::new("git")
            .args(["cat-file", "commit", sha])
            .current_dir(&root)
            .output()
            .expect("git cat-file commit");
        assert!(out.status.success(), "git cat-file commit {sha} failed");
        out.stdout
    };

    let synced_git_id = parse_git_id(&synced_sha);
    let ahead_remote_git_id = parse_git_id(&ahead_remote_sha);
    let ahead_local_git_id = parse_git_id(&ahead_local_sha);

    let mut commit_obj_ids = Vec::new();
    for (git_id, sha, rev) in [
        (synced_git_id.clone(), synced_sha.as_str(), &rev_synced),
        (
            ahead_remote_git_id,
            ahead_remote_sha.as_str(),
            &rev_ahead_base,
        ),
        (ahead_local_git_id, ahead_local_sha.as_str(), &rev_ahead),
    ] {
        let rec = GitCommitRecord::new(
            git_id,
            read_commit_body(sha),
            rev.clone(),
            Origin::Observed,
            vec![],
        )
        .unwrap();
        let id = f.repo.store().put(&rec.encode().unwrap()).unwrap();
        commit_obj_ids.push(id);
    }

    let next_view = View::new(
        wc.clone(),
        vec![
            (b"feat/synced".to_vec(), rev_synced.clone()),
            (b"feat/ahead".to_vec(), rev_ahead.clone()),
            (b"feat/stale".to_vec(), rev_stale.clone()),
        ],
    )
    .unwrap();
    let sync_rec = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Detached(synced_git_id),
        vec![],
        commit_obj_ids,
        vec![rev_synced.clone(), rev_ahead_base, rev_ahead.clone()],
    )
    .unwrap();
    let sync_id = f.repo.store().put(&sync_rec.encode().unwrap()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::GIT_IMPORT,
        &next_view,
        &[sync_id],
        None,
    )
    .unwrap();

    // Create a logging wrapper around real `git` and point `ORD_GIT` to it via thread-local EnvGuard.
    let log_dir = std::env::temp_dir().join(format!(
        "pqvcs-git-remotes-log-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("git.log");
    let wrapper = log_dir.join("git-wrapper.sh");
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

    // Clear discovery invocations from `Git::find`.
    let _ = fs::remove_file(&log_file);

    // 1. `branches_needing_export` across 3 branches -> 0 `for-each-ref`, 0 `rev-parse` on Files backend.
    let stale = branches_needing_export(
        &f.repo,
        &f.idx,
        &git,
        &[
            "feat/synced".to_owned(),
            "feat/ahead".to_owned(),
            "feat/stale".to_owned(),
        ],
    )
    .unwrap();
    assert_eq!(stale, vec!["feat/stale".to_owned()]);
    let export_log = fs::read_to_string(&log_file).unwrap_or_default();
    assert_eq!(
        export_log
            .lines()
            .filter(|l| l.contains("for-each-ref"))
            .count(),
        0,
        "expected 0 for-each-ref in branches_needing_export on Files backend, log={export_log}"
    );
    assert_eq!(
        export_log
            .lines()
            .filter(|l| l.contains("rev-parse"))
            .count(),
        0,
        "expected 0 rev-parse in branches_needing_export, log={export_log}"
    );

    // 2. `filter_pushable_stack_branches` with only matching-OID branch -> 0 `for-each-ref`,
    //    0 `rev-parse`, 0 `merge-base` on Files backend.
    let _ = fs::remove_file(&log_file);
    let pushable_synced_only = filter_pushable_stack_branches(
        &f.repo,
        &f.idx,
        &git,
        "origin",
        &[("feat/synced".to_owned(), rev_synced.clone())],
    )
    .unwrap();
    assert!(pushable_synced_only.is_empty());
    let synced_log = fs::read_to_string(&log_file).unwrap_or_default();
    assert_eq!(
        synced_log
            .lines()
            .filter(|l| l.contains("for-each-ref"))
            .count(),
        0,
        "log={synced_log}"
    );
    assert_eq!(
        synced_log
            .lines()
            .filter(|l| l.contains("rev-parse"))
            .count(),
        0,
        "log={synced_log}"
    );
    assert_eq!(
        synced_log
            .lines()
            .filter(|l| l.contains("merge-base"))
            .count(),
        0,
        "merge-base must be skipped when local and remote OIDs match, log={synced_log}"
    );

    // 3. `filter_pushable_stack_branches` across all 3 branches -> 0 `for-each-ref`,
    //    0 `rev-parse`, and 1 `merge-base` (only for `feat/ahead` whose remote OID is unmapped).
    let _ = fs::remove_file(&log_file);
    let pushable_all = filter_pushable_stack_branches(
        &f.repo,
        &f.idx,
        &git,
        "origin",
        &[
            ("feat/synced".to_owned(), rev_synced),
            ("feat/ahead".to_owned(), rev_ahead),
            ("feat/stale".to_owned(), rev_stale),
        ],
    )
    .unwrap();
    assert_eq!(
        pushable_all,
        vec!["feat/ahead".to_owned(), "feat/stale".to_owned()]
    );
    let all_log = fs::read_to_string(&log_file).unwrap_or_default();
    assert_eq!(
        all_log
            .lines()
            .filter(|l| l.contains("for-each-ref"))
            .count(),
        0,
        "log={all_log}"
    );
    assert_eq!(
        all_log.lines().filter(|l| l.contains("rev-parse")).count(),
        0,
        "log={all_log}"
    );
    assert_eq!(
        all_log.lines().filter(|l| l.contains("merge-base")).count(),
        1,
        "expected merge-base only for differing-OID branch feat/ahead, log={all_log}"
    );
    assert!(
        all_log.contains("refs/heads/feat/ahead refs/remotes/origin/feat/ahead"),
        "log={all_log}"
    );

    drop(env_guard);
    let _ = fs::remove_dir_all(&log_dir);
}

#[test]
fn effective_config_and_cache_round_trip_branch_tracking_and_fetch_refspecs() {
    use std::path::PathBuf;

    use pqvcs_cli_git::git::config::{
        effective_config, parse_cache, parse_config_output, render_cache, Cache, FileKey,
    };

    let entries: &[(&[u8], &[u8])] = &[
        (b"branch.main.remote", b"origin"),
        (b"branch.main.merge", b"refs/heads/main"),
        // Case-sensitive subsection names must stay distinct.
        (b"Branch.Feature/Upper.Remote", b"Upstream"),
        (b"Branch.Feature/Upper.Merge", b"refs/heads/upper"),
        (b"branch.feature/upper.remote", b"."),
        (b"branch.feature/upper.merge", b"main"),
        // Branch name containing '=' must round-trip cleanly through config-cache.
        (b"branch.eq=branch.remote", b"origin"),
        (b"branch.eq=branch.merge", b"refs/heads/eq=branch"),
        // Later empty value clears branch tracking.
        (b"branch.cleared.remote", b"origin"),
        (b"branch.cleared.remote", b""),
        (b"branch.cleared.merge", b"refs/heads/cleared"),
        (b"branch.cleared.merge", b""),
        // Empty remote.<name>.fetch resets earlier refspecs.
        (
            b"remote.origin.fetch",
            b"+refs/heads/old/*:refs/remotes/origin/old/*",
        ),
        (b"remote.origin.fetch", b""),
        (
            b"remote.origin.fetch",
            b"+refs/heads/*:refs/remotes/origin/*",
        ),
        (
            b"remote.origin.fetch",
            b"+refs/tags/release/*:refs/remotes/origin/tags/*",
        ),
        (
            b"Remote.Upstream.Fetch",
            b"+refs/heads/*:refs/remotes/Upstream/*",
        ),
    ];

    let mut raw = Vec::new();
    for (key, value) in entries {
        raw.extend_from_slice(b"file:x\0");
        raw.extend_from_slice(key);
        raw.push(b'\n');
        raw.extend_from_slice(value);
        raw.push(0);
    }

    let parsed_entries = parse_config_output(&raw).expect("parse config output");
    let cfg = effective_config(&parsed_entries).expect("effective_config");

    assert_eq!(
        cfg.branch_remotes.get(b"main".as_slice()),
        Some(&b"origin".to_vec())
    );
    assert_eq!(
        cfg.branch_merges.get(b"main".as_slice()),
        Some(&b"refs/heads/main".to_vec())
    );
    assert_eq!(
        cfg.branch_remotes.get(b"Feature/Upper".as_slice()),
        Some(&b"Upstream".to_vec())
    );
    assert_eq!(
        cfg.branch_remotes.get(b"feature/upper".as_slice()),
        Some(&b".".to_vec())
    );
    assert_eq!(
        cfg.branch_remotes.get(b"eq=branch".as_slice()),
        Some(&b"origin".to_vec())
    );
    assert_eq!(
        cfg.branch_merges.get(b"eq=branch".as_slice()),
        Some(&b"refs/heads/eq=branch".to_vec())
    );
    assert!(!cfg.branch_remotes.contains_key(b"cleared".as_slice()));
    assert!(!cfg.branch_merges.contains_key(b"cleared".as_slice()));
    assert_eq!(
        cfg.remote_fetches.get(b"origin".as_slice()),
        Some(&vec![
            b"+refs/heads/*:refs/remotes/origin/*".to_vec(),
            b"+refs/tags/release/*:refs/remotes/origin/tags/*".to_vec(),
        ])
    );
    assert_eq!(
        cfg.remote_fetches.get(b"Upstream".as_slice()),
        Some(&vec![b"+refs/heads/*:refs/remotes/Upstream/*".to_vec()])
    );
    let cache = Cache {
        version: (2, 44, 0),
        binary: FileKey {
            path: PathBuf::from("git"),
            size: 1,
            mtime_ns: 2,
        },
        git_dir: PathBuf::from("/tmp/example/.git"),
        head_state: None,
        files: Vec::new(),
        candidates: Vec::new(),
        home: None,
        xdg_config_home: None,
        git_config_nosystem: None,
        userprofile: None,
        ord_git: None,
        path: None,
        pathext: None,
        msystem: None,
        config: cfg.clone(),
    };
    let rendered = render_cache(&cache);
    assert!(rendered.starts_with("format = 11\n"));
    let round_tripped = parse_cache(rendered.as_bytes()).expect("parse rendered cache");
    assert_eq!(round_tripped.config.branch_remotes, cfg.branch_remotes);
    assert_eq!(round_tripped.config.branch_merges, cfg.branch_merges);
    assert_eq!(round_tripped.config.remote_fetches, cfg.remote_fetches);
}

#[cfg(unix)]
#[test]
fn observe_branch_upstream_resolves_in_process_and_falls_back_only_when_needed() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use pqvcs_cli_core::env::EnvGuard;
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::config;
    use pqvcs_cli_git::git::refs;
    use pqvcs_cli_git::git::remotes::{observe_branch_upstream, BranchUpstream};

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-git-observe-branch-upstream-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let root = dir.join("repo");
    fs::create_dir_all(&root).unwrap();

    let run_real_git = |args: &[&str], ts: &str| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_AUTHOR_DATE", format!("{ts} +0000"))
            .env("GIT_COMMITTER_DATE", format!("{ts} +0000"))
            .output()
            .expect("run real git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    run_real_git(&["init", "--initial-branch=main"], "1700000000");
    run_real_git(&["config", "user.name", "Tester"], "1700000000");
    run_real_git(
        &["config", "user.email", "tester@example.invalid"],
        "1700000000",
    );
    run_real_git(
        &[
            "remote",
            "add",
            "origin",
            "https://example.invalid/repo.git",
        ],
        "1700000000",
    );

    // Base commit on main.
    fs::write(root.join("base.txt"), "base\n").unwrap();
    run_real_git(&["add", "base.txt"], "1700000001");
    run_real_git(&["commit", "-m", "base"], "1700000001");
    let base_sha = run_real_git(&["rev-parse", "HEAD"], "1700000001");

    // 1. Synced branch: main tracks origin/main at base_sha.
    run_real_git(
        &["update-ref", "refs/remotes/origin/main", &base_sha],
        "1700000001",
    );
    run_real_git(
        &["branch", "--set-upstream-to=origin/main", "main"],
        "1700000001",
    );

    // 2. Diverged branch: ahead 2, behind 1 relative to origin/diverged.
    run_real_git(&["checkout", "-b", "diverged"], "1700000002");
    fs::write(root.join("u1.txt"), "u1\n").unwrap();
    run_real_git(&["add", "u1.txt"], "1700000002");
    run_real_git(&["commit", "-m", "upstream-1"], "1700000002");
    let upstream_div_sha = run_real_git(&["rev-parse", "HEAD"], "1700000002");
    run_real_git(
        &[
            "update-ref",
            "refs/remotes/origin/diverged",
            &upstream_div_sha,
        ],
        "1700000002",
    );
    run_real_git(&["reset", "--hard", &base_sha], "1700000003");
    fs::write(root.join("l1.txt"), "l1\n").unwrap();
    run_real_git(&["add", "l1.txt"], "1700000003");
    run_real_git(&["commit", "-m", "local-1"], "1700000003");
    fs::write(root.join("l2.txt"), "l2\n").unwrap();
    run_real_git(&["add", "l2.txt"], "1700000004");
    run_real_git(&["commit", "-m", "local-2"], "1700000004");
    run_real_git(
        &["branch", "--set-upstream-to=origin/diverged", "diverged"],
        "1700000004",
    );

    // 3. Gone upstream: branch configured to track deleted origin/gone-branch.
    run_real_git(&["checkout", "-b", "gone-branch", &base_sha], "1700000005");
    run_real_git(
        &["config", "branch.gone-branch.remote", "origin"],
        "1700000005",
    );
    run_real_git(
        &[
            "config",
            "branch.gone-branch.merge",
            "refs/heads/gone-branch",
        ],
        "1700000005",
    );

    // 4. Untracked branch in a repo where other branches track upstreams.
    run_real_git(&["checkout", "-b", "untracked", &base_sha], "1700000006");

    // 5. Local '.' upstream tracking main (ahead 1, behind 0).
    run_real_git(&["checkout", "-b", "local-track", &base_sha], "1700000007");
    fs::write(root.join("local-track.txt"), "lt\n").unwrap();
    run_real_git(&["add", "local-track.txt"], "1700000007");
    run_real_git(&["commit", "-m", "local-track-1"], "1700000007");
    run_real_git(
        &["branch", "--set-upstream-to=main", "local-track"],
        "1700000007",
    );

    // 6. Exotic remote refspec (negative refspec -> must fall back to single-branch for-each-ref).
    run_real_git(
        &[
            "remote",
            "add",
            "exotic",
            "https://example.invalid/exotic.git",
        ],
        "1700000008",
    );
    run_real_git(
        &[
            "config",
            "--add",
            "remote.exotic.fetch",
            "^refs/heads/ignored",
        ],
        "1700000008",
    );
    run_real_git(
        &["checkout", "-b", "exotic-branch", &base_sha],
        "1700000008",
    );
    run_real_git(
        &["update-ref", "refs/remotes/exotic/exotic-branch", &base_sha],
        "1700000008",
    );
    run_real_git(
        &[
            "branch",
            "--set-upstream-to=exotic/exotic-branch",
            "exotic-branch",
        ],
        "1700000008",
    );

    // Set up logging git wrapper.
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

    let clear_log = || {
        let _ = fs::remove_file(&log_file);
    };
    let read_log = || fs::read_to_string(&log_file).unwrap_or_default();

    // Synced branch -> 0 Git spawns.
    clear_log();
    assert_eq!(
        observe_branch_upstream(&git, &cfg, &state, b"main"),
        Some(BranchUpstream {
            name: b"origin/main".to_vec(),
            full_ref: b"refs/remotes/origin/main".to_vec(),
            ahead: 0,
            behind: 0,
            gone: false,
        })
    );
    assert!(
        read_log().is_empty(),
        "expected 0 spawns for synced branch, log={}",
        read_log()
    );

    // Diverged branch -> 0 Git spawns, exact (ahead=2, behind=1).
    clear_log();
    assert_eq!(
        observe_branch_upstream(&git, &cfg, &state, b"diverged"),
        Some(BranchUpstream {
            name: b"origin/diverged".to_vec(),
            full_ref: b"refs/remotes/origin/diverged".to_vec(),
            ahead: 2,
            behind: 1,
            gone: false,
        })
    );
    assert!(
        read_log().is_empty(),
        "expected 0 spawns for diverged branch, log={}",
        read_log()
    );

    // Gone upstream -> 0 Git spawns.
    clear_log();
    assert_eq!(
        observe_branch_upstream(&git, &cfg, &state, b"gone-branch"),
        Some(BranchUpstream {
            name: b"origin/gone-branch".to_vec(),
            full_ref: b"refs/remotes/origin/gone-branch".to_vec(),
            ahead: 0,
            behind: 0,
            gone: true,
        })
    );
    assert!(
        read_log().is_empty(),
        "expected 0 spawns for gone upstream, log={}",
        read_log()
    );

    // Untracked branch in repo with other tracked branches -> 0 Git spawns, None.
    clear_log();
    assert_eq!(
        observe_branch_upstream(&git, &cfg, &state, b"untracked"),
        None
    );
    assert!(
        read_log().is_empty(),
        "expected 0 spawns for untracked branch, log={}",
        read_log()
    );

    // Local '.' upstream -> 0 Git spawns, ahead 1.
    clear_log();
    assert_eq!(
        observe_branch_upstream(&git, &cfg, &state, b"local-track"),
        Some(BranchUpstream {
            name: b"main".to_vec(),
            full_ref: b"refs/heads/main".to_vec(),
            ahead: 1,
            behind: 0,
            gone: false,
        })
    );
    assert!(
        read_log().is_empty(),
        "expected 0 spawns for local '.' upstream, log={}",
        read_log()
    );

    // Exotic refspec -> falls back to single-branch `git for-each-ref`.
    clear_log();
    assert_eq!(
        observe_branch_upstream(&git, &cfg, &state, b"exotic-branch"),
        Some(BranchUpstream {
            name: b"exotic/exotic-branch".to_vec(),
            full_ref: b"refs/remotes/exotic/exotic-branch".to_vec(),
            ahead: 0,
            behind: 0,
            gone: false,
        })
    );
    let fallback_log = read_log();
    let lines: Vec<&str> = fallback_log.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected 1 fallback spawn, log={fallback_log}"
    );
    assert!(
        lines[0].contains("for-each-ref") && lines[0].contains("refs/heads/exotic-branch"),
        "expected single-branch for-each-ref fallback, log={fallback_log}"
    );

    drop(env_guard);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn collect_stack_branches_orders_stack_above_trunk_and_excludes_unrelated() {
    use std::fs;
    use std::process::Command;

    use pqvcs_cli_core::ops::record;
    use pqvcs_cli_core::ops::test_support::{fixture, init, revision};
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::remotes::collect_stack_branches;
    use pqvcs_kernel::history::{ChangeId, View};
    use pqvcs_kernel::record::op_type;

    let mut f = fixture();
    let _wc0 = init(&mut f);
    let root = f.repo.root().to_path_buf();

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&root)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "--initial-branch=main"]);
    run_git(&["config", "user.name", "Tester"]);
    run_git(&["config", "user.email", "tester@example.invalid"]);
    fs::write(root.join("base.txt"), "base\n").unwrap();
    run_git(&["add", "base.txt"]);
    run_git(&["commit", "-m", "initial"]);

    let trunk = revision(&f.repo, ChangeId([11; 16]), None, b"trunk");
    let base = revision(&f.repo, ChangeId([12; 16]), Some(&trunk), b"base");
    let top = revision(&f.repo, ChangeId([13; 16]), Some(&base), b"top");
    let unrelated = revision(&f.repo, ChangeId([14; 16]), Some(&trunk), b"unrelated");
    let wc = revision(&f.repo, ChangeId([15; 16]), Some(&top), b"wc");

    let view = View::new(
        wc.clone(),
        vec![
            (b"main".to_vec(), trunk),
            (b"feat/top".to_vec(), top),
            (b"feat/base".to_vec(), base),
            (b"other/side".to_vec(), unrelated),
        ],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        &[wc],
        None,
    )
    .unwrap();

    let git = Git::find(&root).expect("find git");
    let stack = collect_stack_branches(&f.repo, &f.idx, &git, "origin", false).unwrap();
    assert_eq!(stack, vec!["feat/base".to_owned(), "feat/top".to_owned()]);
}

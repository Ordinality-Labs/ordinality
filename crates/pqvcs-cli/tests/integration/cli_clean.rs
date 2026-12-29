//! Integration tests for `ord clean`.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::{Entry, PathState, WcRecord, WcState};
use pqvcs_cli_core::wc::MAX_EXCLUDE_FILE_BYTES;
use pqvcs_cli_test_support::git::{git_ok, init_git_on_branch, ok_ord_in_process};
use pqvcs_cli_test_support::{set_case_insensitive, stderr, stdout, OrdHarness, TestDir};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;

fn init_no_git(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    ord
}

fn set_max_new_file_size(repo_root: &Path, bytes: u64) {
    let cfg = repo_root.join(".ord/config");
    let text = fs::read_to_string(&cfg).expect("read .ord/config");
    let updated = text.replace(
        "max_new_file_size = 1048576",
        &format!("max_new_file_size = {bytes}"),
    );
    assert_ne!(text, updated, "expected max_new_file_size in .ord/config");
    fs::write(&cfg, updated).expect("write .ord/config");
}

#[test]
fn clean_dry_run_default_and_force_respect_filters_and_safety_boundaries() {
    let ord = init_no_git("clean-filters-safety");
    set_max_new_file_size(&ord.work(), 15);

    fs::create_dir_all(ord.work().join("src")).unwrap();
    fs::write(ord.work().join("src/keep.txt"), "keep\n").unwrap();
    fs::write(ord.work().join(".gitignore"), "*.log\nbuild/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Ignored artifacts
    fs::write(ord.work().join("debug.log"), "log\n").unwrap();
    fs::create_dir_all(ord.work().join("build")).unwrap();
    fs::write(ord.work().join("build/out.log"), "build log\n").unwrap();

    // Oversized artifact
    fs::write(ord.work().join("big.bin"), b"0123456789abcdefghij").unwrap();

    // Nested repo (must never be entered or deleted)
    fs::create_dir_all(ord.work().join("nested/.git")).unwrap();
    fs::write(
        ord.work().join("nested/.git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    fs::write(ord.work().join("nested/inner.log"), "nested log\n").unwrap();

    // Default invocation (without --force) previews without deleting anything.
    let preview = ord.run_in_process(["clean"]);
    assert_eq!(preview.status.code(), Some(0), "{}", stderr(&preview));
    let p_out = stdout(&preview);
    assert!(p_out.contains("would remove build/ (ignored)"), "{p_out}");
    assert!(
        p_out.contains("would remove debug.log (ignored)"),
        "{p_out}"
    );
    assert!(
        p_out.contains("would remove big.bin (too_large)"),
        "{p_out}"
    );
    assert!(!p_out.contains("nested/inner.log"), "{p_out}");
    assert!(ord.work().join("debug.log").exists());
    assert!(ord.work().join("build/out.log").exists());
    assert!(ord.work().join("big.bin").exists());

    // JSON dry-run preview
    let preview_json = ord.run_in_process(["clean", "--json"]);
    assert_eq!(
        preview_json.status.code(),
        Some(0),
        "{}",
        stderr(&preview_json)
    );
    let pj = stdout(&preview_json);
    assert!(pj.contains("\"command\":\"clean\""), "{pj}");
    assert!(pj.contains("\"dry_run\":true"), "{pj}");
    assert!(pj.contains("\"removed\":0"), "{pj}");

    // Path-scoped `--force --ignored build` removes only `build/`.
    let clean_build = ord.run_in_process(["clean", "--force", "--ignored", "build"]);
    assert_eq!(
        clean_build.status.code(),
        Some(0),
        "{}",
        stderr(&clean_build)
    );
    assert!(!ord.work().join("build/out.log").exists());
    assert!(!ord.work().join("build").exists());
    assert!(ord.work().join("debug.log").exists());
    assert!(ord.work().join("big.bin").exists());

    // `--force --too-large --json` removes only `big.bin`.
    let clean_large = ord.run_in_process(["clean", "--force", "--too-large", "--json"]);
    assert_eq!(
        clean_large.status.code(),
        Some(0),
        "{}",
        stderr(&clean_large)
    );
    let lj = stdout(&clean_large);
    assert!(lj.contains("\"dry_run\":false"), "{lj}");
    assert!(lj.contains("\"removed\":1"), "{lj}");
    assert!(
        lj.contains(
            "{\"path\":\"big.bin\",\"kind\":\"file\",\"reason\":\"too_large\",\"bytes\":20}"
        ),
        "{lj}"
    );
    assert!(!ord.work().join("big.bin").exists());
    assert!(ord.work().join("debug.log").exists());

    // `--force` removes remaining ignored `debug.log` while preserving tracked files, `.ord/`, and nested repo.
    let clean_rest = ord.run_in_process(["clean", "--force"]);
    assert_eq!(clean_rest.status.code(), Some(0), "{}", stderr(&clean_rest));
    assert!(!ord.work().join("debug.log").exists());
    assert!(ord.work().join("src/keep.txt").exists());
    assert!(ord.work().join(".ord/config").exists());
    assert!(ord.work().join("nested/inner.log").exists());
}

#[test]
fn clean_preserves_wc_state_unmaterialized_and_pending_paths() {
    let ord = init_no_git("clean-wc-state-protected");
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join("protected.log"), "keep me\n").unwrap();
    fs::write(ord.work().join("pending.log"), "keep pending\n").unwrap();
    fs::write(ord.work().join("disposable.log"), "delete me\n").unwrap();

    // Mark `protected.log` as unmaterialized and `pending.log` as pending in `WcState`.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let blob_id = repo
            .store()
            .put(
                &Blob {
                    content: b"placeholder".to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let entry = Entry {
            kind: EntryKind::File,
            target: blob_id.clone(),
        };
        let mut wc = WcState::load(&repo).unwrap();
        wc.records.insert(
            b"protected.log".to_vec(),
            WcRecord {
                state: PathState::Unmaterialized {
                    entry: entry.clone(),
                    reason: b"reserved".to_vec(),
                },
                size: 0,
                mtime_ns: 0,
                fingerprint: None,
            },
        );
        wc.records.insert(
            b"pending.log".to_vec(),
            WcRecord {
                state: PathState::Pending {
                    wanted: Some(entry),
                    disk: blob_id,
                    reason: b"locked".to_vec(),
                },
                size: 0,
                mtime_ns: 0,
                fingerprint: None,
            },
        );
        wc.save(&repo).unwrap();
    }

    let clean = ord.run_in_process(["clean", "--force", "--json"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));
    let cj = stdout(&clean);
    assert!(cj.contains("\"removed\":1"), "{cj}");
    assert!(
        cj.contains("{\"path\":\"disposable.log\",\"kind\":\"file\",\"reason\":\"ignored\""),
        "{cj}"
    );
    assert!(!cj.contains("protected.log"), "{cj}");
    assert!(!cj.contains("pending.log"), "{cj}");

    assert!(!ord.work().join("disposable.log").exists());
    assert!(ord.work().join("protected.log").exists());
    assert!(ord.work().join("pending.log").exists());
}

fn init_colocated(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    let init = ord.run_in_process(["init"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    ord
}

#[test]
fn clean_colocated_preserves_git_tracked_ignored_files_and_supports_dirc_v4() {
    let ord = init_colocated("clean-colocated-git-index");
    fs::write(ord.work().join(".gitignore"), "build/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::create_dir_all(ord.work().join("build")).unwrap();
    fs::write(ord.work().join("build/tracked.bin"), b"tracked-bytes").unwrap();
    fs::write(ord.work().join("build/untracked.o"), b"disposable").unwrap();
    git_ok(&ord, &["add", "-f", "build/tracked.bin"]);

    // `--dry-run` omits `build/` and `build/tracked.bin`, listing only `build/untracked.o`.
    let preview = ord.run_in_process(["clean", "--dry-run", "--json"]);
    assert_eq!(preview.status.code(), Some(0), "{}", stderr(&preview));
    let pj = stdout(&preview);
    assert!(pj.contains("\"dry_run\":true"), "{pj}");
    assert!(pj.contains("build/untracked.o"), "{pj}");
    assert!(!pj.contains("build/tracked.bin"), "{pj}");
    assert!(!pj.contains("\"path\":\"build\""), "{pj}");

    // `--force` keeps `build/tracked.bin` intact and deletes `build/untracked.o`.
    let force = ord.run_in_process(["clean", "--force", "--json"]);
    assert_eq!(force.status.code(), Some(0), "{}", stderr(&force));
    let fj = stdout(&force);
    assert!(fj.contains("\"removed\":1"), "{fj}");
    assert!(fj.contains("build/untracked.o"), "{fj}");
    assert!(!fj.contains("build/tracked.bin"), "{fj}");
    assert_eq!(
        fs::read(ord.work().join("build/tracked.bin")).unwrap(),
        b"tracked-bytes"
    );
    assert!(!ord.work().join("build/untracked.o").exists());

    // DIRC v4 index forces the `git ls-files -z` fallback and must still protect `build/tracked.bin`.
    git_ok(&ord, &["update-index", "--index-version", "4"]);
    fs::write(ord.work().join("build/untracked.o"), b"disposable-v4").unwrap();
    let force_v4 = ord.run_in_process(["clean", "--force", "--json"]);
    assert_eq!(force_v4.status.code(), Some(0), "{}", stderr(&force_v4));
    assert_eq!(
        fs::read(ord.work().join("build/tracked.bin")).unwrap(),
        b"tracked-bytes"
    );
    assert!(!ord.work().join("build/untracked.o").exists());
}

#[test]
fn clean_colocated_honors_name_folding_for_git_index_paths() {
    let ord = init_colocated("clean-colocated-folding");
    set_case_insensitive(&ord, true);
    fs::write(ord.work().join(".gitignore"), "build/\nBuild/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::create_dir_all(ord.work().join("build")).unwrap();
    fs::write(ord.work().join("build/tracked.bin"), b"tracked").unwrap();
    git_ok(&ord, &["add", "-f", "build/tracked.bin"]);

    // On case-sensitive filesystems, also create a case-variant alias to verify NameFolding.
    fs::create_dir_all(ord.work().join("Build")).unwrap();
    fs::write(ord.work().join("Build/Tracked.bin"), b"tracked").unwrap();
    fs::write(ord.work().join("Build/disposable.o"), b"drop").unwrap();

    let clean = ord.run_in_process(["clean", "--force", "--json"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));
    assert!(ord.work().join("build/tracked.bin").exists());
    assert!(ord.work().join("Build/Tracked.bin").exists());
    assert!(!ord.work().join("Build/disposable.o").exists());
}

#[test]
fn clean_colocated_fails_closed_on_unreadable_git_index() {
    let ord = init_colocated("clean-colocated-corrupt-index");
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join("disposable.log"), "keep on error\n").unwrap();
    fs::write(ord.work().join(".git/index"), b"NOT_A_VALID_GIT_INDEX").unwrap();

    let clean = ord.run_in_process(["clean", "--force"]);
    assert_ne!(
        clean.status.code(),
        Some(0),
        "expected clean --force to fail closed on corrupt .git/index"
    );
    assert!(
        ord.work().join("disposable.log").exists(),
        "must not delete files when .git/index cannot be read"
    );
}

#[test]
fn clean_force_refused_in_agent_run_while_dry_run_allowed() {
    let ord = init_no_git("clean-agent-guard");
    fs::write(ord.work().join(".gitignore"), "secret/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::create_dir_all(ord.work().join("secret")).unwrap();
    fs::write(ord.work().join("secret/local.env"), "TOKEN=abc\n").unwrap();

    // `ORD_AGENT_RUN` must block `ord clean --force` with `agent_clean_force`.
    let by_run = ord.run_in_process_with_env(
        &ord.work(),
        ["clean", "--force", "--json"],
        &[(
            "ORD_AGENT_RUN",
            Some(OsStr::new("0123456789abcdef0123456789abcdef")),
        )],
    );
    assert_ne!(by_run.status.code(), Some(0));
    let by_run_err = stderr(&by_run);
    assert!(
        by_run_err.contains("\"kind\":\"agent_clean_force\""),
        "{by_run_err}"
    );
    assert!(ord.work().join("secret/local.env").exists());

    // `ORD_AGENT_KEY` must also block `ord clean --force`.
    let by_key = ord.run_in_process_with_env(
        &ord.work(),
        ["clean", "--force", "--json"],
        &[("ORD_AGENT_KEY", Some(OsStr::new("some-agent-key-value")))],
    );
    assert_ne!(by_key.status.code(), Some(0));
    let by_key_err = stderr(&by_key);
    assert!(
        by_key_err.contains("\"kind\":\"agent_clean_force\""),
        "{by_key_err}"
    );
    assert!(ord.work().join("secret/local.env").exists());

    // `ord clean --dry-run` remains available inside an agent run.
    let dry = ord.run_in_process_with_env(
        &ord.work(),
        ["clean", "--dry-run", "--json"],
        &[(
            "ORD_AGENT_RUN",
            Some(OsStr::new("0123456789abcdef0123456789abcdef")),
        )],
    );
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    assert!(ord.work().join("secret/local.env").exists());
}

#[test]
fn clean_and_file_track_untrack_enforce_shared_git_and_bisect_guards() {
    let ord = init_colocated("clean-track-untrack-guards");
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    fs::write(ord.work().join("keep.txt"), "v1\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "good"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));

    fs::write(ord.work().join("keep.txt"), "v2\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "bad"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));

    fs::write(ord.work().join("debug.log"), "ignored\n").unwrap();
    fs::write(ord.work().join("extra.txt"), "untracked\n").unwrap();

    // 1. Active Git merge must block `ord clean --force`, `ord file track`, and `ord file untrack`.
    let head_sha = git_ok(&ord, &["rev-parse", "HEAD"]);
    fs::write(ord.work().join(".git/MERGE_HEAD"), head_sha).unwrap();

    let clean_merge = ord.run_in_process(["clean", "--force", "--json"]);
    assert_ne!(clean_merge.status.code(), Some(0));
    assert!(
        stderr(&clean_merge).contains("\"kind\":\"git_in_progress\""),
        "{}",
        stderr(&clean_merge)
    );
    assert!(ord.work().join("debug.log").exists());

    let track_merge = ord.run_in_process(["file", "track", "--json", "extra.txt"]);
    assert_ne!(track_merge.status.code(), Some(0));
    assert!(
        stderr(&track_merge).contains("\"kind\":\"git_in_progress\""),
        "{}",
        stderr(&track_merge)
    );

    let untrack_merge = ord.run_in_process(["file", "untrack", "--json", "keep.txt"]);
    assert_ne!(untrack_merge.status.code(), Some(0));
    assert!(
        stderr(&untrack_merge).contains("\"kind\":\"git_in_progress\""),
        "{}",
        stderr(&untrack_merge)
    );

    fs::remove_file(ord.work().join(".git/MERGE_HEAD")).unwrap();
    fs::remove_file(ord.work().join("extra.txt")).unwrap();

    // 2. Active `ord bisect` must block `ord clean --force`, `ord file track`, and `ord file untrack`.
    let bisect = ord.run_in_process(["bisect", "start", "--bad", "@-", "--good", "@--"]);
    assert_eq!(bisect.status.code(), Some(0), "{}", stderr(&bisect));
    fs::write(ord.work().join("extra.txt"), "untracked\n").unwrap();

    let clean_bisect = ord.run_in_process(["clean", "--force", "--json"]);
    assert_ne!(clean_bisect.status.code(), Some(0));
    assert!(
        stderr(&clean_bisect).contains("\"kind\":\"bisect_in_progress\""),
        "{}",
        stderr(&clean_bisect)
    );
    assert!(ord.work().join("debug.log").exists());

    let track_bisect = ord.run_in_process(["file", "track", "--json", "extra.txt"]);
    assert_ne!(track_bisect.status.code(), Some(0));
    assert!(
        stderr(&track_bisect).contains("\"kind\":\"bisect_in_progress\""),
        "{}",
        stderr(&track_bisect)
    );

    let untrack_bisect = ord.run_in_process(["file", "untrack", "--json", "keep.txt"]);
    assert_ne!(untrack_bisect.status.code(), Some(0));
    assert!(
        stderr(&untrack_bisect).contains("\"kind\":\"bisect_in_progress\""),
        "{}",
        stderr(&untrack_bisect)
    );
}

#[test]
fn clean_path_scoped_protects_tracked_files_with_synced_and_missing_wc_state() {
    let ord = init_no_git("clean-scoped-wc-state");
    fs::create_dir_all(ord.work().join("scope")).unwrap();
    fs::create_dir_all(ord.work().join("other")).unwrap();
    fs::write(ord.work().join("scope/tracked.log"), "keep scope\n").unwrap();
    fs::write(ord.work().join("other/tracked.log"), "keep other\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "tracked logs"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));

    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));

    let wc_state_path = ord.work().join(".ord/wc-state");
    assert!(
        wc_state_path.exists(),
        "expected synchronized .ord/wc-state"
    );

    // Synchronized WcState fast path: clean only `scope/`.
    fs::write(ord.work().join("scope/junk.log"), "delete me\n").unwrap();
    fs::write(ord.work().join("other/junk.log"), "out of scope\n").unwrap();
    let clean1 = ord.run_in_process(["clean", "--force", "--ignored", "scope"]);
    assert_eq!(clean1.status.code(), Some(0), "{}", stderr(&clean1));
    assert!(!ord.work().join("scope/junk.log").exists());
    assert!(ord.work().join("scope/tracked.log").exists());
    assert!(ord.work().join("other/junk.log").exists());
    assert!(ord.work().join("other/tracked.log").exists());

    // Missing WcState fallback path (`TreeCache::flatten_entries_scoped`).
    fs::remove_file(&wc_state_path).unwrap();
    let _ = fs::remove_file(ord.work().join(".ord/wc-state.journal"));
    fs::write(ord.work().join("scope/junk.log"), "delete me again\n").unwrap();
    let clean2 = ord.run_in_process(["clean", "--force", "--ignored", "scope"]);
    assert_eq!(clean2.status.code(), Some(0), "{}", stderr(&clean2));
    assert!(!ord.work().join("scope/junk.log").exists());
    assert!(ord.work().join("scope/tracked.log").exists());
    assert!(ord.work().join("other/junk.log").exists());
    assert!(ord.work().join("other/tracked.log").exists());
}

#[test]
fn clean_preserves_sparse_excluded_tracked_paths() {
    let ord = OrdHarness::shared("clean-sparse-excluded");
    init_git_on_branch(&ord, "main");

    fs::create_dir_all(ord.work().join("in")).unwrap();
    fs::create_dir_all(ord.work().join("sparse")).unwrap();
    fs::write(ord.work().join("in/keep.txt"), "keep\n").unwrap();
    fs::write(ord.work().join("sparse/tracked.log"), "sparse tracked\n").unwrap();
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    git_ok(
        &ord,
        &[
            "add",
            "-f",
            "in/keep.txt",
            "sparse/tracked.log",
            ".gitignore",
        ],
    );
    git_ok(&ord, &["commit", "-m", "initial"]);

    git_ok(&ord, &["sparse-checkout", "set", "--cone", "in"]);
    assert!(
        !ord.work().join("sparse/tracked.log").exists(),
        "sparse-checkout should omit sparse/tracked.log from disk"
    );

    ok_ord_in_process(&ord, &["init"]);
    ok_ord_in_process(&ord, &["status"]);

    // Recreate a file at the sparse-excluded tracked path alongside an untracked ignored file.
    fs::create_dir_all(ord.work().join("sparse")).unwrap();
    fs::write(ord.work().join("sparse/tracked.log"), "local copy\n").unwrap();
    fs::write(ord.work().join("sparse/untracked.log"), "junk\n").unwrap();

    ok_ord_in_process(&ord, &["clean", "--force", "--ignored", "sparse"]);
    assert!(
        ord.work().join("sparse/tracked.log").exists(),
        "sparse-excluded tracked path must remain protected"
    );
    assert!(!ord.work().join("sparse/untracked.log").exists());
}

#[test]
fn clean_case_folded_path_scope_protects_tracked_files() {
    let ord = init_no_git("clean-case-folded-scope");
    fs::create_dir_all(ord.work().join("SubDir")).unwrap();
    fs::create_dir_all(ord.work().join("Other")).unwrap();
    fs::write(ord.work().join("SubDir/Tracked.log"), "keep\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "tracked"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));

    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));

    set_case_insensitive(&ord, true);

    // Synchronized WcState with case-folded filter.
    fs::write(ord.work().join("SubDir/junk.log"), "delete\n").unwrap();
    fs::write(ord.work().join("Other/junk.log"), "keep out of scope\n").unwrap();
    let clean1 = ord.run_in_process(["clean", "--force", "--ignored", "subdir"]);
    assert_eq!(clean1.status.code(), Some(0), "{}", stderr(&clean1));
    assert!(!ord.work().join("SubDir/junk.log").exists());
    assert!(ord.work().join("SubDir/Tracked.log").exists());
    assert!(ord.work().join("Other/junk.log").exists());

    // Missing WcState fallback with case-folded filter.
    fs::remove_file(ord.work().join(".ord/wc-state")).unwrap();
    let _ = fs::remove_file(ord.work().join(".ord/wc-state.journal"));
    fs::write(ord.work().join("SubDir/junk.log"), "delete again\n").unwrap();
    let clean2 = ord.run_in_process(["clean", "--force", "--ignored", "SUBDIR"]);
    assert_eq!(clean2.status.code(), Some(0), "{}", stderr(&clean2));
    assert!(!ord.work().join("SubDir/junk.log").exists());
    assert!(ord.work().join("SubDir/Tracked.log").exists());
    assert!(ord.work().join("Other/junk.log").exists());
}

#[test]
fn clean_preserves_nested_git_and_ord_repos_inside_ignored_dirs() {
    let ord = init_no_git("clean-ignored-nested-repos");
    fs::write(ord.work().join(".gitignore"), "ignored_dir/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::create_dir_all(ord.work().join("ignored_dir/deep/sub_git/.git")).unwrap();
    fs::write(
        ord.work().join("ignored_dir/deep/sub_git/.git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    fs::write(
        ord.work().join("ignored_dir/deep/sub_git/keep.txt"),
        "git\n",
    )
    .unwrap();

    fs::create_dir_all(ord.work().join("ignored_dir/deep/sub_ord/.ord")).unwrap();
    fs::write(ord.work().join("ignored_dir/deep/sub_ord/.ord/config"), "").unwrap();
    fs::write(
        ord.work().join("ignored_dir/deep/sub_ord/keep.txt"),
        "ord\n",
    )
    .unwrap();

    fs::create_dir_all(ord.work().join("ignored_dir/clean_sub")).unwrap();
    fs::write(ord.work().join("ignored_dir/clean_sub/junk.tmp"), "junk\n").unwrap();
    fs::write(ord.work().join("ignored_dir/top.tmp"), "junk\n").unwrap();

    let clean = ord.run_in_process(["clean", "--force", "--ignored"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));

    assert!(!ord.work().join("ignored_dir/top.tmp").exists());
    assert!(!ord.work().join("ignored_dir/clean_sub").exists());
    assert!(ord
        .work()
        .join("ignored_dir/deep/sub_git/.git/HEAD")
        .exists());
    assert!(ord
        .work()
        .join("ignored_dir/deep/sub_git/keep.txt")
        .exists());
    assert!(ord
        .work()
        .join("ignored_dir/deep/sub_ord/.ord/config")
        .exists());
    assert!(ord
        .work()
        .join("ignored_dir/deep/sub_ord/keep.txt")
        .exists());
}

#[cfg(unix)]
#[test]
fn clean_does_not_follow_dir_symlinks_inside_ignored_dirs() {
    use std::os::unix::fs::symlink;

    let ord = init_no_git("clean-ignored-dir-symlink");
    fs::write(ord.work().join(".gitignore"), "ignored_dir/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Create an external directory containing a `.git` marker and point a
    // symlink inside `ignored_dir/` to it. `contains_nested_repo` must not
    // traverse the symlink, and cleaning `ignored_dir/` must leave the target
    // directory intact.
    let target = ord.work().join("external_repo");
    fs::create_dir_all(target.join(".git")).unwrap();
    fs::write(target.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(target.join("keep.txt"), "target\n").unwrap();

    fs::create_dir_all(ord.work().join("ignored_dir")).unwrap();
    fs::write(ord.work().join("ignored_dir/file.tmp"), "junk\n").unwrap();
    symlink(&target, ord.work().join("ignored_dir/link_to_repo")).unwrap();

    let clean = ord.run_in_process(["clean", "--force", "--ignored"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));

    assert!(!ord.work().join("ignored_dir").exists());
    assert!(target.join(".git/HEAD").exists());
    assert!(target.join("keep.txt").exists());
}

#[cfg(unix)]
#[test]
fn clean_force_leaves_symlink_targets_untouched_and_removes_ignored_dir_tree() {
    use std::os::unix::fs::symlink;

    let ord = init_no_git("clean-symlink-safety");
    let external = TestDir::new("clean-symlink-external");
    let external_file = external.path().join("secret.txt");
    fs::write(&external_file, "do-not-delete\n").unwrap();

    fs::write(ord.work().join(".gitignore"), "build/\n*.link\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Ignored directory tree containing a symlink to an external directory.
    let build_dir = ord.work().join("build");
    fs::create_dir_all(&build_dir).unwrap();
    fs::write(build_dir.join("local.txt"), "artifact\n").unwrap();
    symlink(external.path(), build_dir.join("ext_dir_link")).unwrap();

    // Top-level ignored symlinks pointing to external directory and file.
    let top_dir_link = ord.work().join("top_dir.link");
    let top_file_link = ord.work().join("top_file.link");
    symlink(external.path(), &top_dir_link).unwrap();
    symlink(&external_file, &top_file_link).unwrap();

    let clean = ord.run_in_process(["clean", "--force"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));

    assert!(fs::symlink_metadata(&build_dir).is_err());
    assert!(fs::symlink_metadata(&top_dir_link).is_err());
    assert!(fs::symlink_metadata(&top_file_link).is_err());
    assert_eq!(
        fs::read_to_string(&external_file).unwrap(),
        "do-not-delete\n",
        "ord clean --force must never follow symlinks into external targets"
    );
}

#[cfg(windows)]
#[test]
fn clean_force_skips_windows_junction_and_removes_ignored_dir_with_nested_junction() {
    use std::process::Command;

    let ord = init_no_git("clean-windows-junction-safety");
    let external = TestDir::new("clean-junction-external");
    let external_file = external.path().join("secret.txt");
    fs::write(&external_file, "do-not-delete\n").unwrap();

    fs::write(ord.work().join(".gitignore"), "build/\ntop_junction\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    let make_junction = |link: &Path, target: &Path| -> bool {
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .is_ok_and(|out| out.status.success())
    };

    let top_junction = ord.work().join("top_junction");
    if !make_junction(&top_junction, external.path()) {
        return;
    }

    let build_dir = ord.work().join("build");
    fs::create_dir_all(&build_dir).unwrap();
    fs::write(build_dir.join("local.txt"), "artifact\n").unwrap();
    let nested_junction = build_dir.join("nested_junction");
    if !make_junction(&nested_junction, external.path()) {
        let _ = fs::remove_dir(&top_junction);
        return;
    }

    let clean = ord.run_in_process(["clean", "--force"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));

    assert!(
        fs::symlink_metadata(&build_dir).is_err(),
        "ignored directory tree containing nested junction must be removed"
    );
    assert!(
        fs::symlink_metadata(&top_junction).is_ok(),
        "top-level Windows junction must be skipped as ReparsePoint rather than failing fs::remove_file"
    );
    assert_eq!(
        fs::read_to_string(&external_file).unwrap(),
        "do-not-delete\n",
        "ord clean --force must never delete files through Windows junctions"
    );
    let _ = fs::remove_dir(&top_junction);
}

#[test]
fn clean_force_handles_oversized_and_non_regular_per_directory_gitignore() {
    let ord = init_no_git("clean-oversized-gitignore");
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join("root_drop.log"), "drop\n").unwrap();

    // Directory with an oversized `.gitignore` (> MAX_EXCLUDE_FILE_BYTES) must
    // fail closed by being skipped rather than exhausting memory or dropping
    // potential negation rules.
    let oversized_dir = ord.work().join("oversized");
    fs::create_dir_all(&oversized_dir).unwrap();
    fs::File::create(oversized_dir.join(".gitignore"))
        .unwrap()
        .set_len(MAX_EXCLUDE_FILE_BYTES.saturating_add(1))
        .unwrap();
    fs::write(oversized_dir.join("keep.log"), "keep\n").unwrap();

    // Sibling directory remains unaffected and is still cleaned.
    let normal_dir = ord.work().join("normal");
    fs::create_dir_all(&normal_dir).unwrap();
    fs::write(normal_dir.join("drop.log"), "drop\n").unwrap();

    // Non-regular `.gitignore` (e.g., symlink on Unix) is ignored without
    // blocking or failing closed, so parent rules still apply.
    #[cfg(unix)]
    let symlink_gi_dir = {
        use std::os::unix::fs::symlink;
        let dir = ord.work().join("symlink_gi");
        fs::create_dir_all(&dir).unwrap();
        let target = ord.work().join("outside_gi_rules.txt");
        fs::write(&target, "!drop.log\n").unwrap();
        symlink(&target, dir.join(".gitignore")).unwrap();
        fs::write(dir.join("drop.log"), "drop\n").unwrap();
        dir
    };

    let clean = ord.run_in_process(["clean", "--force"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));

    assert!(!ord.work().join("root_drop.log").exists());
    assert!(!normal_dir.join("drop.log").exists());
    assert!(
        oversized_dir.join("keep.log").exists(),
        "directory with oversized .gitignore must be skipped (fail closed)"
    );
    #[cfg(unix)]
    assert!(
        !symlink_gi_dir.join("drop.log").exists(),
        "non-regular symlink .gitignore must be ignored"
    );
}

#[test]
fn clean_force_imports_colocated_git_committed_ignored_and_oversized_files() {
    let ord = init_colocated("clean-colocated-commit-sync");
    set_max_new_file_size(&ord.work(), 15);
    fs::write(ord.work().join(".gitignore"), "*.log\nbuild/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Commit a force-added ignored file and an oversized file directly in Git.
    fs::create_dir_all(ord.work().join("build")).unwrap();
    fs::write(ord.work().join("build/committed.log"), "tracked-log\n").unwrap();
    fs::write(
        ord.work().join("committed_big.bin"),
        b"0123456789abcdefghij",
    )
    .unwrap();
    git_ok(
        &ord,
        &["add", "-f", "build/committed.log", "committed_big.bin"],
    );
    git_ok(&ord, &["commit", "-m", "commit ignored and oversized"]);

    // Add truly untracked ignored and oversized artifacts.
    fs::write(ord.work().join("build/disposable.log"), "junk\n").unwrap();
    fs::write(
        ord.work().join("untracked_big.bin"),
        b"abcdefghij0123456789",
    )
    .unwrap();

    let clean = ord.run_in_process(["clean", "--force", "--json"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));
    let cj = stdout(&clean);
    assert!(cj.contains("\"removed\":2"), "{cj}");
    assert!(cj.contains("build/disposable.log"), "{cj}");
    assert!(cj.contains("untracked_big.bin"), "{cj}");

    assert_eq!(
        fs::read_to_string(ord.work().join("build/committed.log")).unwrap(),
        "tracked-log\n"
    );
    assert_eq!(
        fs::read(ord.work().join("committed_big.bin")).unwrap(),
        b"0123456789abcdefghij"
    );
    assert!(!ord.work().join("build/disposable.log").exists());
    assert!(!ord.work().join("untracked_big.bin").exists());

    // Verify `prepare_before_snapshot` imported the colocated Git commit into `.ord`.
    let log = ord.run_in_process(["log"]);
    assert_eq!(log.status.code(), Some(0), "{}", stderr(&log));
    assert!(
        stdout(&log).contains("commit ignored and oversized"),
        "{}",
        stdout(&log)
    );
}

#[test]
fn clean_dry_run_emits_preflight_warnings_without_mutating_ord() {
    let ord = init_colocated("clean-dry-run-preflight");
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Create colocated Git ref drift without running any Ordinality command.
    fs::write(ord.work().join("git_only.txt"), "drift\n").unwrap();
    git_ok(&ord, &["add", "git_only.txt"]);
    git_ok(&ord, &["commit", "-m", "git drift"]);
    fs::write(ord.work().join("temp.log"), "ignored\n").unwrap();

    let oplog_path = ord.work().join(".ord/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Human dry-run emits preflight warning on stderr and stays read-only.
    let dry = ord.run_in_process(["clean", "--dry-run"]);
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    let err = stderr(&dry);
    assert!(
        err.contains("colocated Git refs have changed since the last sync; real 'clean' will import them before snapshotting"),
        "{err}"
    );
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
    assert!(ord.work().join("temp.log").exists());

    // JSON dry-run suppresses human preflight warnings and stays read-only.
    let dry_json = ord.run_in_process(["clean", "--dry-run", "--json"]);
    assert_eq!(dry_json.status.code(), Some(0), "{}", stderr(&dry_json));
    assert!(
        !stderr(&dry_json).contains("colocated Git refs have changed"),
        "{}",
        stderr(&dry_json)
    );
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn clean_dry_run_and_force_refuse_active_git_rebase_and_bisect() {
    let ord = init_colocated("clean-rebase-bisect-dry-run");
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    fs::write(ord.work().join("keep.txt"), "v1\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "good"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));

    fs::write(ord.work().join("keep.txt"), "v2\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "bad"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));
    fs::write(ord.work().join("debug.log"), "ignored\n").unwrap();

    // Active Git rebase blocks both dry-run and `--force`.
    let rebase_dir = ord.work().join(".git/rebase-merge");
    fs::create_dir_all(&rebase_dir).unwrap();
    for args in [
        &["clean", "--json"][..],
        &["clean", "--force", "--json"][..],
    ] {
        let out = ord.run_in_process(args.iter().copied());
        assert_ne!(out.status.code(), Some(0), "{args:?}");
        assert!(
            stderr(&out).contains("\"kind\":\"git_in_progress\""),
            "{args:?}: {}",
            stderr(&out)
        );
        assert!(ord.work().join("debug.log").exists());
    }
    fs::remove_dir_all(&rebase_dir).unwrap();

    // Active `ord bisect` blocks both dry-run and `--force`.
    let bisect = ord.run_in_process(["bisect", "start", "--bad", "@-", "--good", "@--"]);
    assert_eq!(bisect.status.code(), Some(0), "{}", stderr(&bisect));
    for args in [
        &["clean", "--json"][..],
        &["clean", "--force", "--json"][..],
    ] {
        let out = ord.run_in_process(args.iter().copied());
        assert_ne!(out.status.code(), Some(0), "{args:?}");
        assert!(
            stderr(&out).contains("\"kind\":\"bisect_in_progress\""),
            "{args:?}: {}",
            stderr(&out)
        );
        assert!(ord.work().join("debug.log").exists());
    }
}

#[test]
fn clean_preserves_nested_hfs_and_windows_repository_aliases() {
    let ord = init_no_git("clean-alias-nested-repos");
    fs::write(
        ord.work().join(".gitignore"),
        "ignored_dir/\nGIT~1/\n.\u{200c}git/\n",
    )
    .unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    let nested_cases: &[(&str, &str)] = &[
        ("ignored_dir/hfs_git", ".\u{200c}git"),
        ("ignored_dir/hfs_ord", ".\u{200c}ord"),
        ("ignored_dir/win_short", "GIT~1"),
        #[cfg(unix)]
        ("ignored_dir/win_dot", ".git."),
    ];
    for (parent, marker) in nested_cases {
        let marker_dir = ord.work().join(parent).join(marker);
        fs::create_dir_all(&marker_dir).unwrap();
        fs::write(marker_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(ord.work().join(parent).join("keep.txt"), "keep\n").unwrap();
    }

    // Direct top-level alias entries matching `.gitignore`.
    fs::create_dir_all(ord.work().join("GIT~1")).unwrap();
    fs::write(ord.work().join("GIT~1/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(ord.work().join(".\u{200c}git")).unwrap();
    fs::write(
        ord.work().join(".\u{200c}git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();

    // Disposable sibling entries inside `ignored_dir/`.
    fs::create_dir_all(ord.work().join("ignored_dir/clean_sub")).unwrap();
    fs::write(ord.work().join("ignored_dir/clean_sub/junk.tmp"), "junk\n").unwrap();
    fs::write(ord.work().join("ignored_dir/top.tmp"), "junk\n").unwrap();

    let clean = ord.run_in_process(["clean", "--force", "--ignored"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));

    assert!(!ord.work().join("ignored_dir/top.tmp").exists());
    assert!(!ord.work().join("ignored_dir/clean_sub").exists());
    for (parent, marker) in nested_cases {
        assert!(
            ord.work().join(parent).join(marker).join("HEAD").exists(),
            "expected {parent}/{marker}/HEAD to be preserved"
        );
        assert!(
            ord.work().join(parent).join("keep.txt").exists(),
            "expected {parent}/keep.txt to be preserved"
        );
    }
    assert!(ord.work().join("GIT~1/HEAD").exists());
    assert!(ord.work().join(".\u{200c}git/HEAD").exists());
}

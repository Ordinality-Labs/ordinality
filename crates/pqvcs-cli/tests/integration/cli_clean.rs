//! Integration tests for `ord clean`.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::{Entry, PathState, WcRecord, WcState};
use pqvcs_cli::wc::MAX_EXCLUDE_FILE_BYTES;
use pqvcs_cli_test_support::{set_case_insensitive, stderr, stdout, OrdHarness};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;

fn init_no_git(name: &str) -> OrdHarness {
    let ord = OrdHarness::new(name);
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
    let ord = OrdHarness::new(name);
    let init = ord.run_in_process(["init"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    ord
}

fn run_git(work: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(work)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 git stdout")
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
    run_git(&ord.work(), &["add", "-f", "build/tracked.bin"]);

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
    run_git(&ord.work(), &["update-index", "--index-version", "4"]);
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
    run_git(&ord.work(), &["add", "-f", "build/tracked.bin"]);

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
    let head_sha = run_git(&ord.work(), &["rev-parse", "HEAD"]);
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
fn clean_rejects_oversized_gitignore_without_unbounded_read() {
    let ord = init_no_git("clean-oversized-gitignore");
    let gi = ord.work().join(".gitignore");
    let file = fs::File::create(&gi).unwrap();
    file.set_len(MAX_EXCLUDE_FILE_BYTES + 1).unwrap();
    drop(file);

    fs::write(ord.work().join("debug.log"), "keep\n").unwrap();

    let clean = ord.run_in_process(["clean", "--force"]);
    assert_ne!(clean.status.code(), Some(0));
    let err = stderr(&clean);
    assert!(err.contains("exceeds maximum size"), "{err}");
    assert!(ord.work().join("debug.log").exists());
}

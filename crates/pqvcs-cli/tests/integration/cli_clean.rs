//! Integration tests for `ord clean`.

use std::fs;
use std::path::Path;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::{Entry, PathState, WcRecord, WcState};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};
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

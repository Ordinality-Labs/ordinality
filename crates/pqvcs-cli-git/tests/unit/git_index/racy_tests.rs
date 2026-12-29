//! Regression tests for racy-git smudging, `TempIndex` mtime restoration,
//! byte-only `IndexSnapshot` CAS equality, and missing-mtime fallback.

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{
    commit_file, find_git, git_ok, head_id, init_scratch, logging_git, output_text, reset_with,
    status_porcelain, test_config, ResetPlan, Scratch,
};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
use pqvcs_cli_git::git::index::{snapshot_index, ResetOutcome, ResetTarget};

fn ls_files_debug_path(scratch: &Scratch, path: &str) -> String {
    output_text(&git_ok(scratch, &["ls-files", "--debug", "--", path]))
}

fn set_mtime(path: &Path, time: SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

#[test]
fn reset_smudges_racy_same_second_same_size_edit_without_git_refresh() {
    let Some(scratch) = init_scratch("reset-racy-smudge") else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let first = head_id(&scratch);
    commit_file(&scratch, "a.txt", "hello");
    let second = head_id(&scratch);
    let log = scratch.root.join("racy-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let file = scratch.work.join("a.txt");

    // Retry once if the wall clock ticks across a whole-second boundary between
    // touching `a.txt` and running `reset_with`.
    let mut smudged = false;
    for _ in 0..2 {
        git_ok(
            &scratch,
            &["read-tree", "--reset", &hex::encode(first.bytes())],
        );
        let _ = fs::remove_file(&log);
        fs::write(&file, "hello").unwrap();
        let file_sec = fs::metadata(&file)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expected = snapshot_index(&scratch.git_dir()).unwrap();
        assert_eq!(
            reset_with(
                &git,
                &test_config(false),
                &ResetTarget::Commit(second.clone()),
                &expected,
                ResetPlan::Fresh,
                None,
            )
            .unwrap(),
            ResetOutcome::Updated
        );
        let spawns = fs::read_to_string(&log).unwrap_or_default();
        assert!(
            !spawns.contains("update-index"),
            "in-process refresh must not spawn git update-index: {spawns}"
        );
        let index_sec = fs::metadata(scratch.git_dir().join("index"))
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if file_sec == index_sec {
            smudged = true;
            break;
        }
    }
    assert!(
        smudged,
        "could not align file and index mtime in same second"
    );

    let debug = ls_files_debug_path(&scratch, "a.txt");
    assert!(
        debug.contains("size: 0\t"),
        "racy entry must be smudged to size: 0: {debug}"
    );
    let mtime = fs::metadata(&file).unwrap().modified().unwrap();
    fs::write(&file, "world").unwrap();
    set_mtime(&file, mtime);
    assert!(
        status_porcelain(&scratch).contains("M a.txt"),
        "git status must detect same-second same-size edit"
    );
    let diff = output_text(&git_ok(&scratch, &["diff"]));
    assert!(
        diff.contains("-hello") && diff.contains("+world"),
        "git diff must report same-second same-size edit: {diff}"
    );
}

#[test]
fn reset_restores_prior_index_mtime_for_read_tree_and_falls_back_when_missing() {
    let Some(scratch) = init_scratch("reset-temp-mtime") else {
        return;
    };
    commit_file(&scratch, "a.txt", "hello");
    let head = head_id(&scratch);
    let log = scratch.root.join("mtime-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };

    // Disable `core.trustctime` so this test isolates mtime-based racy-git
    // detection: if the wall clock ticks across a whole-second boundary between
    // `update-index --refresh` and the second `fs::write`, a changed `ctime`
    // would already mark the entry stat-dirty and cause `git read-tree --reset`
    // to skip smudging `size` to `0`.
    git_ok(&scratch, &["config", "core.trustctime", "false"]);

    // Set up an unsmudged entry (`size: 5`) whose mtime equals `.git/index`'s mtime,
    // then overwrite the file with same-length content at that same mtime.
    let file = scratch.work.join("a.txt");
    let past = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
    fs::write(&file, "hello").unwrap();
    set_mtime(&file, past);
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    assert!(ls_files_debug_path(&scratch, "a.txt").contains("size: 5\t"));

    let before_touch = snapshot_index(&scratch.git_dir()).unwrap();
    set_mtime(&scratch.git_dir().join("index"), past);
    fs::write(&file, "world").unwrap();
    set_mtime(&file, past);
    let mut expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        before_touch, expected,
        "CAS equality must compare only index bytes, not mtime"
    );

    // Restoring `past` onto TempIndex lets `git read-tree --reset` detect the
    // racy entry, compare content, and smudge `size: 0`.
    let _ = fs::remove_file(&log);
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(head.clone()),
            &expected,
            ResetPlan::Fresh,
            None,
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    let debug = ls_files_debug_path(&scratch, "a.txt");
    assert!(
        debug.contains("size: 0\t"),
        "restored temp mtime must let git read-tree smudge racy entry: {debug}"
    );
    assert!(
        status_porcelain(&scratch).contains("M a.txt"),
        "git status must report the same-second same-size edit"
    );

    // When prior index mtime is unavailable, reset_with falls back safely to
    // `git update-index -q --refresh`.
    let _ = fs::remove_file(&log);
    expected = snapshot_index(&scratch.git_dir()).unwrap();
    expected.mtime = None;
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(head),
            &expected,
            ResetPlan::Fresh,
            None,
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.contains("update-index -q --refresh"),
        "missing index mtime must fall back to git update-index -q --refresh: {spawns}"
    );
}

#[test]
fn lock_cas_skips_read_for_older_unchanged_index_and_detects_concurrent_and_racy_edits() {
    #[cfg(debug_assertions)]
    use pqvcs_cli_git::git::index::take_lock_index_read_count;
    use std::io::Write;

    let Some(scratch) = init_scratch("lock-cas-meta") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    commit_file(&scratch, "a.txt", "one\n");
    let first = head_id(&scratch);
    commit_file(&scratch, "a.txt", "two\n");
    let second = head_id(&scratch);
    let index_path = scratch.git_dir().join("index");

    // 1. On Unix and Windows, an unchanged index whose timestamps are strictly older
    //    than capture_time (past the platform racy-timestamp margin) skips the full
    //    disk read under `.git/index.lock`.
    #[cfg(any(unix, windows))]
    {
        #[cfg(unix)]
        let wait_until = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&index_path).unwrap();
            UNIX_EPOCH
                + Duration::from_secs(u64::try_from(meta.ctime().max(meta.mtime())).unwrap() + 1)
        };
        #[cfg(windows)]
        let wait_until = {
            let mtime = fs::metadata(&index_path).unwrap().modified().unwrap();
            let subsec = mtime
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|dur| dur.subsec_nanos() != 0);
            let margin = if subsec {
                Duration::from_millis(60)
            } else {
                Duration::from_secs(2) + Duration::from_millis(50)
            };
            mtime + margin
        };
        while SystemTime::now() < wait_until {
            std::thread::sleep(Duration::from_millis(20));
        }
        let expected = snapshot_index(&scratch.git_dir()).unwrap();
        #[cfg(debug_assertions)]
        let _ = take_lock_index_read_count();
        assert_eq!(
            reset_with(
                &git,
                &test_config(false),
                &ResetTarget::Commit(second.clone()),
                &expected,
                ResetPlan::Fresh,
                None,
            )
            .unwrap(),
            ResetOutcome::Updated
        );
        #[cfg(debug_assertions)]
        assert_eq!(
            take_lock_index_read_count(),
            0,
            "unchanged strictly-older index must skip full disk read under lock"
        );
    }

    // 2. Concurrent size-changing edit short-circuits with Changed and 0 full disk reads.
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    fs::write(scratch.work.join("extra.txt"), "extra\n").unwrap();
    git_ok(&scratch, &["add", "extra.txt"]);
    #[cfg(debug_assertions)]
    let _ = take_lock_index_read_count();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(first.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert!(
        matches!(outcome, ResetOutcome::Changed(_)),
        "concurrent size-changing index edit must report Changed, got {outcome:?}"
    );
    #[cfg(debug_assertions)]
    assert_eq!(
        take_lock_index_read_count(),
        0,
        "size mismatch must short-circuit without reading .git/index"
    );

    // 3. Racy same-second same-size in-place edit must fall back to full byte comparison
    //    and report ResetOutcome::Changed.
    let mut tested_racy = false;
    for _ in 0..3 {
        git_ok(
            &scratch,
            &["read-tree", "--reset", &hex::encode(first.bytes())],
        );
        let original = fs::read(&index_path).unwrap();
        #[cfg(windows)]
        let before = {
            let now = SystemTime::now();
            set_mtime(&index_path, now);
            now
        };
        let before_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expected = snapshot_index(&scratch.git_dir()).unwrap();
        let after_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if before_sec != after_sec {
            continue;
        }
        #[cfg(windows)]
        if SystemTime::now()
            .duration_since(before)
            .unwrap_or(Duration::MAX)
            >= Duration::from_millis(40)
        {
            continue;
        }
        // Mutate a byte in-place (preserving inode and file length) in the same second.
        let mut modified = original.clone();
        modified[16] ^= 0xFF;
        let orig_mtime = fs::metadata(&index_path).unwrap().modified().unwrap();
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&index_path)
            .unwrap();
        file.write_all(&modified).unwrap();
        let _ = file.set_modified(orig_mtime);
        drop(file);

        #[cfg(debug_assertions)]
        let _ = take_lock_index_read_count();
        let outcome = reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second.clone()),
            &expected,
            ResetPlan::Fresh,
            None,
        )
        .unwrap();
        assert!(
            matches!(outcome, ResetOutcome::Changed(_)),
            "racy same-second same-size in-place edit must be caught by CAS, got {outcome:?}"
        );
        #[cfg(debug_assertions)]
        assert_eq!(
            take_lock_index_read_count(),
            1,
            "racy same-second index must fall back to full disk read under lock"
        );
        // Restore valid index.
        fs::write(&index_path, &original).unwrap();
        tested_racy = true;
        break;
    }
    assert!(
        tested_racy,
        "could not align racy same-second edit within 3 tries"
    );
}

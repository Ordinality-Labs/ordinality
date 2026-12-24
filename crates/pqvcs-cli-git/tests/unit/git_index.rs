use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{GitConfig, RefStorage};
use pqvcs_cli_git::git::index::*;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use std::fs;
use std::path::PathBuf;

// Tests for the Git index update: in-progress detection, the rescue
// capture, the reset, skip-worktree marking and lock contention.
//
// Capture and marking tests inject short retry schedules. Reset tests
// exercise a single attempt; the Bridge retries the whole reset cycle.

use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_cli_git::git::config::{AutoCrlf, Eol};

struct Scratch {
    root: PathBuf,
    home: PathBuf,
    work: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("sor-index-{name}-{}-{stamp}", std::process::id()));
        let home = root.join("home");
        let work = root.join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();
        Scratch { root, home, work }
    }

    fn git_dir(&self) -> PathBuf {
        self.work.join(".git")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn isolate(command: &mut Command, scratch: &Scratch) {
    command
        .env("HOME", &scratch.home)
        .env("USERPROFILE", &scratch.home)
        .env("XDG_CONFIG_HOME", scratch.home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Sor Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Sor Test Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_TEMPLATE_DIR",
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
    ] {
        command.env_remove(variable);
    }
}

fn run_git(scratch: &Scratch, args: &[&str]) -> Output {
    let mut command = Command::new("git");
    command.current_dir(&scratch.work).args(args);
    isolate(&mut command, scratch);
    command.output().unwrap()
}

fn git_ok(scratch: &Scratch, args: &[&str]) -> Output {
    let out = run_git(scratch, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out
}

fn init_scratch(name: &str) -> Option<Scratch> {
    let scratch = Scratch::new(name);
    let init = run_git(&scratch, &["init", "--quiet", "--template=", "-b", "main"]);
    if !init.status.success() {
        eprintln!("skipping Git-dependent index test: {init:?}");
        return None;
    }
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    Some(scratch)
}

fn find_git(scratch: &Scratch) -> Option<Git> {
    match Git::find(&scratch.work) {
        Ok(git) => Some(git),
        Err(unavailable) => {
            eprintln!("skipping Git-dependent index test: {}", unavailable.0);
            None
        }
    }
}

fn test_config(sparse_checkout: bool) -> GitConfig {
    GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: None,
        attributes_file: None,
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout,
        worktree: None,
        bare: false,
        filters: std::collections::BTreeMap::new(),
    }
}

fn output_text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .trim()
        .to_owned()
}

fn id_from_hex(text: &str) -> GitId {
    let bytes = hex::decode(text).unwrap();
    let format = match bytes.len() {
        20 => ObjectFormat::Sha1,
        32 => ObjectFormat::Sha256,
        other => panic!("unexpected hex length {other}"),
    };
    GitId::new(format, &bytes).unwrap()
}

fn head_id(scratch: &Scratch) -> GitId {
    id_from_hex(&output_text(&git_ok(scratch, &["rev-parse", "HEAD"])))
}

fn commit_file(scratch: &Scratch, path: &str, content: &str) {
    fs::write(scratch.work.join(path), content).unwrap();
    git_ok(scratch, &["add", path]);
    git_ok(scratch, &["commit", "--quiet", "-m", path]);
}

fn write_tree(scratch: &Scratch) -> GitId {
    id_from_hex(&output_text(&git_ok(scratch, &["write-tree"])))
}

fn ls_files_t(scratch: &Scratch) -> String {
    output_text(&git_ok(scratch, &["ls-files", "-t"]))
}

#[test]
fn in_progress_reports_each_marker() {
    let scratch = Scratch::new("markers");
    let git_dir = scratch.work.join("gitdir");
    fs::create_dir_all(&git_dir).unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), None);

    for (name, is_dir, operation) in [
        ("rebase-merge", true, "rebase"),
        ("rebase-apply", true, "rebase"),
        ("MERGE_HEAD", false, "merge"),
        ("CHERRY_PICK_HEAD", false, "cherry-pick"),
        ("REVERT_HEAD", false, "revert"),
        ("BISECT_LOG", false, "bisect"),
        ("sequencer", true, "sequencer"),
    ] {
        let path = git_dir.join(name);
        if is_dir {
            fs::create_dir(&path).unwrap();
        } else {
            fs::write(&path, b"0123456789012345678901234567890123456789\n").unwrap();
        }
        assert_eq!(
            in_progress(&git_dir).unwrap(),
            Some(operation),
            "marker {name}"
        );
        if is_dir {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(in_progress(&git_dir).unwrap(), None, "cleared {name}");
    }

    // A file where a directory is expected is not an operation.
    fs::write(git_dir.join("rebase-merge"), b"x").unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), None);
    fs::remove_file(git_dir.join("rebase-merge")).unwrap();

    // A rebase that stopped at a merge conflict leaves both rebase-merge/
    // and MERGE_HEAD; the operation is the rebase.
    fs::create_dir(git_dir.join("rebase-merge")).unwrap();
    fs::write(git_dir.join("MERGE_HEAD"), b"x").unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), Some("rebase"));
}

#[test]
fn reset_goes_pending_instead_of_waiting_for_the_index_lock() {
    let Some(scratch) = init_scratch("reset-no-wait") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "a.txt", "two\n");
    let target = ResetTarget::Commit(head_id(&scratch));
    let previous = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    git_ok(&scratch, &["read-tree", &previous]);
    let before = ls_files_t(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();

    let outcome = reset_to_head(&git, &test_config(false), &target, &expected, None).unwrap();
    fs::remove_file(&lock).unwrap();

    assert_eq!(
        outcome,
        ResetOutcome::Pending(PendingReset {
            target,
            sparse: Vec::new(),
        })
    );
    assert_eq!(
        snapshot_index(&scratch.git_dir()).unwrap(),
        expected,
        "the index bytes must be untouched"
    );
    assert_eq!(ls_files_t(&scratch), before, "the index must be untouched");
}

#[test]
fn reset_reports_changed_without_overwriting_newly_staged_content() {
    let Some(scratch) = init_scratch("reset-changed") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "a.txt", "two\n");
    let head = head_id(&scratch);
    let previous = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    git_ok(&scratch, &["read-tree", &previous]);

    let captured = snapshot_index(&scratch.git_dir()).unwrap();
    fs::write(scratch.work.join("staged.txt"), "brand new hunk\n").unwrap();
    git_ok(&scratch, &["add", "staged.txt"]);
    let staged_tree = write_tree(&scratch);

    let outcome = reset_to_head(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head),
        &captured,
        None,
    )
    .unwrap();
    assert!(matches!(outcome, ResetOutcome::Changed(_)), "{outcome:?}");
    assert_eq!(
        write_tree(&scratch),
        staged_tree,
        "newly staged content must remain untouched"
    );
}

/// Removes Windows' verbatim canonical-path prefix for batch files.
#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

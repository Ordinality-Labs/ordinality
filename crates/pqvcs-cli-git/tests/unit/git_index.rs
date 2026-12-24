use pqvcs_cli_git::git::index::in_progress;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct Scratch {
    root: PathBuf,
    work: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("ord-index-{name}-{}-{stamp}", std::process::id()));
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        Scratch { root, work }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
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

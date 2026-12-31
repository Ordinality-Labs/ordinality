//! Working-tree porcelain and in-process `.git/index` verification helpers for
//! `prop_git_export`.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use pqvcs_cli::git::index::dirc::{compute_staged_tree, parse_dirc};
use pqvcs_cli_test_support::git::git_ok;
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType};

use super::{clean, git_hex, GitEntries, Verified, FORMAT, STORY};

fn working_files(root: &Path, prefix: &str, files: &mut BTreeMap<String, GitId>) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        if prefix.is_empty() && matches!(name, ".git" | ".ord") {
            continue;
        }
        let path = format!("{prefix}{name}");
        if entry.file_type().unwrap().is_dir() {
            working_files(&entry.path(), &format!("{path}/"), files);
        } else {
            let id = clean(&path, &fs::read(entry.path()).unwrap());
            files.insert(path, id);
        }
    }
}

fn status_porcelain(ord: &OrdHarness) -> Vec<u8> {
    git_ok(
        ord,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
    )
}

/// Git can report a changed raw size without rehashing, even on `--refresh`.
/// Invalidate just the stat data of the verified, ordinary stage-zero entry.
fn refresh_story_stat(ord: &OrdHarness, mode: u32, blob: &GitId) {
    let id = git_hex(blob);
    let entry = git_ok(ord, &["ls-files", "-v", "--stage", "--", STORY]);
    assert_eq!(
        std::str::from_utf8(&entry).unwrap().trim_end(),
        format!("H {mode:06o} {id} 0\t{STORY}"),
        "story index entry disagrees with HEAD",
    );
    git_ok(
        ord,
        &[
            "update-index",
            "--cacheinfo",
            &format!("{mode:06o},{id},{STORY}"),
        ],
    );
    git_ok(ord, &["update-index", "-q", "--refresh"]);
}

/// Verifies full Git porcelain status against the expected `HEAD` tree and
/// working tree bytes by running `git status --porcelain=v1 -z`.
pub(super) fn check_status(ord: &OrdHarness, parent: Option<&Verified>) {
    let empty = GitEntries::new();
    let tracked = parent.map_or(&empty, |commit| &commit.leaves);
    let mut working = BTreeMap::new();
    working_files(&ord.work(), "", &mut working);
    let clean_story = tracked
        .get(STORY)
        .filter(|(_, blob)| working.get(STORY) == Some(blob));
    let mut expected = Vec::new();
    for (path, (_, blob)) in tracked {
        match working.remove(path) {
            None => expected.push(format!(" D {path}")),
            Some(id) if id != *blob => expected.push(format!(" M {path}")),
            Some(_) => {}
        }
    }
    for path in working.keys() {
        if !path.ends_with(".ignored") && !path.ends_with(".local") {
            expected.push(format!("?? {path}"));
        }
    }
    let mut output = status_porcelain(ord);
    let modified_story = format!(" M {STORY}");
    if let Some((mode, blob)) = clean_story.filter(|_| {
        output
            .split(|byte| *byte == 0)
            .any(|row| row == modified_story.as_bytes())
    }) {
        refresh_story_stat(ord, *mode, blob);
        output = status_porcelain(ord);
    }
    expected.sort_unstable();
    let mut actual: Vec<_> = std::str::from_utf8(&output)
        .unwrap()
        .split_terminator('\0')
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual,
        expected.iter().map(String::as_str).collect::<Vec<_>>(),
        "Git porcelain disagrees with the working bytes",
    );
}

/// Verifies `.git/index` in process for intermediate checkpoints without
/// spawning `git status`, falling back to [`check_status`] if `.git/index`
/// is missing when `parent` is `Some` or uses an unsupported index format.
pub(super) fn check_index_in_process(ord: &OrdHarness, parent: Option<&Verified>) {
    let index_path = ord.work().join(".git/index");
    let bytes = match fs::read(&index_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            if parent.is_none() {
                return;
            }
            check_status(ord, parent);
            return;
        }
        Err(error) => panic!("read {}: {error}", index_path.display()),
    };
    let Some(parsed) = parse_dirc(FORMAT, &bytes) else {
        check_status(ord, parent);
        return;
    };
    let staged_tree = compute_staged_tree(&parsed)
        .expect("Git index must have no non-zero stages or intent-to-add entries");
    let expected_root = parent.map_or_else(
        || git_object_id(FORMAT, GitObjectType::Tree, &[]),
        |commit| commit.root.1.clone(),
    );
    assert_eq!(
        staged_tree, expected_root,
        "Git staged tree disagrees with HEAD root tree",
    );

    let mut actual = GitEntries::new();
    for entry in &parsed.entries {
        let path = std::str::from_utf8(entry.path.as_ref())
            .expect("index path is valid UTF-8")
            .to_owned();
        let id = GitId::new(FORMAT, entry.oid).expect("index entry OID matches repository format");
        assert!(
            actual.insert(path.clone(), (entry.mode, id)).is_none(),
            "duplicate Git index path {path}",
        );
    }
    let empty = GitEntries::new();
    let expected = parent.map_or(&empty, |commit| &commit.leaves);
    assert_eq!(
        actual, *expected,
        "Git index entries disagree with HEAD tree",
    );
}

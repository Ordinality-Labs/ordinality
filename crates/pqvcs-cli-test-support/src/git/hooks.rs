//! Cached colocated Git-hook fixture templates for CLI integration tests.

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use crate::git::{init_colocated_in_process, ok_ord_in_process, RepoTemplate};
use crate::OrdHarness;

static COLOCATED_HOOKS_UNBORN: OnceLock<RepoTemplate> = OnceLock::new();
static COLOCATED_HOOKS_SAVED: OnceLock<RepoTemplate> = OnceLock::new();

fn write_executable_hook(path: &Path, script: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn configure_colocated_hooks(ord: &OrdHarness) {
    init_colocated_in_process(ord);
    ok_ord_in_process(ord, &["config", "set", "git_hooks", "true"]);
    ok_ord_in_process(
        ord,
        &["config", "set", "allow_tracked_pre_save_hook", "true"],
    );
    ok_ord_in_process(
        ord,
        &[
            "config",
            "set",
            "pre_save_hook",
            "while IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$ORD_CHANGED_FILES_FILE\" > \"$ORD_REPO_ROOT/.git/cfg-manifest.txt\"",
        ],
    );
    write_executable_hook(
        &ord.work().join(".ord").join("hooks").join("pre-save"),
        "#!/bin/sh\nset -e\nwhile IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$ORD_CHANGED_FILES_FILE\" > \"$ORD_REPO_ROOT/.git/native-manifest.txt\"\n",
    );
    write_executable_hook(
        &ord.work().join(".git").join("hooks").join("pre-commit"),
        "#!/bin/sh\nset -e\nwhile IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$ORD_CHANGED_FILES_FILE\" > \"$ORD_REPO_ROOT/.git/git-manifest.txt\"\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/staged-names.txt\"\ngit diff --cached > \"$ORD_REPO_ROOT/.git/staged-diff.txt\"\n",
    );
}

/// Instantiates a fresh unborn-HEAD colocated repository with `git_hooks`,
/// `allow_tracked_pre_save_hook`, `pre_save_hook`, `.ord/hooks/pre-save`, and
/// `.git/hooks/pre-commit` pre-configured from a run-scoped cached
/// [`RepoTemplate`].
pub fn colocated_hooks_unborn(name: &str) -> OrdHarness {
    COLOCATED_HOOKS_UNBORN
        .get_or_init(|| {
            RepoTemplate::cached("shared-colocated-hooks-unborn", |ord| {
                configure_colocated_hooks(ord);
            })
        })
        .instantiate(name)
}

/// Instantiates a fresh colocated repository with hooks pre-configured (same
/// as [`colocated_hooks_unborn`]) and an initial baseline save containing
/// `alpha.txt` (`"hello unborn\n"`), `remove_me.txt` (`"bye soon\n"`), and
/// `notes.txt` (`"line 1\n..line 10\n"`) from a run-scoped cached
/// [`RepoTemplate`].
pub fn colocated_hooks_saved(name: &str) -> OrdHarness {
    COLOCATED_HOOKS_SAVED
        .get_or_init(|| {
            RepoTemplate::cached("shared-colocated-hooks-saved", |ord| {
                configure_colocated_hooks(ord);
                fs::write(ord.work().join("alpha.txt"), b"hello unborn\n").unwrap();
                fs::write(ord.work().join("remove_me.txt"), b"bye soon\n").unwrap();
                let notes: String = (1..=10).map(|i| format!("line {i}\n")).collect();
                fs::write(ord.work().join("notes.txt"), notes.as_bytes()).unwrap();
                ok_ord_in_process(ord, &["save", "-m", "initial unborn save"]);
            })
        })
        .instantiate(name)
}

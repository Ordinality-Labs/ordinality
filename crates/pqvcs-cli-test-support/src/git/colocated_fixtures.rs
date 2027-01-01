//! Cached local colocated, signing, backend, and hook fixture templates for
//! CLI integration tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::git::disk_cache::cached_repo_template;
use crate::git::{
    append_git_config, git_ok, init_colocated_in_process, ok_ord_in_process, RepoTemplate,
};
use crate::OrdHarness;

static SSH_SIGNING_FIXTURE: OnceLock<RepoTemplate> = OnceLock::new();
static TAG_FILES_BACKEND: OnceLock<RepoTemplate> = OnceLock::new();
static TAG_REFTABLE_BACKEND: OnceLock<RepoTemplate> = OnceLock::new();
#[cfg(not(windows))]
static COLOCATED_HOOKS_UNBORN: OnceLock<RepoTemplate> = OnceLock::new();
#[cfg(not(windows))]
static COLOCATED_HOOKS_SAVED: OnceLock<RepoTemplate> = OnceLock::new();

/// Copies a cross-process disk-cached Ed25519 SSH signing keypair
/// (`id_ed25519`, `id_ed25519.pub`) and `allowed_signers` file for the default
/// test signing principal into `dest_dir`, returning
/// `(ssh_key, allowed_signers)`.
///
/// Copying into a per-test directory keeps every test isolated while allowing
/// `ord git setup-signing` to reuse the existing keypair and skip Ed25519 key
/// generation while still exercising Git signing config writes.
pub fn copy_cached_ssh_signing_fixture(dest_dir: &Path) -> (PathBuf, PathBuf) {
    let template = SSH_SIGNING_FIXTURE.get_or_init(|| {
        cached_repo_template("shared-ssh-signing-fixture", |ord| {
            init_colocated_in_process(ord);
            let fixture_dir = ord.sign_key_dir().join("ssh-fixture");
            let ssh_key = fixture_dir.join("id_ed25519");
            let allowed = fixture_dir.join("allowed_signers");
            ok_ord_in_process(
                ord,
                &[
                    "git",
                    "setup-signing",
                    "--format",
                    "ssh",
                    "--ssh-key",
                    ssh_key.to_str().unwrap(),
                    "--allowed-signers",
                    allowed.to_str().unwrap(),
                    "--program",
                    "ssh-keygen",
                    "--principal",
                    "alice@example.test",
                ],
            );
        })
    });
    let src_dir = template.sign_key_dir().join("ssh-fixture");
    fs::create_dir_all(dest_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dest_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for (file, mode) in [
        ("id_ed25519", 0o600u32),
        ("id_ed25519.pub", 0o644u32),
        ("allowed_signers", 0o644u32),
    ] {
        let dst = dest_dir.join(file);
        fs::copy(src_dir.join(file), &dst).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
    }
    (
        dest_dir.join("id_ed25519"),
        dest_dir.join("allowed_signers"),
    )
}

/// Instantiates a fresh colocated repository initialized with Git
/// `--ref-format=<ref_format>` (`"files"` or `"reftable"`) and one initial
/// commit (`app.txt = "one\n"`) from a run-scoped cached [`RepoTemplate`].
pub fn colocated_with_backend(name: &str, ref_format: &str) -> OrdHarness {
    let cell = match ref_format {
        "files" => &TAG_FILES_BACKEND,
        "reftable" => &TAG_REFTABLE_BACKEND,
        other => panic!("unexpected ref_format: {other}"),
    };
    cell.get_or_init(|| {
        RepoTemplate::cached(&format!("shared-colocated-backend-{ref_format}"), |ord| {
            git_ok(
                ord,
                &[
                    "init",
                    "--quiet",
                    "--template=",
                    &format!("--ref-format={ref_format}"),
                    "-b",
                    "main",
                ],
            );
            append_git_config(
                ord,
                "\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
            );
            fs::write(ord.work().join("app.txt"), b"one\n").unwrap();
            git_ok(ord, &["add", "app.txt"]);
            git_ok(ord, &["commit", "-q", "-m", "commit one"]);
            ok_ord_in_process(ord, &["init"]);
            ok_ord_in_process(ord, &["git", "sync"]);
        })
    })
    .instantiate(name)
}

#[cfg(not(windows))]
fn write_executable_hook(path: &Path, script: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(not(windows))]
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
#[cfg(not(windows))]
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
#[cfg(not(windows))]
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

//! Cached local colocated, signing, and backend fixture templates for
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

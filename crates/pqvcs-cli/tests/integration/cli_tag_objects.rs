//! Integration tests for native kernel `Tag` objects (`pqvcs/tag/v1`),
//! `pqvcs/view/v4`, `ord tag set` (`-a`, `-m`, `-F`, `-s`, `--no-sign`,
//! `--dry-run`, editor fallback), `ord tag show`, `ord tag verify`, colocated
//! Git SSH signing (`ord git setup-signing` + `tag.gpgsign`), non-commit Git
//! tag import warnings, and offline `ord verify` across `files` and `reftable`.

use std::fs;
use std::process::Output;
use std::sync::OnceLock;

use pqvcs_cli::keys::current_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::git::{
    append_git_config, copy_cached_ssh_signing_fixture, git_ok, git_text as git_stdout,
    ok_ord_in_process, run_ord_in_process, RepoTemplate,
};
use pqvcs_cli_test_support::{shared_keys, stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process(ord, args)
}

fn colocated_with_backend(name: &str, ref_format: &str) -> OrdHarness {
    static FILES_TEMPLATE: OnceLock<RepoTemplate> = OnceLock::new();
    static REFTABLE_TEMPLATE: OnceLock<RepoTemplate> = OnceLock::new();
    let cell = match ref_format {
        "files" => &FILES_TEMPLATE,
        "reftable" => &REFTABLE_TEMPLATE,
        other => panic!("unexpected ref_format: {other}"),
    };
    cell.get_or_init(|| {
        RepoTemplate::sharing_keys(
            &format!("cli-tag-objects-{ref_format}-template"),
            shared_keys(),
            |ord| {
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
            },
        )
    })
    .instantiate(name)
}

#[test]
fn standalone_annotated_signed_dry_run_show_verify_and_list() {
    let ord = OrdHarness::shared("tag-objects-standalone");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "release one"]);

    // --dry-run previews annotated and signed tags without mutating repo state.
    let dry_ann = ok_ord_in_process(
        &ord,
        &[
            "tag",
            "set",
            "v1.0.0-dry",
            "-a",
            "-m",
            "Dry annotated",
            "--dry-run",
        ],
    );
    let dry_ann_text = stdout(&dry_ann);
    assert!(dry_ann_text.contains("annotated"), "{dry_ann_text}");
    let dry_ann_json = ok_ord_in_process(
        &ord,
        &[
            "tag",
            "set",
            "v1.0.0-dry",
            "-a",
            "-m",
            "Dry annotated",
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        stdout(&dry_ann_json).contains("\"signing_mode\":\"none\""),
        "{}",
        stdout(&dry_ann_json)
    );

    let dry_sig = ok_ord_in_process(
        &ord,
        &[
            "tag",
            "set",
            "v1.0.0-dry",
            "-s",
            "-m",
            "Dry signed",
            "--dry-run",
        ],
    );
    let dry_sig_text = stdout(&dry_sig);
    assert!(dry_sig_text.contains("signed"), "{dry_sig_text}");
    assert!(dry_sig_text.contains("native"), "{dry_sig_text}");

    let list_empty = ok_ord_in_process(&ord, &["tag", "list"]);
    assert!(
        !stdout(&list_empty).contains("v1.0.0-dry"),
        "dry-run must not write tag: {}",
        stdout(&list_empty)
    );

    // Create lightweight, annotated (-m and -F), and signed (-s) tags.
    ok_ord_in_process(&ord, &["tag", "set", "v1.0.0-lw"]);
    ok_ord_in_process(
        &ord,
        &["tag", "set", "v1.0.0-ann", "-a", "-m", "Annotated release"],
    );
    let msg_file = ord.work().join("tag-msg.txt");
    fs::write(&msg_file, "From file\n\nSecond line\n").unwrap();
    ok_ord_in_process(
        &ord,
        &[
            "tag",
            "set",
            "v1.0.0-file",
            "-a",
            "-F",
            msg_file.to_str().unwrap(),
        ],
    );
    ok_ord_in_process(
        &ord,
        &["tag", "set", "v1.0.0-sig", "-s", "-m", "Signed release"],
    );

    // `ord tag show` for lightweight, annotated, and signed tags (human + JSON).
    let show_lw = ok_ord_in_process(&ord, &["tag", "show", "v1.0.0-lw"]);
    let show_lw_text = stdout(&show_lw);
    assert!(show_lw_text.contains("type: lightweight"), "{show_lw_text}");
    assert!(show_lw_text.contains("target:"), "{show_lw_text}");

    let show_ann = ok_ord_in_process(&ord, &["tag", "show", "v1.0.0-ann"]);
    let show_ann_text = stdout(&show_ann);
    assert!(show_ann_text.contains("type: annotated"), "{show_ann_text}");
    assert!(
        show_ann_text.contains("Annotated release"),
        "{show_ann_text}"
    );
    assert!(show_ann_text.contains("tagger:"), "{show_ann_text}");

    let show_file = ok_ord_in_process(&ord, &["tag", "show", "v1.0.0-file"]);
    assert!(
        stdout(&show_file).contains("From file"),
        "{}",
        stdout(&show_file)
    );

    let show_sig = ok_ord_in_process(&ord, &["tag", "show", "v1.0.0-sig"]);
    let show_sig_text = stdout(&show_sig);
    assert!(show_sig_text.contains("type: signed"), "{show_sig_text}");
    assert!(show_sig_text.contains("Signed release"), "{show_sig_text}");
    assert!(show_sig_text.contains("native PQ"), "{show_sig_text}");

    let show_sig_json = ok_ord_in_process(&ord, &["tag", "show", "v1.0.0-sig", "--json"]);
    let show_sig_json_text = stdout(&show_sig_json);
    assert!(
        show_sig_json_text.contains("\"command\":\"tag show\""),
        "{show_sig_json_text}"
    );
    assert!(
        show_sig_json_text.contains("\"tag_type\":\"signed\""),
        "{show_sig_json_text}"
    );
    assert!(
        show_sig_json_text.contains("\"native_signer\":"),
        "{show_sig_json_text}"
    );

    // `ord tag verify` exits 0 on valid signed tag and non-zero on lightweight/unsigned.
    let verify_sig = ok_ord_in_process(&ord, &["tag", "verify", "v1.0.0-sig"]);
    assert!(
        stdout(&verify_sig).contains("verified tag v1.0.0-sig")
            && stdout(&verify_sig).contains("native PQ"),
        "{}",
        stdout(&verify_sig)
    );
    let verify_sig_json = ok_ord_in_process(&ord, &["tag", "verify", "v1.0.0-sig", "--json"]);
    assert!(
        stdout(&verify_sig_json).contains("\"ok\":true"),
        "{}",
        stdout(&verify_sig_json)
    );

    let verify_lw = run_ord(&ord, &["tag", "verify", "v1.0.0-lw"]);
    assert_ne!(verify_lw.status.code(), Some(0));

    let verify_ann = run_ord(&ord, &["tag", "verify", "v1.0.0-ann"]);
    assert_ne!(verify_ann.status.code(), Some(0));

    // `ord tag list` includes metadata in human and JSON output.
    let list_human = ok_ord_in_process(&ord, &["tag", "list"]);
    let list_human_text = stdout(&list_human);
    assert!(list_human_text.contains("[annotated]"), "{list_human_text}");
    assert!(list_human_text.contains("[signed]"), "{list_human_text}");
    assert!(list_human_text.contains("release one"), "{list_human_text}");

    let list_json = ok_ord_in_process(&ord, &["tag", "list", "--json"]);
    let list_json_text = stdout(&list_json);
    assert!(
        list_json_text.contains("\"tag_type\":\"lightweight\""),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"tag_type\":\"annotated\""),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"tag_type\":\"signed\""),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"signed\":true"),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"signed\":false"),
        "{list_json_text}"
    );

    // Offline `ord verify` succeeds with lightweight, annotated, and signed tags.
    ok_ord_in_process(&ord, &["verify"]);
}

#[cfg(unix)]
#[test]
fn standalone_editor_fallback_for_annotated_tag() {
    use pqvcs_cli_test_support::git::run_ord_in_process_with_env;
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("tag-objects-editor");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    let editor = ord.work().join("fake-editor.sh");
    fs::write(
        &editor,
        "#!/bin/sh\nprintf 'Editor release message\\n# ignored comment\\n' > \"$1\"\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&editor).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&editor, perms).unwrap();

    let out = run_ord_in_process_with_env(
        &ord,
        &ord.work(),
        ["tag", "set", "v1.1.0", "-a"],
        &[
            ("VISUAL", Some(editor.as_os_str())),
            ("EDITOR", Some(editor.as_os_str())),
        ],
    );
    assert!(
        out.status.success(),
        "editor fallback failed:\nstdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );

    let show = ok_ord_in_process(&ord, &["tag", "show", "v1.1.0"]);
    let show_text = stdout(&show);
    assert!(show_text.contains("annotated"), "{show_text}");
    assert!(show_text.contains("Editor release message"), "{show_text}");
    assert!(!show_text.contains("ignored comment"), "{show_text}");
}

fn assert_colocated_setup_signing_honors_tag_gpgsign(backend: &str) {
    let ord = colocated_with_backend(&format!("tag-sign-{backend}"), backend);

    // Copy cached SSH keypair + allowed_signers into this test's isolated
    // directory so `ord git setup-signing` skips Ed25519 keygen while still
    // exercising Git signing config writes.
    let keys_dir = ord.dir().join("ssh-keys");
    let (ssh_key, allowed) = copy_cached_ssh_signing_fixture(&keys_dir);

    ok_ord_in_process(
        &ord,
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

    // `ord tag set v2.0.0 -m "Release"` honors `tag.gpgsign = true`.
    ok_ord_in_process(&ord, &["tag", "set", "v2.0.0", "-m", "Release"]);

    let git_type = git_stdout(&ord, &["cat-file", "-t", "refs/tags/v2.0.0"]);
    assert_eq!(git_type, "tag", "backend={backend}");
    let orig_tag_oid = git_stdout(&ord, &["rev-parse", "refs/tags/v2.0.0"]);

    // Both `ord tag verify v2.0.0` and `git tag -v v2.0.0` succeed.
    let ord_verify = ok_ord_in_process(&ord, &["tag", "verify", "v2.0.0"]);
    let ord_verify_text = stdout(&ord_verify);
    assert!(
        ord_verify_text.contains("verified tag v2.0.0") && ord_verify_text.contains("native PQ"),
        "backend={backend}: {ord_verify_text}"
    );
    assert!(
        ord_verify_text.contains("Git ssh (verified)"),
        "backend={backend}: {ord_verify_text}"
    );
    git_ok(&ord, &["tag", "-v", "v2.0.0"]);

    // `--no-sign` suppresses `tag.gpgsign` (creates unsigned annotated tag with `-m`).
    ok_ord_in_process(
        &ord,
        &["tag", "set", "v2.0.1", "-m", "Unsigned", "--no-sign"],
    );
    let show_unsigned = ok_ord_in_process(&ord, &["tag", "show", "v2.0.1"]);
    assert!(
        stdout(&show_unsigned).contains("annotated"),
        "backend={backend}: {}",
        stdout(&show_unsigned)
    );
    let verify_unsigned = run_ord(&ord, &["tag", "verify", "v2.0.1"]);
    assert_ne!(verify_unsigned.status.code(), Some(0), "backend={backend}");

    // `--no-sign` without `-a`/`-m`/`-F` creates a lightweight tag.
    ok_ord_in_process(&ord, &["tag", "set", "v2.0.2", "--no-sign"]);
    assert_eq!(
        git_stdout(&ord, &["cat-file", "-t", "refs/tags/v2.0.2"]),
        "commit",
        "backend={backend}"
    );

    // Offline `ord verify` succeeds with lightweight, annotated, and signed tags.
    ok_ord_in_process(&ord, &["verify"]);

    // Deleting the signed Git tag and running `ord undo` restores the exact tag OID.
    ok_ord_in_process(&ord, &["tag", "delete", "v2.0.0"]);
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/tags/v2.0.0"]),
        orig_tag_oid,
        "backend={backend}: undo must restore exact signed Git tag OID"
    );
    git_ok(&ord, &["tag", "-v", "v2.0.0"]);
}

#[test]
fn colocated_setup_signing_honors_tag_gpgsign_and_verifies_files() {
    assert_colocated_setup_signing_honors_tag_gpgsign("files");
}

#[test]
fn colocated_setup_signing_honors_tag_gpgsign_and_verifies_reftable() {
    assert_colocated_setup_signing_honors_tag_gpgsign("reftable");
}

#[test]
fn colocated_non_commit_git_tag_warns_without_crashing() {
    let ord = colocated_with_backend("tag-non-commit-warn", "files");

    // Create a Git annotated tag pointing to a blob object.
    let blob_oid = git_stdout(&ord, &["rev-parse", "HEAD:app.txt"]);
    git_ok(
        &ord,
        &["tag", "-a", "blob-tag", &blob_oid, "-m", "Points to a blob"],
    );

    let sync_out = ok_ord_in_process(&ord, &["git", "sync"]);
    let err = stderr(&sync_out);
    assert!(
        err.contains("blob-tag") && err.contains("non-commit"),
        "expected warning about skipped non-commit tag, got stderr:\n{err}"
    );
    let out = ok_ord_in_process(&ord, &["tag", "list"]);
    assert!(
        !stdout(&out).contains("blob-tag"),
        "non-commit tag should not appear in tag list: {}",
        stdout(&out)
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn offline_verify_rejects_tampered_native_tag_signature() {
    let ord = OrdHarness::shared("tag-tampered-sig");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "release one"]);
    ok_ord_in_process(&ord, &["tag", "set", "v1.0.0", "-s", "-m", "Legit"]);

    // Tamper with the stored Tag object's native PQ signature and record a new View pointing to it.
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(ord.key_dir().to_path_buf());
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let view_id = idx.current_view().unwrap().clone();
    let cur_view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
    let tag_id = cur_view.tag_object(b"v1.0.0").unwrap().clone();
    let mut tag = Tag::decode(&repo.store().get(&tag_id).unwrap()).unwrap();
    let sig = tag.signature.as_mut().expect("signed tag");
    sig.signature[0] ^= 0xff;
    let bad_tag_id = repo.store().put(&tag.encode().unwrap()).unwrap();

    let mut tag_objects = cur_view.tag_objects().to_vec();
    for (name, id) in &mut tag_objects {
        if name == b"v1.0.0" {
            *id = bad_tag_id.clone();
        }
    }
    let new_view = View::new_with_tag_objects(
        cur_view.working_copy.clone(),
        cur_view.branches().to_vec(),
        cur_view.tags().to_vec(),
        cur_view.workspaces().to_vec(),
        tag_objects,
    )
    .unwrap();
    record(&repo, &mut idx, &signer, op_type::TAG, &new_view, &[], None).unwrap();
    drop(idx);
    drop(repo);

    let tag_verify = run_ord(&ord, &["tag", "verify", "v1.0.0"]);
    assert_ne!(tag_verify.status.code(), Some(0));

    let repo_verify = run_ord(&ord, &["verify"]);
    assert_ne!(repo_verify.status.code(), Some(0));
    assert!(
        stderr(&repo_verify).contains("tag") || stdout(&repo_verify).contains("signature"),
        "expected verify failure mentioning tag signature:\nstdout: {}\nstderr: {}",
        stdout(&repo_verify),
        stderr(&repo_verify)
    );
}

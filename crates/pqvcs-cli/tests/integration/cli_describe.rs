//! Integration tests for `ord describe`, `-F`/`--file`, `-e`/`--edit`,
//! `--allow-empty-message`, and interactive `$VISUAL`/`$EDITOR` support.

use std::fs;
use std::io::Write;
use std::process::{Output, Stdio};

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::common::git::{git_ok, sor_command};
use crate::common::Sor;

fn ok(out: Output) -> Output {
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn init_repo(sor: &Sor) {
    ok(sor.run(["init", "--no-git"]));
}

fn write_file(sor: &Sor, rel: &str, bytes: &[u8]) {
    let path = sor.work().join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn inspect<T>(sor: &Sor, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    f(&repo, &idx)
}

fn op_types(sor: &Sor) -> Vec<u64> {
    inspect(sor, |_, idx| {
        idx.ops().iter().map(|op| op.op_type).collect()
    })
}

fn current_view_and_wc(sor: &Sor) -> (View, Change) {
    inspect(sor, |repo, idx| {
        let view_id = idx.current_view().unwrap();
        let view = View::decode(&repo.store().get(view_id).unwrap()).unwrap();
        let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        (view, wc)
    })
}

fn load_change(sor: &Sor, id: &pqvcs_kernel::hash::ObjectId) -> Change {
    inspect(sor, |repo, _| {
        Change::decode(&repo.store().get(id).unwrap()).unwrap()
    })
}

#[test]
fn save_non_interactive_without_message_aborts_and_allow_empty_message_succeeds() {
    let sor = Sor::new("save-empty-msg-guard");
    init_repo(&sor);
    write_file(&sor, "a.txt", b"hello");

    let ops_before = op_types(&sor);
    let out = sor.run(["save"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("--allow-empty-message"),
        "{}",
        stderr(&out)
    );
    assert_eq!(op_types(&sor), ops_before);

    let out = ok(sor.run(["save", "--allow-empty-message"]));
    assert!(stdout(&out).starts_with("saved "), "{}", stdout(&out));
    assert!(!stdout(&out).contains(':'), "{}", stdout(&out));
    let (_, wc) = current_view_and_wc(&sor);
    let saved = load_change(&sor, &wc.parents[0]);
    assert!(saved.description.is_empty());
    ok(sor.run(["verify"]));
}

#[test]
fn save_reads_message_from_file_and_stdin() {
    let sor = Sor::new("save-file-stdin");
    init_repo(&sor);
    write_file(&sor, "a.txt", b"one");
    let msg_path = sor.dir().join("msg.txt");
    fs::write(&msg_path, "File title\n\nSecond paragraph").unwrap();

    let out = ok(sor.run(["save", "-F", msg_path.to_str().unwrap()]));
    let text = stdout(&out);
    assert!(text.ends_with(": File title\n"), "{text}");
    let (_, wc) = current_view_and_wc(&sor);
    let saved = load_change(&sor, &wc.parents[0]);
    assert_eq!(saved.description, b"File title\n\nSecond paragraph");

    write_file(&sor, "b.txt", b"two");
    let mut cmd = sor.command(["save", "-F", "-"]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"Stdin title\n\nMore details")
        .unwrap();
    let out = ok(child.wait_with_output().unwrap());
    let text = stdout(&out);
    assert!(text.ends_with(": Stdin title\n"), "{text}");
    let (_, wc) = current_view_and_wc(&sor);
    let saved = load_change(&sor, &wc.parents[0]);
    assert_eq!(saved.description, b"Stdin title\n\nMore details");
    ok(sor.run(["verify"]));
}

#[test]
fn describe_working_copy_in_place_and_save_preserves_description() {
    let sor = Sor::new("describe-wc-then-save");
    init_repo(&sor);
    write_file(&sor, "retry.rs", b"fn retry() {}");
    let (_, wc_before) = current_view_and_wc(&sor);

    let out = ok(sor.run(["describe", "-m", "Add retry logic\n\nWith backoff"]));
    let text = stdout(&out);
    assert!(
        text.starts_with(&format!("described {}", wc_before.id.render())),
        "{text}"
    );
    assert!(text.ends_with(": Add retry logic\n"), "{text}");

    let (_, wc_after) = current_view_and_wc(&sor);
    assert_eq!(wc_after.id, wc_before.id);
    assert_eq!(wc_after.description, b"Add retry logic\n\nWith backoff");
    assert_eq!(op_types(&sor).last().copied(), Some(op_type::DESCRIBE));

    let log_ops = stdout(&ok(sor.run(["log", "--ops"])));
    assert!(log_ops.contains("describe"), "{log_ops}");
    let log_revs = stdout(&ok(sor.run(["log"])));
    assert!(log_revs.contains("Add retry logic"), "{log_revs}");
    assert!(!log_revs.contains("With backoff"), "{log_revs}");

    // Subsequent `ord save` with no flags preserves `@`'s description.
    let save_out = ok(sor.run(["save"]));
    assert!(
        stdout(&save_out).ends_with(": Add retry logic\n"),
        "{}",
        stdout(&save_out)
    );
    let (_, next_wc) = current_view_and_wc(&sor);
    assert_ne!(next_wc.id, wc_after.id);
    let saved = load_change(&sor, &next_wc.parents[0]);
    assert_eq!(saved.id, wc_before.id);
    assert_eq!(saved.description, b"Add retry logic\n\nWith backoff");
    ok(sor.run(["verify"]));
}

#[test]
fn describe_parent_preserves_change_id_reparents_wc_moves_branch_and_exports_git() {
    let sor = Sor::new("describe-parent-colocated");
    ok(sor_command(&sor, &["init", "--git"]).output().unwrap());
    write_file(&sor, "a.txt", b"first\n");
    ok(sor_command(&sor, &["save", "-m", "Typo titel"])
        .output()
        .unwrap());
    let (view_before, wc_before) = current_view_and_wc(&sor);
    let old_parent_rev = wc_before.parents[0].clone();
    let old_parent = load_change(&sor, &old_parent_rev);
    assert_eq!(view_before.branch(b"main"), Some(&old_parent_rev));

    // Edit a file in `@` to make sure working-copy edits are preserved.
    write_file(&sor, "b.txt", b"unsaved work\n");

    let out = ok(sor_command(
        &sor,
        &[
            "describe",
            "-r",
            "@-",
            "-m",
            "Fixed title\n\nExplains why the fix is safe.",
        ],
    )
    .output()
    .unwrap());
    let text = stdout(&out);
    assert!(
        text.starts_with(&format!("described {}", old_parent.id.render())),
        "{text}"
    );
    assert!(text.ends_with(": Fixed title\n"), "{text}");

    let (view_after, wc_after) = current_view_and_wc(&sor);
    let new_parent_rev = wc_after.parents[0].clone();
    assert_ne!(new_parent_rev, old_parent_rev);
    let new_parent = load_change(&sor, &new_parent_rev);
    assert_eq!(new_parent.id, old_parent.id);
    assert_eq!(
        new_parent.description,
        b"Fixed title\n\nExplains why the fix is safe."
    );
    assert_eq!(wc_after.id, wc_before.id);
    assert_eq!(view_after.branch(b"main"), Some(&new_parent_rev));
    assert_eq!(
        fs::read(sor.work().join("b.txt")).unwrap(),
        b"unsaved work\n"
    );

    // Colocated Git export has the updated multi-line commit message.
    let git_msg = String::from_utf8(git_ok(&sor, &["log", "-1", "--format=%B"])).unwrap();
    assert!(
        git_msg.contains("Fixed title\n\nExplains why the fix is safe."),
        "{git_msg}"
    );

    // Resolving `@-` by its ChangeId prefix also works.
    let prefix = &old_parent.id.render()[..8];
    ok(
        sor_command(&sor, &["describe", "-r", prefix, "-m", "Fixed via prefix"])
            .output()
            .unwrap(),
    );
    let (_, wc_prefix) = current_view_and_wc(&sor);
    assert_eq!(
        load_change(&sor, &wc_prefix.parents[0]).description,
        b"Fixed via prefix"
    );
    ok(sor_command(&sor, &["verify"]).output().unwrap());
}

#[test]
fn describe_rejects_older_ancestors_and_undo_reverts_cleanly() {
    let sor = Sor::new("describe-reject-old-and-undo");
    init_repo(&sor);
    write_file(&sor, "a.txt", b"1");
    ok(sor.run(["save", "-m", "first"]));
    let (_, wc1) = current_view_and_wc(&sor);
    let first_change_id = load_change(&sor, &wc1.parents[0]).id;

    write_file(&sor, "b.txt", b"2");
    ok(sor.run(["save", "-m", "second"]));

    // Describing an ancestor older than `@-` must be rejected.
    let ops_before = op_types(&sor);
    let out = sor.run([
        "describe",
        "-r",
        &first_change_id.render()[..8],
        "-m",
        "nope",
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("only @ and @- are supported"),
        "{}",
        stderr(&out)
    );
    assert_eq!(op_types(&sor), ops_before);

    // Describing `@-` then running `ord undo` restores the original description.
    ok(sor.run(["describe", "-r", "@-", "-m", "second edited"]));
    let (_, wc2) = current_view_and_wc(&sor);
    assert_eq!(
        load_change(&sor, &wc2.parents[0]).description,
        b"second edited"
    );

    ok(sor.run(["undo"]));
    let (_, wc_undone) = current_view_and_wc(&sor);
    assert_eq!(
        load_change(&sor, &wc_undone.parents[0]).description,
        b"second"
    );
    ok(sor.run(["verify"]));
}

#[cfg(unix)]
mod unix_tty_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use super::*;

    /// Runs `ord` inside a real PTY via Python's `pty` module so that
    /// `stdin.is_terminal() && stdout.is_terminal()` is true.
    fn run_in_pty(sor: &Sor, args: &[&str], extra_env: &[(&str, &str)]) -> (i32, String) {
        let script = r#"
import os, pty, select, subprocess, sys

cmd = sys.argv[1:]
master, slave = pty.openpty()
proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
out = bytearray()
while True:
    r, _, _ = select.select([master], [], [], 0.1)
    if master in r:
        try:
            chunk = os.read(master, 4096)
            if not chunk:
                break
            out.extend(chunk)
        except OSError:
            break
    if proc.poll() is not None:
        while True:
            try:
                chunk = os.read(master, 4096)
                if not chunk:
                    break
                out.extend(chunk)
            except OSError:
                break
        break
os.close(master)
rc = proc.wait()
sys.stdout.buffer.write(out)
sys.exit(rc)
"#;
        let ord_bin = crate::common::binary();
        let mut cmd = Command::new("python3");
        cmd.arg("-c")
            .arg(script)
            .arg(&ord_bin)
            .args(args)
            .current_dir(sor.work())
            .env("PQVCS_KEY_DIR", sor.dir().join("device-keys"))
            .env("PQVCS_SIGN_KEY_DIR", sor.dir().join("sign-keys"))
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY")
            .env_remove("VISUAL")
            .env_remove("EDITOR");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let output = cmd.output().expect("python3 pty runner failed");
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    fn write_script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn tty_save_opens_visual_strips_comments_and_saves_multiline() {
        let sor = Sor::new_executable("tty-save-visual");
        init_repo(&sor);
        write_file(&sor, "a.txt", b"hello");

        let seen_template = sor.dir().join("seen-template.txt");
        let editor = write_script(
            sor.dir(),
            "fake-editor.sh",
            &format!(
                "#!/bin/sh\ncp \"$1\" \"{}\"\nprintf 'Multi title\\n\\nBody paragraph.\\n# comment to strip\\n\\n' > \"$1\"\n",
                seen_template.display()
            ),
        );

        let (code, output) = run_in_pty(&sor, &["save"], &[("VISUAL", editor.to_str().unwrap())]);
        assert_eq!(code, 0, "{output}");
        assert!(output.contains(": Multi title"), "{output}");

        let template = fs::read_to_string(&seen_template).unwrap();
        assert!(template.contains("#   added a.txt"), "{template}");

        let (_, wc) = current_view_and_wc(&sor);
        let saved = load_change(&sor, &wc.parents[0]);
        assert_eq!(saved.description, b"Multi title\n\nBody paragraph.");
        ok(sor.run(["verify"]));
    }

    #[test]
    fn tty_empty_or_comment_only_editor_aborts_without_recording_ops() {
        let sor = Sor::new_executable("tty-empty-abort");
        init_repo(&sor);
        write_file(&sor, "a.txt", b"hello");

        let editor = write_script(
            sor.dir(),
            "empty-editor.sh",
            "#!/bin/sh\nprintf '# only a comment\\n   \\n' > \"$1\"\n",
        );

        let ops_before = op_types(&sor);
        let (code, output) = run_in_pty(&sor, &["save"], &[("EDITOR", editor.to_str().unwrap())]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("--allow-empty-message"), "{output}");
        assert_eq!(op_types(&sor), ops_before);

        let (code, output) =
            run_in_pty(&sor, &["describe"], &[("EDITOR", editor.to_str().unwrap())]);
        assert_eq!(code, 1, "{output}");
        assert!(output.contains("--allow-empty-message"), "{output}");
        assert_eq!(op_types(&sor), ops_before);
    }

    #[test]
    fn editor_does_not_hold_repo_lock_during_describe_or_save() {
        let sor = Sor::new_executable("tty-lock-release");
        init_repo(&sor);
        write_file(&sor, "a.txt", b"hello");
        // Snapshot `a.txt` first so `ord status` inside the editor doesn't
        // create a new Revision of `@` while the editor is open.
        ok(sor.run(["status"]));

        let ord_bin = crate::common::binary();
        let editor = write_script(
            sor.dir(),
            "lock-check-editor.sh",
            &format!(
                "#!/bin/sh\nset -e\nORD_TEST_LOCK_WAIT_MS=1000 \"{}\" status > /dev/null\nORD_TEST_LOCK_WAIT_MS=1000 \"{}\" log > /dev/null\nprintf 'Unlocked edit\\n' > \"$1\"\n",
                ord_bin.display(),
                ord_bin.display(),
            ),
        );

        let (code, output) =
            run_in_pty(&sor, &["describe"], &[("EDITOR", editor.to_str().unwrap())]);
        assert_eq!(code, 0, "{output}");
        let (_, wc) = current_view_and_wc(&sor);
        assert_eq!(wc.description, b"Unlocked edit");

        // Also test `ord save -e` releases the lock while editor runs.
        let (code, output) = run_in_pty(
            &sor,
            &["save", "-e"],
            &[("EDITOR", editor.to_str().unwrap())],
        );
        assert_eq!(code, 0, "{output}");
        let (_, wc_after) = current_view_and_wc(&sor);
        assert_eq!(
            load_change(&sor, &wc_after.parents[0]).description,
            b"Unlocked edit"
        );
        ok(sor.run(["verify"]));
    }
}

//! CLI integration tests for `ord diff`, `ord show`, `ord log -p/--stat`,
//! and `ord undo --run --patch/--stat`.

use std::fs;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};

use crate::common::Sor;

fn write_file(dir: &Path, rel: &str, content: &[u8]) {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn ops_count(work: &Path) -> usize {
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

fn stdout_str(out: &std::process::Output) -> String {
    assert!(
        out.status.success(),
        "command failed (code {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn diff_working_copy_unified_stat_name_status_context_and_paths() {
    let sor = Sor::new("diff-wc");
    stdout_str(&sor.run(["init"]));

    write_file(
        &sor.work(),
        "a.txt",
        b"line1\nline2\nline3\nline4\nline5\nline6\nline7\n",
    );
    write_file(&sor.work(), "sub/b.txt", b"old-b\n");
    stdout_str(&sor.run(["save", "-m", "initial"]));

    // Dirty the working copy: modify a.txt, modify sub/b.txt, add c.txt.
    write_file(
        &sor.work(),
        "a.txt",
        b"line1\nline2\nline3\nLINE4\nline5\nline6\nline7\n",
    );
    write_file(&sor.work(), "sub/b.txt", b"new-b\n");
    write_file(&sor.work(), "c.txt", b"added\n");

    // Default unified diff (3 lines of context).
    let unified = stdout_str(&sor.run(["diff"]));
    assert!(
        unified.contains("diff --git a/a.txt b/a.txt\n"),
        "{unified}"
    );
    assert!(unified.contains("--- a/a.txt\n+++ b/a.txt\n"), "{unified}");
    assert!(unified.contains("@@ -1,7 +1,7 @@\n"), "{unified}");
    assert!(unified.contains(" line1\n line2\n line3\n-line4\n+LINE4\n line5\n line6\n line7\n"));
    assert!(
        unified.contains("--- /dev/null\n+++ b/c.txt\n"),
        "{unified}"
    );
    assert!(unified.contains("+added\n"), "{unified}");
    // Non-TTY auto color must not emit ANSI escapes.
    assert!(!unified.contains('\x1b'), "{unified}");

    // Context 0 (-U 0).
    let ctx0 = stdout_str(&sor.run(["diff", "-U", "0", "a.txt"]));
    assert!(ctx0.contains("@@ -4 +4 @@\n-line4\n+LINE4\n"), "{ctx0}");
    assert!(!ctx0.contains("sub/b.txt"), "{ctx0}");

    // Directory path filter.
    let sub_only = stdout_str(&sor.run(["diff", "sub"]));
    assert!(sub_only.contains("sub/b.txt"), "{sub_only}");
    assert!(!sub_only.contains("a.txt"), "{sub_only}");
    assert!(!sub_only.contains("c.txt"), "{sub_only}");

    // --stat
    let stat = stdout_str(&sor.run(["diff", "--stat"]));
    assert!(stat.contains("a.txt"), "{stat}");
    assert!(stat.contains("sub/b.txt"), "{stat}");
    assert!(stat.contains("c.txt"), "{stat}");
    assert!(
        stat.contains("3 files changed, 3 insertions(+), 2 deletions(-)"),
        "{stat}"
    );

    // --name-status
    let ns = stdout_str(&sor.run(["diff", "--name-status"]));
    assert_eq!(ns, "M\ta.txt\nA\tc.txt\nM\tsub/b.txt\n");

    // --color=always emits ANSI codes; --color=never does not.
    let colored = stdout_str(&sor.run(["diff", "--color=always", "a.txt"]));
    assert!(colored.contains("\x1b[32m+LINE4\x1b[0m"), "{colored}");
    let plain = stdout_str(&sor.run(["diff", "--color=never", "a.txt"]));
    assert!(!plain.contains('\x1b'), "{plain}");
}

#[test]
fn diff_range_and_show_are_read_only_and_append_no_operations() {
    let sor = Sor::new("diff-show-ro");
    stdout_str(&sor.run(["init"]));

    write_file(&sor.work(), "file.txt", b"v1\n");
    stdout_str(&sor.run(["save", "-m", "first"]));

    write_file(&sor.work(), "file.txt", b"v2\n");
    stdout_str(&sor.run(["save", "-m", "second"]));

    write_file(&sor.work(), "file.txt", b"v3\n");
    stdout_str(&sor.run(["save", "-m", "third"]));

    // Extract revision prefixes from `ord log`.
    let log_out = stdout_str(&sor.run(["log"]));
    let rev_ids: Vec<&str> = log_out
        .lines()
        .filter_map(|line| {
            line.split_whitespace()
                .nth(2)
                .or_else(|| line.split_whitespace().nth(1))
        })
        .collect();
    // Lines are:
    // "@ <change> <rev> ..." (working copy)
    // "  <change> <rev> ..." (third)
    // "  <change> <rev> ..." (second)
    // "  <change> <rev> ..." (first)
    let mut revs = Vec::new();
    for line in log_out.lines() {
        let stripped = line
            .strip_prefix('@')
            .or_else(|| line.strip_prefix(' '))
            .unwrap()
            .trim_start();
        let rev = stripped.split_whitespace().nth(1).unwrap();
        revs.push(rev.to_owned());
    }
    assert!(
        revs.len() >= 4,
        "expected 4 revisions, got {revs:?} (raw: {rev_ids:?})"
    );
    let third = &revs[1];
    let first = &revs[3];

    let before_ops = ops_count(&sor.work());

    // Make dirty edits in the working copy to prove read-only commands do NOT snapshot them.
    write_file(&sor.work(), "dirty.txt", b"unsaved\n");

    let range = stdout_str(&sor.run(["diff", "--from", first, "--to", third]));
    assert!(range.contains("-v1\n+v3\n"), "{range}");
    assert!(!range.contains("dirty.txt"), "{range}");
    assert_eq!(ops_count(&sor.work()), before_ops);

    let single = stdout_str(&sor.run(["diff", "-r", third]));
    assert!(single.contains("-v2\n+v3\n"), "{single}");
    assert_eq!(ops_count(&sor.work()), before_ops);

    let shown = stdout_str(&sor.run(["show", third]));
    assert!(shown.contains("third"), "{shown}");
    assert!(shown.contains("-v2\n+v3\n"), "{shown}");
    assert_eq!(ops_count(&sor.work()), before_ops);

    let shown_stat = stdout_str(&sor.run(["show", third, "--stat"]));
    assert!(shown_stat.contains("file.txt"), "{shown_stat}");
    assert!(
        shown_stat.contains("1 file changed, 1 insertion(+), 1 deletion(-)"),
        "{shown_stat}"
    );
    assert_eq!(ops_count(&sor.work()), before_ops);

    // Default `ord show` inspects `@` read-only.
    let shown_at = stdout_str(&sor.run(["show"]));
    assert!(!shown_at.is_empty());
    assert_eq!(ops_count(&sor.work()), before_ops);
}

#[test]
fn log_patch_and_stat_render_history_and_reject_ops_combination() {
    let sor = Sor::new("log-patch-stat");
    stdout_str(&sor.run(["init"]));

    write_file(&sor.work(), "alpha.txt", b"one\n");
    stdout_str(&sor.run(["save", "-m", "add alpha"]));

    write_file(&sor.work(), "alpha.txt", b"one\ntwo\n");
    stdout_str(&sor.run(["save", "-m", "edit alpha"]));

    let before_ops = ops_count(&sor.work());

    let log_p = stdout_str(&sor.run(["log", "-n", "3", "-p"]));
    assert!(log_p.contains("edit alpha"), "{log_p}");
    assert!(log_p.contains("+two\n"), "{log_p}");
    assert!(log_p.contains("add alpha"), "{log_p}");
    assert!(log_p.contains("+one\n"), "{log_p}");
    assert_eq!(ops_count(&sor.work()), before_ops);

    let log_stat = stdout_str(&sor.run(["log", "-n", "3", "--stat"]));
    assert!(log_stat.contains("edit alpha"), "{log_stat}");
    assert!(
        log_stat.contains("1 file changed, 1 insertion(+)"),
        "{log_stat}"
    );
    assert_eq!(ops_count(&sor.work()), before_ops);

    // Combining --ops with -p or --stat is a usage error (exit 2).
    for bad in [
        &["log", "--ops", "-p"][..],
        &["log", "--ops", "--stat"][..],
        &["log", "--ops", "-U", "1"][..],
    ] {
        let out = sor.run(bad);
        assert_eq!(out.status.code(), Some(2), "ord {bad:?}");
    }
}

#[test]
fn undo_run_patch_and_stat_preview_before_confirmation_and_respect_decline() {
    let sor = Sor::new("undo-run-patch");
    stdout_str(&sor.run(["init"]));

    write_file(&sor.work(), "app.txt", b"base\n");
    stdout_str(&sor.run(["save", "-m", "base"]));

    // Run a command under `ord agent` that modifies app.txt and adds agent.txt.
    let agent_out = sor.run([
        "agent",
        "--name",
        "bot",
        "--hours",
        "1",
        "--",
        "sh",
        "-c",
        "printf 'base\\nagent-line\\n' > app.txt && printf 'new-by-agent\\n' > agent.txt",
    ]);
    stdout_str(&agent_out);

    // Find the run prefix from `ord log --ops`.
    let ops_out = stdout_str(&sor.run(["log", "--ops"]));
    let run_prefix = ops_out
        .lines()
        .find_map(|line| {
            let idx = line.find("agent ")?;
            line[idx + "agent ".len()..].split_whitespace().next()
        })
        .expect("agent run in op log")
        .to_owned();

    // Without --yes off-terminal: renders hunks and exits with code 1 (NeedsYes),
    // leaving the working copy untouched.
    let preview = sor.run(["undo", "--run", &run_prefix, "--patch"]);
    assert_eq!(preview.status.code(), Some(1));
    let preview_stdout = String::from_utf8(preview.stdout).unwrap();
    assert!(
        preview_stdout.contains("revert app.txt"),
        "{preview_stdout}"
    );
    assert!(
        preview_stdout.contains("remove agent.txt"),
        "{preview_stdout}"
    );
    assert!(preview_stdout.contains("-agent-line\n"), "{preview_stdout}");
    assert!(
        preview_stdout.contains("-new-by-agent\n"),
        "{preview_stdout}"
    );
    // Working copy must remain unchanged since confirmation was declined.
    assert_eq!(
        fs::read(sor.work().join("app.txt")).unwrap(),
        b"base\nagent-line\n"
    );
    assert!(sor.work().join("agent.txt").exists());

    // --stat preview without --yes also leaves working copy unchanged.
    let stat_preview = sor.run(["undo", "--run", &run_prefix, "--stat"]);
    assert_eq!(stat_preview.status.code(), Some(1));
    let stat_stdout = String::from_utf8(stat_preview.stdout).unwrap();
    assert!(
        stat_stdout.contains("2 files changed, 2 deletions(-)"),
        "{stat_stdout}"
    );
    assert!(sor.work().join("agent.txt").exists());

    // Confirm with --yes applies the undo.
    let applied = stdout_str(&sor.run(["undo", "--run", &run_prefix, "--patch", "--yes"]));
    assert!(applied.contains("undid agent run"), "{applied}");
    assert_eq!(fs::read(sor.work().join("app.txt")).unwrap(), b"base\n");
    assert!(!sor.work().join("agent.txt").exists());
}

#[test]
fn diff_handles_binary_empty_trees_mode_flips_and_symlinks() {
    let sor = Sor::new("diff-edge-cases");
    stdout_str(&sor.run(["init"]));

    // Empty tree diff right after init succeeds with empty output.
    let empty_diff = stdout_str(&sor.run(["diff"]));
    assert!(empty_diff.is_empty(), "{empty_diff}");

    // Binary file.
    write_file(&sor.work(), "data.bin", b"\x00\x01\x02\x1b[31m");
    let bin_diff = stdout_str(&sor.run(["diff"]));
    assert!(
        bin_diff.contains("Binary files /dev/null and b/data.bin differ"),
        "{bin_diff}"
    );
    assert!(!bin_diff.contains('\x1b'), "{bin_diff}");

    stdout_str(&sor.run(["save", "-m", "add bin"]));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        // Executable mode flip.
        write_file(&sor.work(), "script.sh", b"#!/bin/sh\necho ok\n");
        stdout_str(&sor.run(["save", "-m", "add script"]));

        let script_path = sor.work().join("script.sh");
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
        let mode_diff = stdout_str(&sor.run(["diff"]));
        assert!(
            mode_diff.contains("old mode 100644\nnew mode 100755\n"),
            "{mode_diff}"
        );
        assert!(!mode_diff.contains("@@"), "{mode_diff}");

        // Symlink creation.
        symlink("script.sh", sor.work().join("link")).unwrap();
        let sym_diff = stdout_str(&sor.run(["diff", "link"]));
        assert!(sym_diff.contains("new file mode 120000\n"), "{sym_diff}");
        assert!(sym_diff.contains("+symlink -> script.sh\n"), "{sym_diff}");
    }
}

#[test]
fn diff_show_and_undo_flag_usage_errors_exit_2() {
    let sor = Sor::new("diff-usage");
    for bad in [
        &["diff", "-r", "@", "--from", "@-"][..],
        &["diff", "--stat", "--name-status"][..],
        &["show", "--stat", "--name-status"][..],
        &["undo", "--patch"][..],
        &["undo", "--stat"][..],
    ] {
        let out = sor.run(bad);
        assert_eq!(out.status.code(), Some(2), "ord {bad:?}");
    }
}

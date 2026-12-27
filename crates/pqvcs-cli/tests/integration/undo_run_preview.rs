//! CLI integration tests for `ord undo --run` styled previews, `--stat`/`--patch`
//! inspection, interactive `s`/`d` confirmation loops, and post-undo conflict hints.

use crate::undo_run::{run_hex_prefix, standard_run, undo_yes};
use pqvcs_cli_test_support::{init_repo, OrdHarness};

#[test]
fn undo_run_dry_run_stat_patch_and_color_preview() {
    let ord = OrdHarness::shared("undo-run-stat-patch-color");
    init_repo(&ord);
    let info = standard_run(&ord, [0x75; 16]);
    let prefix = run_hex_prefix(&info);

    // Plain --dry-run --stat emits zero ANSI bytes and includes diffstat + summary.
    let stat_out = ord.run(["undo", "--run", &prefix, "--dry-run", "--stat"]);
    assert_eq!(
        stat_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&stat_out.stderr)
    );
    let stat_text = String::from_utf8(stat_out.stdout).unwrap();
    assert!(!stat_text.contains('\x1b'), "{stat_text}");
    assert!(stat_text.contains("revert revert.txt\n"), "{stat_text}");
    assert!(stat_text.contains("D added.txt"), "{stat_text}");
    assert!(stat_text.contains("A removed.txt"), "{stat_text}");
    assert!(stat_text.contains("M revert.txt"), "{stat_text}");
    assert!(stat_text.contains("5 files changed,"), "{stat_text}");

    // --dry-run --patch emits unified diff hunks.
    let patch_out = ord.run(["undo", "--run", &prefix, "--dry-run", "--patch"]);
    assert_eq!(
        patch_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&patch_out.stderr)
    );
    let patch_text = String::from_utf8(patch_out.stdout).unwrap();
    assert!(!patch_text.contains('\x1b'), "{patch_text}");
    assert!(
        patch_text.contains("diff --ord a/revert.txt b/revert.txt\n"),
        "{patch_text}"
    );
    assert!(
        patch_text.contains("-agent revert\n+before revert\n"),
        "{patch_text}"
    );

    // --color=always styles both preview action verbs and stat/patch output.
    let color_out = ord.run([
        "--color=always",
        "undo",
        "--run",
        &prefix,
        "--dry-run",
        "--stat",
        "--patch",
    ]);
    assert_eq!(
        color_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&color_out.stderr)
    );
    let color_text = String::from_utf8(color_out.stdout).unwrap();
    assert!(
        color_text.contains("\x1b[33mrevert\x1b[0m revert.txt\n"),
        "{color_text}"
    );
    assert!(
        color_text.contains("\x1b[31mremove\x1b[0m added.txt\n"),
        "{color_text}"
    );
    assert!(
        color_text.contains("\x1b[32mrestore\x1b[0m removed.txt\n"),
        "{color_text}"
    );
    assert!(
        color_text.contains("\x1b[1;31mconflict\x1b[0m conflict.txt\n"),
        "{color_text}"
    );
    assert!(
        color_text.contains("diff --ord a/revert.txt b/revert.txt"),
        "{color_text}"
    );
}

#[test]
fn undo_run_conflict_hints_surface_interactive_resolve_and_show() {
    let ord = OrdHarness::shared("undo-run-conflict-hints");
    init_repo(&ord);
    let info = standard_run(&ord, [0x76; 16]);
    let prefix = run_hex_prefix(&info);

    let out = undo_yes(&ord, &prefix);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("'ord resolve'"), "{stdout}");
    assert!(stdout.contains("'ord resolve --show'"), "{stdout}");
    assert!(stdout.contains("'ord resolve --list'"), "{stdout}");
    assert!(
        stdout.contains("'ord resolve --mark-resolved <path>'"),
        "{stdout}"
    );
    assert!(
        stdout.contains("'ord resolve --take <side> <path>'"),
        "{stdout}"
    );
    assert!(stdout.contains("'ord save'"), "{stdout}");
}

#[test]
fn undo_run_cli_subprocess_smoke_applies_undo_with_yes() {
    use pqvcs_cli_test_support::read_work;
    use pqvcs_kernel::record::op_type;

    use crate::undo_run::operations;

    let ord = OrdHarness::shared("undo-run-cli-smoke");
    init_repo(&ord);
    let info = standard_run(&ord, [0x78; 16]);
    let prefix = run_hex_prefix(&info);

    let out = ord.run(["undo", "--run", &prefix, "--yes"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo --run --yes failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(read_work(&ord, "revert.txt"), b"before revert\n");
    assert_eq!(read_work(&ord, "removed.txt"), b"bring me back\n");
    assert!(!ord.work().join("added.txt").exists());
    assert_eq!(
        operations(&ord).last().map(|op| op.op_type),
        Some(op_type::UNDO_RUN)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn terminal_question_inspects_stat_and_diff_before_declining() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use crate::undo_run::{operations, shell_quote};

    let ord = OrdHarness::shared("undo-run-tty-inspect");
    init_repo(&ord);
    let info = standard_run(&ord, [0x77; 16]);
    let count = operations(&ord).len();
    let command_text = format!(
        "cd {} && {} undo --run {}",
        shell_quote(&ord.work().to_string_lossy()),
        shell_quote(&pqvcs_cli_test_support::binary().to_string_lossy()),
        shell_quote(&run_hex_prefix(&info)),
    );
    let spawned = Command::new("script")
        .args(["-q", "-e", "-c", &command_text, "/dev/null"])
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => panic!("could not start script: {e}"),
    };
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"s\nd\nn\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Undo these changes? [y/N/d/s]"), "{text}");
    assert!(text.contains("5 files changed,"), "{text}");
    assert!(
        text.contains("diff --ord a/revert.txt b/revert.txt"),
        "{text}"
    );
    assert!(text.contains("not undoing; no changes applied"), "{text}");
    assert_eq!(operations(&ord).len(), count);
}

//! Color styling and quiet-mode parity tests for `ord shelve`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli::term::strip_ansi;
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, stdout, write_work as write, OrdHarness,
};

use super::save;

#[test]
fn shelve_styling_parity_empty_hint_and_quiet_mode() {
    let ord = OrdHarness::shared("shelve-style-parity");
    init_repo(&ord);
    write(&ord, "f.txt", b"v1\n");
    save(&ord, "base");

    // Empty list emits dim empty-state hint with strip_ansi(colored) == plain.
    let empty_plain = stdout(&ok(ord.run_in_process(["--color=never", "shelve", "list"])));
    let empty_color = stdout(&ok(ord.run_in_process([
        "--color=always",
        "shelve",
        "list",
    ])));
    assert_eq!(empty_plain, "no stashes\n");
    assert!(empty_color.contains('\x1b'));
    assert_eq!(strip_ansi(&empty_color), empty_plain);

    write(&ord, "f.txt", b"v2\n");
    write(&ord, "g.txt", b"new\n");
    let push_color = stdout(&ok(ord.run_in_process([
        "--color=always",
        "shelve",
        "push",
        "styled-shelf",
        "-m",
        "wip \x1b[31mred\x1b[0m",
    ])));
    assert!(push_color.contains('\x1b'));
    assert!(!push_color.contains("\x1b[31mred"));
    assert!(strip_ansi(&push_color).contains("[styled-shelf]:"));

    // List renders styled names, timestamps, file counts, and matches plain when stripped.
    let list_plain = stdout(&ok(ord.run_in_process([
        "--color=never",
        "--time=utc",
        "shelve",
        "list",
    ])));
    let list_color = stdout(&ok(ord.run_in_process([
        "--color=always",
        "--time=utc",
        "shelve",
        "list",
    ])));
    assert!(list_color.contains('\x1b'));
    assert!(!list_plain.contains('\x1b'));
    assert_eq!(strip_ansi(&list_color), list_plain);
    assert!(list_plain.contains("2 files"), "{list_plain}");

    // Show renders styled headers and matches plain when stripped.
    let show_plain = stdout(&ok(ord.run_in_process([
        "--color=never",
        "--time=utc",
        "shelve",
        "show",
        "styled-shelf",
        "--stat",
    ])));
    let show_color = stdout(&ok(ord.run_in_process([
        "--color=always",
        "--time=utc",
        "shelve",
        "show",
        "styled-shelf",
        "--stat",
    ])));
    assert!(show_color.contains('\x1b'));
    assert!(!show_plain.contains('\x1b'));
    assert_eq!(strip_ansi(&show_color), show_plain);
    assert!(
        show_plain.contains("Stash:    stash@{0} (styled-shelf)"),
        "{show_plain}"
    );

    // Quiet mode suppresses human mutation output.
    let drop_quiet = stdout(&ok(ord.run_in_process([
        "--quiet",
        "shelve",
        "drop",
        "styled-shelf",
    ])));
    assert!(drop_quiet.is_empty(), "quiet drop stdout={drop_quiet}");
}

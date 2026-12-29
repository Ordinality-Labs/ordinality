use super::{format_rebase_dry_run_summary, format_rebase_summary};
use crate::term::{strip_ansi, Style};

#[test]
fn format_rebase_summary_preserves_parity_and_escapes_paths() {
    let paths = vec![b"conflict.txt".to_vec(), b"dir/\x1b[31mbad\n.rs".to_vec()];

    let plain = format_rebase_summary(2, &paths, Style::plain());
    let colored = format_rebase_summary(2, &paths, Style::colored());

    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert_eq!(
        plain,
        concat!(
            "rebased 2 revisions\n",
            "auto-resolved conflict.txt from cache\n",
            "auto-resolved dir/\\x1b[31mbad\\x0a.rs from cache\n",
        )
    );

    let single_plain = format_rebase_summary(1, &[], Style::plain());
    let single_colored = format_rebase_summary(1, &[], Style::colored());
    assert_eq!(single_plain, "rebased 1 revision\n");
    assert_eq!(strip_ansi(&single_colored), single_plain);
}

#[test]
fn format_rebase_dry_run_summary_preserves_parity_and_escapes_paths() {
    let paths = vec![b"src/\x1b[33mfile.txt".to_vec()];

    let plain = format_rebase_dry_run_summary(1, &paths, Style::plain());
    let colored = format_rebase_dry_run_summary(1, &paths, Style::colored());

    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert_eq!(
        plain,
        concat!(
            "would rebase 1 revision\n",
            "would auto-resolve src/\\x1b[33mfile.txt from cache\n",
        )
    );

    let multi_plain = format_rebase_dry_run_summary(3, &[], Style::plain());
    let multi_colored = format_rebase_dry_run_summary(3, &[], Style::colored());
    assert_eq!(multi_plain, "would rebase 3 revisions\n");
    assert_eq!(strip_ansi(&multi_colored), multi_plain);
}

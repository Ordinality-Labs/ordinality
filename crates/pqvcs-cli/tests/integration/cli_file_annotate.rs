//! Integration tests for `ord file annotate` and `ord blame` Unicode width alignment.

use pqvcs_cli::display::display_width;
use pqvcs_kernel::history::{ChangeId, EntryKind};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{stderr, stdout};

#[test]
fn annotate_and_blame_align_non_ascii_and_wide_signers_by_display_width() {
    let mut b = Built::new_default("file-annotate-unicode-width");
    let accented = b.agent([0x11; 16], "café".as_bytes());
    let wide_cjk = b.agent([0x22; 16], "日本語".as_bytes());
    let combining = b.agent([0x33; 16], "e\u{0301}".as_bytes());

    let b1 = b.blob(b"line 1\n");
    let t1 = b.tree(&[(b"align.txt", EntryKind::File, &b1)]);
    let r1 = b.change_with_parents(ChangeId([51; 16]), &[], &t1, b"you", 1_700_000_000_000);
    b.record_wc(By::You, op_type::INIT, &r1);

    let b2 = b.blob(b"line 1\nline 2\n");
    let t2 = b.tree(&[(b"align.txt", EntryKind::File, &b2)]);
    let r2 = b.change_with_parents(
        ChangeId([52; 16]),
        &[&r1],
        &t2,
        b"accented",
        1_700_000_010_000,
    );
    b.record_wc(accented, op_type::SNAPSHOT, &r2);

    let b3 = b.blob(b"line 1\nline 2\nline 3\n");
    let t3 = b.tree(&[(b"align.txt", EntryKind::File, &b3)]);
    let r3 = b.change_with_parents(ChangeId([53; 16]), &[&r2], &t3, b"cjk", 1_700_000_020_000);
    b.record_wc(wide_cjk, op_type::SNAPSHOT, &r3);

    let b4 = b.blob(b"line 1\nline 2\nline 3\nline 4\n");
    let t4 = b.tree(&[(b"align.txt", EntryKind::File, &b4)]);
    let r4 = b.change_with_parents(
        ChangeId([54; 16]),
        &[&r3],
        &t4,
        b"combining",
        1_700_000_030_000,
    );
    b.record_wc(combining, op_type::SNAPSHOT, &r4);

    let r4_prefix = hex::encode(r4.digest())[..12].to_owned();
    let ord = b.finish();
    let annotate = ord.run_in_process([
        "--color=never",
        "file",
        "annotate",
        "-r",
        &r4_prefix,
        "align.txt",
    ]);
    assert_eq!(annotate.status.code(), Some(0), "{}", stderr(&annotate));
    let blame = ord.run_in_process(["--color=never", "blame", "-r", &r4_prefix, "align.txt"]);
    assert_eq!(blame.status.code(), Some(0), "{}", stderr(&blame));
    assert_eq!(annotate.stdout, blame.stdout);

    let text = stdout(&annotate);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[1].contains("agent 11111111 café"), "{}", lines[1]);
    assert!(lines[2].contains("agent 22222222 日本語"), "{}", lines[2]);
    assert!(
        lines[3].contains("agent 33333333 e\u{0301}"),
        "{}",
        lines[3]
    );

    // Every line's `N: content` separator must begin at the exact same terminal column.
    let colon_columns: Vec<usize> = lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            let marker = format!(" {}: ", idx + 1);
            let pos = line
                .find(&marker)
                .unwrap_or_else(|| panic!("missing marker `{marker}` in `{line}`"));
            display_width(&line[..pos])
        })
        .collect();
    assert!(
        colon_columns.windows(2).all(|w| w[0] == w[1]),
        "signer column widths misaligned: {colon_columns:?}\n{text}"
    );
}

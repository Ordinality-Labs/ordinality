//! Unit tests for semantic styling of `ord restore` human output.

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;

use super::render_restore;
use crate::term::{strip_ansi, Style};
use crate::wc::checkout::{CheckoutReport, Rescue};

fn assert_style_parity(plain: &str, colored: &str, expected_plain: &str) {
    assert_eq!(plain, expected_plain);
    assert!(
        !plain.contains('\x1b'),
        "plain output must contain zero ANSI escape bytes: {plain:?}"
    );
    assert!(
        colored.contains("\x1b["),
        "colored output must contain ANSI styling: {colored:?}"
    );
    assert_eq!(strip_ansi(colored), plain);
}

#[test]
fn render_restore_empty_paths_and_root_entry_parity() {
    let report = CheckoutReport::default();

    let plain_all = render_restore(&[], &report, Style::plain());
    let colored_all = render_restore(&[], &report, Style::colored());
    assert_style_parity(&plain_all, &colored_all, "restored all paths\n");
    assert!(colored_all.contains(&Style::colored().ok("restored")));

    let plain_root = render_restore(&[Vec::new()], &report, Style::plain());
    let colored_root = render_restore(&[Vec::new()], &report, Style::colored());
    assert_style_parity(&plain_root, &colored_root, "restored .\n");
    assert!(colored_root.contains(&Style::colored().ok("restored")));
    assert!(colored_root.contains(&Style::colored().path(".")));
}

#[test]
fn render_restore_paths_and_checkout_report_notices_parity() {
    let change_id = ChangeId([0xcd; 16]);
    let change_short: String = change_id.render().chars().take(8).collect();
    let report = CheckoutReport {
        rescues: vec![Rescue {
            op: ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-op"),
            revision: ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-rev"),
            change: change_id,
            paths: vec![b"a.rs".to_vec(), b"b.rs".to_vec()],
        }],
        unmaterialized: vec![b"dir/unmat\x1b[31m.txt".to_vec()],
        pending: vec![b"dir/pend\x1b[32m.txt".to_vec()],
        ..CheckoutReport::default()
    };
    let paths = vec![b"src/lib.rs".to_vec(), b"weird\x1b[33mfile.rs".to_vec()];

    let plain = render_restore(&paths, &report, Style::plain());
    let colored = render_restore(&paths, &report, Style::colored());
    let expected = format!(
        "restored src/lib.rs\n\
         restored weird\\x1b[33mfile.rs\n\
         rescued 2 files into {change_short}\n\
         unmaterialized dir/unmat\\x1b[31m.txt\n\
         pending dir/pend\\x1b[32m.txt\n"
    );
    assert_style_parity(&plain, &colored, &expected);
    assert!(colored.contains(&Style::colored().ok("restored")));
    assert!(colored.contains(&Style::colored().path("src/lib.rs")));
    assert!(colored.contains(&Style::colored().path("weird\\x1b[33mfile.rs")));
    assert!(colored.contains(&Style::colored().warning("rescued")));
    assert!(colored.contains(&Style::colored().change_id_unique(&change_short)));
    assert!(colored.contains(&Style::colored().warning("unmaterialized")));
    assert!(colored.contains(&Style::colored().path("dir/unmat\\x1b[31m.txt")));
    assert!(colored.contains(&Style::colored().dim("pending")));
    assert!(colored.contains(&Style::colored().path("dir/pend\\x1b[32m.txt")));
}

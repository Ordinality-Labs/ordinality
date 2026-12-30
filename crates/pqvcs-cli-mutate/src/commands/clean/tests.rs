use std::path::PathBuf;

use super::{render_clean_human, total_candidate_bytes, CleanCandidate, CleanReason};
use crate::term::{strip_ansi, Style};

fn candidate(rel_path: &[u8], is_dir: bool, reason: CleanReason, bytes: u64) -> CleanCandidate {
    CleanCandidate {
        rel_path: rel_path.to_vec(),
        disk_path: PathBuf::from("unused"),
        is_dir,
        reason,
        bytes,
    }
}

fn assert_parity(dry_run: bool, candidates: &[CleanCandidate], expected_plain: &str) {
    let plain = render_clean_human(dry_run, candidates, Style::plain());
    let colored = render_clean_human(dry_run, candidates, Style::colored());
    assert_eq!(plain, expected_plain);
    assert!(!plain.contains('\x1b'), "plain contained ESC: {plain:?}");
    assert!(
        colored.contains("\x1b["),
        "colored missing ANSI SGR: {colored:?}"
    );
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn render_clean_human_empty_state_parity() {
    assert_parity(true, &[], "nothing to clean\n");
    assert_parity(false, &[], "nothing to clean\n");
}

#[test]
fn render_clean_human_dry_run_and_force_parity() {
    let candidates = vec![
        candidate(b"big.bin", false, CleanReason::TooLarge, 2048),
        candidate(b"build", true, CleanReason::Ignored, 1536),
    ];

    assert_parity(
        true,
        &candidates,
        "would remove big.bin (too_large) 2 KiB\n\
         would remove build/ (ignored) 1.5 KiB\n\
         reclaimable: 3.5 KiB (2 paths)\n\
         hint: re-run with --force to delete these paths\n",
    );

    assert_parity(
        false,
        &candidates,
        "removed big.bin (too_large) 2 KiB\n\
         removed build/ (ignored) 1.5 KiB\n\
         reclaimed: 3.5 KiB (2 paths)\n",
    );

    let single = vec![candidate(b"debug.log", false, CleanReason::Ignored, 42)];
    assert_parity(
        false,
        &single,
        "removed debug.log (ignored) 42 B\n\
         reclaimed: 42 B (1 path)\n",
    );
}

#[test]
fn render_clean_human_escapes_control_sequences_in_untrusted_paths() {
    let candidates = vec![candidate(
        b"evil\x1b[31m\npath.log",
        false,
        CleanReason::Ignored,
        12,
    )];
    let plain = render_clean_human(true, &candidates, Style::plain());
    let colored = render_clean_human(true, &candidates, Style::colored());

    assert_eq!(
        plain,
        "would remove evil\\x1b[31m\\x0apath.log (ignored) 12 B\n\
         reclaimable: 12 B (1 path)\n\
         hint: re-run with --force to delete these paths\n"
    );
    assert!(!plain.contains('\x1b'));
    assert!(!colored.contains("evil\x1b[31m"));
    assert!(colored.contains("evil\\x1b[31m\\x0apath.log"));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn total_candidate_bytes_saturates_without_overflow() {
    let candidates = vec![
        candidate(b"a", false, CleanReason::Ignored, u64::MAX),
        candidate(b"b", true, CleanReason::Ignored, 1024),
    ];
    assert_eq!(total_candidate_bytes(&candidates), u64::MAX);
}

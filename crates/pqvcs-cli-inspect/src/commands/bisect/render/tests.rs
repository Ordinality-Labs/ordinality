use super::super::{CandidateSummary, CulpritReport};
use super::{render_json, render_text, BisectOutput, Style};
use crate::term::strip_ansi;

fn base_output(state_label: &'static str, action: &'static str) -> BisectOutput {
    BisectOutput {
        action,
        command_name: "bisect",
        active: state_label != "inactive" && state_label != "reset",
        state_label,
        original_revision: None,
        bad: None,
        good: Vec::new(),
        skipped: Vec::new(),
        paths: Vec::new(),
        current: None,
        remaining_candidates: 0,
        estimated_steps: 0,
        steps: Vec::new(),
        culprit: None,
        ambiguous_candidates: Vec::new(),
    }
}

fn assert_style_parity(output: &BisectOutput) -> (String, String) {
    let plain = render_text(output, Style::plain());
    let colored = render_text(output, Style::colored());
    assert!(
        !plain.contains('\x1b'),
        "plain output must not contain ANSI escapes: {plain:?}"
    );
    assert!(
        colored.contains("\x1b["),
        "colored output must contain ANSI escapes: {colored:?}"
    );
    assert_eq!(strip_ansi(&colored), plain);
    (plain, colored)
}

#[test]
fn render_text_inactive_and_reset_states() {
    let inactive = base_output("inactive", "status");
    let (plain, _) = assert_style_parity(&inactive);
    assert_eq!(plain, "no bisect session is active\n");

    let mut reset_with_orig = base_output("reset", "reset");
    reset_with_orig.original_revision = Some("sha384:0123456789abcdef0123456789abcdef".into());
    let (plain_orig, _) = assert_style_parity(&reset_with_orig);
    assert!(plain_orig.contains("bisect reset: restored working copy to 0123456789ab"));

    let reset_no_orig = base_output("reset", "reset");
    let (plain_no_orig, _) = assert_style_parity(&reset_no_orig);
    assert!(plain_no_orig.starts_with("bisect reset: removed "));
}

#[test]
fn render_text_isolated_verified_and_unverified() {
    let mut isolated = base_output("isolated", "bad");
    isolated.culprit = Some(CulpritReport {
        revision: "sha384:abcdef0123456789abcdef".into(),
        revision_prefix: "abcdef012345".into(),
        change_id: "chg_0123456789abcdef".into(),
        change_id_prefix: "chg_0123".into(),
        description: "introduce regression".into(),
        signer_key_id: Some("deadbeef01234567".into()),
        signer_key_prefix: Some("deadbeef0123".into()),
        run_id: Some("run1234567890".into()),
        run_id_prefix: Some("run12345".into()),
        workload: Some("claude-code".into()),
        verified: true,
        undo_hint: Some("ord undo --run run12345".into()),
    });
    let (plain, colored) = assert_style_parity(&isolated);
    assert!(plain.contains("first bad revision: abcdef012345 (change chg_0123)"));
    assert!(plain.contains("(verified: yes)"));
    assert!(colored.contains(&Style::colored().ok("yes")));

    isolated.culprit.as_mut().unwrap().verified = false;
    isolated.culprit.as_mut().unwrap().workload = None;
    let (plain_unv, colored_unv) = assert_style_parity(&isolated);
    assert!(plain_unv.contains("(verified: no)"));
    assert!(colored_unv.contains(&Style::colored().conflict("no")));
}

#[test]
fn render_text_ambiguous_and_active_status() {
    let mut ambiguous = base_output("ambiguous", "skip");
    ambiguous.ambiguous_candidates = vec![
        "sha384:1111222233334444".into(),
        "sha384:5555666677778888".into(),
    ];
    let (plain_amb, _) = assert_style_parity(&ambiguous);
    assert!(plain_amb.contains("2 possible culprit revisions"));

    let mut active = base_output("in_progress", "status");
    active.original_revision = Some("sha384:aaaa1111bbbb2222".into());
    active.bad = Some("sha384:cccc3333dddd4444".into());
    active.good = vec!["sha384:eeee5555ffff6666".into()];
    active.skipped = vec!["sha384:9999888877776666".into()];
    active.remaining_candidates = 3;
    active.estimated_steps = 2;
    active.current = Some(CandidateSummary {
        revision: "sha384:1234567890abcdef".into(),
        revision_prefix: "1234567890ab".into(),
        change_id: "chg_abcdef01".into(),
        change_id_prefix: "chg_abcd".into(),
        description: String::new(),
    });
    let (plain_active, colored_active) = assert_style_parity(&active);
    assert!(plain_active.contains("bisect session in progress"));
    assert!(plain_active.contains("(no description)"));
    assert!(!plain_active.contains("paths:"));
    assert!(colored_active.contains(&Style::colored().conflict("bad:")));
    assert!(colored_active.contains(&Style::colored().ok("good:")));
    assert!(colored_active.contains(&Style::colored().warning("skipped:")));
}

#[test]
fn render_text_and_json_include_active_paths() {
    let mut active = base_output("in_progress", "status");
    active.original_revision = Some("sha384:aaaa1111bbbb2222".into());
    active.bad = Some("sha384:cccc3333dddd4444".into());
    active.good = vec!["sha384:eeee5555ffff6666".into()];
    active.paths = vec!["crates/a/src/lib.rs".into(), "crates/b".into()];
    active.remaining_candidates = 2;
    active.estimated_steps = 2;
    active.current = Some(CandidateSummary {
        revision: "sha384:1234567890abcdef".into(),
        revision_prefix: "1234567890ab".into(),
        change_id: "chg_abcdef01".into(),
        change_id_prefix: "chg_abcd".into(),
        description: "modify crate a".into(),
    });

    let (plain, colored) = assert_style_parity(&active);
    assert!(
        plain.contains("  paths: crates/a/src/lib.rs, crates/b\n"),
        "expected paths line in status text:\n{plain}"
    );
    assert!(colored.contains(&Style::colored().header("paths:")));

    let json_out = render_json(&active);
    assert!(
        json_out.contains(r#""paths":["crates/a/src/lib.rs","crates/b"]"#),
        "expected paths array in JSON output:\n{json_out}"
    );
}

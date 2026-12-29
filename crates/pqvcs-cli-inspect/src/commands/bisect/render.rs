//! Text and JSON output rendering for `ord bisect`.

use std::fmt::Write as _;

use super::super::log::{prefix, print, HEX_PREFIX};
use super::super::RunContext;
use super::{state, BisectOutput};
use crate::error::CliError;
use crate::json::{self, Json};
use crate::term::Style;

/// JSON payload schema string for all `ord bisect --json` responses.
const BISECT_JSON_SCHEMA: &str = "pqvcs/bisect/v1";

pub(super) fn emit_output(output: &BisectOutput, ctx: &RunContext) -> Result<(), CliError> {
    let rendered = if ctx.is_json() {
        render_json(output)
    } else {
        render_text(output, ctx.presentation().style())
    };
    print(&rendered, ctx)
}

fn render_text(out: &BisectOutput, style: Style) -> String {
    let mut s = String::new();
    match out.state_label {
        "inactive" => {
            let _ = writeln!(s, "{}", style.dim("no bisect session is active"));
        }
        "reset" => {
            if let Some(orig) = &out.original_revision {
                let _ = writeln!(
                    s,
                    "{} restored working copy to {} and removed {}",
                    style.ok("bisect reset:"),
                    style.revision_id_unique(&short_rev_id(orig)),
                    style.dim(state::STATE_FILE)
                );
            } else {
                let _ = writeln!(
                    s,
                    "{} removed {}",
                    style.ok("bisect reset:"),
                    style.dim(state::STATE_FILE)
                );
            }
        }
        "isolated" => {
            if let Some(culprit) = &out.culprit {
                let _ = writeln!(
                    s,
                    "{} {} (change {})",
                    style.conflict("first bad revision:"),
                    style.revision_id_unique(&culprit.revision_prefix),
                    style.change_id_unique(&culprit.change_id_prefix)
                );
                let _ = writeln!(
                    s,
                    "  {} {}",
                    style.header("revision:"),
                    style.dim(&culprit.revision)
                );
                let _ = writeln!(
                    s,
                    "  {} {}",
                    style.header("change:"),
                    style.dim(&culprit.change_id)
                );
                if !culprit.description.is_empty() {
                    let _ = writeln!(
                        s,
                        "  {} {}",
                        style.header("description:"),
                        culprit.description
                    );
                }
                if let Some(key) = &culprit.signer_key_id {
                    let verified = if culprit.verified {
                        style.ok("yes")
                    } else {
                        style.conflict("no")
                    };
                    let _ = writeln!(
                        s,
                        "  {} {} (verified: {verified})",
                        style.header("signer:"),
                        style.dim(key),
                    );
                }
                if let Some(run_id) = &culprit.run_id {
                    if let Some(wl) = &culprit.workload {
                        let _ = writeln!(
                            s,
                            "  {} {} (workload: {wl})",
                            style.header("agent run:"),
                            style.signer_agent(run_id)
                        );
                    } else {
                        let _ = writeln!(
                            s,
                            "  {} {}",
                            style.header("agent run:"),
                            style.signer_agent(run_id)
                        );
                    }
                }
                if let Some(hint) = &culprit.undo_hint {
                    let line = format!("hint: run '{hint}' after 'ord bisect reset'");
                    let _ = writeln!(s, "  {}", style.dim(&line));
                }
                let _ = writeln!(
                    s,
                    "{}",
                    style.dim("run 'ord bisect reset' to return to your original working copy")
                );
            }
        }
        "ambiguous" => {
            let _ = writeln!(
                s,
                "{} all remaining testable candidates were skipped ({} possible culprit revisions):",
                style.warning("bisect cannot narrow further:"),
                out.ambiguous_candidates.len()
            );
            for rev in &out.ambiguous_candidates {
                let _ = writeln!(s, "  {}", style.revision_id_unique(&short_rev_id(rev)));
            }
            let _ = writeln!(
                s,
                "{}",
                style.dim("run 'ord bisect reset' to return to your original working copy")
            );
        }
        _ => {
            if out.action == "status" {
                let _ = writeln!(s, "{}", style.header("bisect session in progress"));
                if let Some(orig) = &out.original_revision {
                    let _ = writeln!(
                        s,
                        "  {} {}",
                        style.header("original:"),
                        style.revision_id_unique(&short_rev_id(orig))
                    );
                }
                if let Some(bad) = &out.bad {
                    let _ = writeln!(
                        s,
                        "  {} {}",
                        style.conflict("bad:"),
                        style.revision_id_unique(&short_rev_id(bad))
                    );
                }
                if !out.good.is_empty() {
                    let joined: Vec<String> = out
                        .good
                        .iter()
                        .map(|g| style.revision_id_unique(&short_rev_id(g)))
                        .collect();
                    let _ = writeln!(s, "  {} {}", style.ok("good:"), joined.join(", "));
                }
                if !out.skipped.is_empty() {
                    let joined: Vec<String> = out
                        .skipped
                        .iter()
                        .map(|k| style.revision_id_unique(&short_rev_id(k)))
                        .collect();
                    let _ = writeln!(s, "  {} {}", style.warning("skipped:"), joined.join(", "));
                }
            }
            if let Some(curr) = &out.current {
                let desc = if curr.description.is_empty() {
                    style.dim("(no description)")
                } else {
                    curr.description.clone()
                };
                let est = format!(
                    "(~{} {} remaining)",
                    out.estimated_steps,
                    if out.estimated_steps == 1 {
                        "step"
                    } else {
                        "steps"
                    },
                );
                let _ = writeln!(
                    s,
                    "{} {} testable {} left {}",
                    style.header("bisecting:"),
                    out.remaining_candidates,
                    if out.remaining_candidates == 1 {
                        "revision"
                    } else {
                        "revisions"
                    },
                    style.dim(&est),
                );
                let _ = writeln!(
                    s,
                    "{} {} (change {}): {desc}",
                    style.header("testing"),
                    style.revision_id_unique(&curr.revision_prefix),
                    style.change_id_unique(&curr.change_id_prefix)
                );
            }
        }
    }
    s
}

fn short_rev_id(rendered: &str) -> String {
    let hex_part = rendered
        .split_once(':')
        .map_or(rendered, |(_, digest)| digest);
    prefix(hex_part, HEX_PREFIX).to_owned()
}

fn render_json(out: &BisectOutput) -> String {
    let current_json = match &out.current {
        Some(c) => Json::Object(vec![
            ("revision", Json::text(&c.revision)),
            ("revision_prefix", Json::text(&c.revision_prefix)),
            ("change_id", Json::text(&c.change_id)),
            ("change_id_prefix", Json::text(&c.change_id_prefix)),
            ("description", Json::text(&c.description)),
        ]),
        None => Json::Null,
    };

    let culprit_json = match &out.culprit {
        Some(c) => Json::Object(vec![
            ("revision", Json::text(&c.revision)),
            ("revision_prefix", Json::text(&c.revision_prefix)),
            ("change_id", Json::text(&c.change_id)),
            ("change_id_prefix", Json::text(&c.change_id_prefix)),
            ("description", Json::text(&c.description)),
            ("signer_key_id", Json::opt_text(c.signer_key_id.as_deref())),
            (
                "signer_key_prefix",
                Json::opt_text(c.signer_key_prefix.as_deref()),
            ),
            ("run_id", Json::opt_text(c.run_id.as_deref())),
            ("run_id_prefix", Json::opt_text(c.run_id_prefix.as_deref())),
            ("workload", Json::opt_text(c.workload.as_deref())),
            ("verified", Json::Bool(c.verified)),
            ("undo_hint", Json::opt_text(c.undo_hint.as_deref())),
        ]),
        None => Json::Null,
    };

    let steps_json: Vec<Json> = out
        .steps
        .iter()
        .map(|step| {
            Json::Object(vec![
                ("revision", Json::text(step.revision.render())),
                ("verdict", Json::text(step.verdict.as_str())),
                (
                    "exit_code",
                    match step.exit_code {
                        Some(code) => Json::Signed(code),
                        None => Json::Null,
                    },
                ),
            ])
        })
        .collect();

    let payload = Json::Object(vec![
        ("schema", Json::text(BISECT_JSON_SCHEMA)),
        ("action", Json::text(out.action)),
        ("active", Json::Bool(out.active)),
        ("state", Json::text(out.state_label)),
        (
            "original_revision",
            Json::opt_text(out.original_revision.as_deref()),
        ),
        ("bad", Json::opt_text(out.bad.as_deref())),
        (
            "good",
            Json::Array(out.good.iter().map(Json::text).collect()),
        ),
        (
            "skipped",
            Json::Array(out.skipped.iter().map(Json::text).collect()),
        ),
        ("current", current_json),
        (
            "remaining_candidates",
            Json::Number(u64::try_from(out.remaining_candidates).unwrap_or(u64::MAX)),
        ),
        ("estimated_steps", Json::Number(out.estimated_steps)),
        ("steps", Json::Array(steps_json)),
        ("culprit", culprit_json),
        (
            "ambiguous_candidates",
            Json::Array(out.ambiguous_candidates.iter().map(Json::text).collect()),
        ),
    ]);

    json::success(out.command_name, payload)
}

#[cfg(test)]
mod tests {
    use super::super::{CandidateSummary, CulpritReport};
    use super::{render_text, BisectOutput, Style};

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for ch in chars.by_ref() {
                    if ch == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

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
        assert!(colored_active.contains(&Style::colored().conflict("bad:")));
        assert!(colored_active.contains(&Style::colored().ok("good:")));
        assert!(colored_active.contains(&Style::colored().warning("skipped:")));
    }
}

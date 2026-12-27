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

#[doc(hidden)]
pub fn render_text(out: &BisectOutput, style: Style) -> String {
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

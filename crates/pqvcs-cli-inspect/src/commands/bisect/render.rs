//! Text and JSON output rendering for `ord bisect`.

use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::KernelError;

use super::super::integrate::load_change;
use super::super::log::{
    hex_prefix, prefix, print, read_workload, CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX,
};
use super::super::verify;
use super::super::RunContext;
use super::dag::{BisectPlan, PlanOutcome};
use super::state::{self, BisectState};
use super::{BisectOutput, CandidateSummary, CulpritReport};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, JsonSink, JsonWriter};
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::term::Style;

/// JSON payload schema string for all `ord bisect --json` responses.
const BISECT_JSON_SCHEMA: &str = "pqvcs/bisect/v1";

pub(super) fn build_output(
    repo: &Repo,
    idx: &OpIndex,
    state: &BisectState,
    plan: &BisectPlan,
    action: &'static str,
    command_name: &'static str,
) -> Result<BisectOutput, CliError> {
    let (state_label, current, culprit, ambiguous_candidates) = match &plan.outcome {
        PlanOutcome::NextCandidate(cand) => (
            "in_progress",
            Some(summarize_candidate(repo, cand)?),
            None,
            Vec::new(),
        ),
        PlanOutcome::Culprit(culprit_rev) => (
            "isolated",
            None,
            Some(build_culprit_report(repo, idx, culprit_rev)?),
            Vec::new(),
        ),
        PlanOutcome::Ambiguous(rems) => (
            "ambiguous",
            None,
            None,
            rems.iter().map(ObjectId::render).collect(),
        ),
    };

    Ok(BisectOutput {
        action,
        command_name,
        active: true,
        state_label,
        original_revision: Some(state.original_revision.render()),
        bad: Some(state.bad.render()),
        good: state.good.iter().map(ObjectId::render).collect(),
        skipped: state.skipped.iter().map(ObjectId::render).collect(),
        paths: state.paths.clone(),
        current,
        remaining_candidates: plan.testable_candidates,
        estimated_steps: plan.estimated_steps,
        steps: state.steps.clone(),
        culprit,
        ambiguous_candidates,
    })
}

fn summarize_candidate(repo: &Repo, rev: &ObjectId) -> Result<CandidateSummary, CliError> {
    let change = load_change(repo.store(), rev)?;
    let change_id = change.id.render();
    let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
    let revision = rev.render();
    let revision_prefix = hex_prefix(rev.digest(), HEX_PREFIX);
    let description = escape(&change.description);
    Ok(CandidateSummary {
        revision,
        revision_prefix,
        change_id,
        change_id_prefix,
        description,
    })
}

fn build_culprit_report(
    repo: &Repo,
    idx: &OpIndex,
    rev: &ObjectId,
) -> Result<CulpritReport, CliError> {
    let change = load_change(repo.store(), rev)?;
    let change_id = change.id.render();
    let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
    let revision = rev.render();
    let revision_prefix = hex_prefix(rev.digest(), HEX_PREFIX);
    let description = escape(&change.description);

    let verified = verify::verify_repo(repo).is_ok();
    let (signer_key_id, signer_key_prefix, run_id, run_id_prefix, workload, undo_hint) =
        if let Some(op) = idx.creator(rev) {
            let key_full = hex::encode(op.signer.as_bytes());
            let key_pref = hex_prefix(op.signer.as_bytes(), HEX_PREFIX);
            if let Some(run_bytes) = &op.run {
                let run_full = hex::encode(run_bytes);
                let run_pref = hex_prefix(run_bytes, RUN_PREFIX);
                let wl =
                    lookup_workload(repo, idx, op.position, run_bytes)?.map(|bytes| escape(&bytes));
                let hint = format!("ord undo --run {run_pref}");
                (
                    Some(key_full),
                    Some(key_pref),
                    Some(run_full),
                    Some(run_pref),
                    wl,
                    Some(hint),
                )
            } else {
                (Some(key_full), Some(key_pref), None, None, None, None)
            }
        } else {
            (None, None, None, None, None, None)
        };

    Ok(CulpritReport {
        revision,
        revision_prefix,
        change_id,
        change_id_prefix,
        description,
        signer_key_id,
        signer_key_prefix,
        run_id,
        run_id_prefix,
        workload,
        verified,
        undo_hint,
    })
}

fn lookup_workload(
    repo: &Repo,
    idx: &OpIndex,
    position: usize,
    run: &[u8],
) -> Result<Option<Vec<u8>>, CliError> {
    let corrupt = || KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    };
    let record = idx.operation(position).map_err(|err| match err {
        KernelError::Io(source) => CliError::Kernel(KernelError::Io(source)),
        _ => corrupt().into(),
    })?;
    Ok(record
        .delegation
        .as_deref()
        .and_then(|named| read_workload(repo, run, named)))
}

pub(super) fn emit_output(output: &BisectOutput, ctx: &RunContext) -> Result<(), CliError> {
    if ctx.is_json() {
        return json::print_success_stream(ctx, output.command_name, |w| {
            write_bisect_json(w, output);
        });
    }
    let rendered = render_text(output, ctx.presentation().style());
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
                if !out.paths.is_empty() {
                    let _ = writeln!(s, "  {} {}", style.header("paths:"), out.paths.join(", "));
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

fn write_bisect_json<S: JsonSink>(w: &mut JsonWriter<S>, out: &BisectOutput) {
    w.object(|obj| {
        obj.field_str("schema", BISECT_JSON_SCHEMA);
        obj.field_str("action", out.action);
        obj.field_bool("active", out.active);
        obj.field_str("state", out.state_label);
        obj.field_opt_str("original_revision", out.original_revision.as_deref());
        obj.field_opt_str("bad", out.bad.as_deref());
        obj.field_array("good", |arr| {
            for g in &out.good {
                arr.str(g);
            }
        });
        obj.field_array("skipped", |arr| {
            for s in &out.skipped {
                arr.str(s);
            }
        });
        obj.field_array("paths", |arr| {
            for p in &out.paths {
                arr.str(p);
            }
        });
        match &out.current {
            Some(c) => obj.field_object("current", |cur| {
                cur.field_str("revision", &c.revision);
                cur.field_str("revision_prefix", &c.revision_prefix);
                cur.field_str("change_id", &c.change_id);
                cur.field_str("change_id_prefix", &c.change_id_prefix);
                cur.field_str("description", &c.description);
            }),
            None => obj.field_null("current"),
        }
        obj.field_u64(
            "remaining_candidates",
            u64::try_from(out.remaining_candidates).unwrap_or(u64::MAX),
        );
        obj.field_u64("estimated_steps", out.estimated_steps);
        obj.field_array("steps", |arr| {
            for step in &out.steps {
                let rev = step.revision.render();
                arr.object(|s| {
                    s.field_str("revision", &rev);
                    s.field_str("verdict", step.verdict.as_str());
                    s.field_opt_i64("exit_code", step.exit_code);
                });
            }
        });
        match &out.culprit {
            Some(c) => obj.field_object("culprit", |cul| {
                cul.field_str("revision", &c.revision);
                cul.field_str("revision_prefix", &c.revision_prefix);
                cul.field_str("change_id", &c.change_id);
                cul.field_str("change_id_prefix", &c.change_id_prefix);
                cul.field_str("description", &c.description);
                cul.field_opt_str("signer_key_id", c.signer_key_id.as_deref());
                cul.field_opt_str("signer_key_prefix", c.signer_key_prefix.as_deref());
                cul.field_opt_str("run_id", c.run_id.as_deref());
                cul.field_opt_str("run_id_prefix", c.run_id_prefix.as_deref());
                cul.field_opt_str("workload", c.workload.as_deref());
                cul.field_bool("verified", c.verified);
                cul.field_opt_str("undo_hint", c.undo_hint.as_deref());
            }),
            None => obj.field_null("culprit"),
        }
        obj.field_array("ambiguous_candidates", |arr| {
            for cand in &out.ambiguous_candidates {
                arr.str(cand);
            }
        });
    });
}

#[cfg(test)]
fn render_json(out: &BisectOutput) -> String {
    json::success_stream(out.command_name, 512, |w| write_bisect_json(w, out))
}

#[cfg(test)]
mod tests;

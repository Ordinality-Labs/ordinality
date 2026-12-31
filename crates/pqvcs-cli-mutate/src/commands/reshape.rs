//! Shared execution and dry-run helpers for M9-compatible commit-reshaping
//! commands (`ord describe`, `ord squash`, `ord split`, `ord abandon`).
//!
//! Every reshaping command records a single `op_type::REBASE` operation on the
//! frozen M8 1.0 wire format so one `ord undo` reverses the entire rewrite and
//! `super::finish_with_context` keeps colocated Git state synchronized.

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::dry_run::{render_wc_diff, run_dry_run};
use super::integrate::{
    after_snapshot, format_conflict_summary, format_dry_run_conflicts, load_current_view,
};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::checkout;

/// Structured summary of a commit-reshaping operation, rendered centrally with
/// [`Style`] so normal and `--dry-run` outputs share consistent formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReshapeSummary {
    Describe {
        dry_run: bool,
        change_prefix: String,
        rev_prefix: String,
        message: String,
        replayed_descendants: usize,
    },
    Squash {
        dry_run: bool,
        source_change_prefix: String,
        dest_change_prefix: String,
        new_dest_rev_prefix: String,
    },
    Split {
        dry_run: bool,
        target_change_prefix: String,
        first_change_prefix: String,
        first_rev_prefix: String,
        second_change_prefix: String,
        second_rev_prefix: String,
    },
    Abandon {
        dry_run: bool,
        abandoned_count: usize,
        replayed_descendants: usize,
    },
    /// No default summary (used by commands with custom output emitters such as `ord absorb`).
    None,
}

impl ReshapeSummary {
    pub(crate) fn render(&self, style: Style) -> String {
        let style_verb = |dry_run: bool, verb: &str| {
            if dry_run {
                style.header(verb)
            } else {
                style.ok(verb)
            }
        };
        match self {
            Self::Describe {
                dry_run,
                change_prefix,
                rev_prefix,
                message,
                replayed_descendants,
            } => {
                let verb = if *dry_run {
                    "would describe"
                } else {
                    "described"
                };
                let mut out = format!(
                    "{} {} ({})",
                    style_verb(*dry_run, verb),
                    style.change_id_unique(change_prefix),
                    style.revision_id_unique(rev_prefix),
                );
                if !message.is_empty() {
                    out.push_str(": ");
                    out.push_str(&escape(message.as_bytes()));
                }
                if *replayed_descendants > 0 {
                    let line = format!(
                        "{} {} {}",
                        if *dry_run { "would replay" } else { "replayed" },
                        replayed_descendants,
                        if *replayed_descendants == 1 {
                            "descendant"
                        } else {
                            "descendants"
                        }
                    );
                    out.push('\n');
                    out.push_str(&style.dim(&line));
                }
                out
            }
            Self::Squash {
                dry_run,
                source_change_prefix,
                dest_change_prefix,
                new_dest_rev_prefix,
            } => {
                let verb = if *dry_run { "would squash" } else { "squashed" };
                format!(
                    "{} {} into {} ({})",
                    style_verb(*dry_run, verb),
                    style.change_id_unique(source_change_prefix),
                    style.change_id_unique(dest_change_prefix),
                    style.revision_id_unique(new_dest_rev_prefix),
                )
            }
            Self::Split {
                dry_run,
                target_change_prefix,
                first_change_prefix,
                first_rev_prefix,
                second_change_prefix,
                second_rev_prefix,
            } => {
                let verb = if *dry_run { "would split" } else { "split" };
                format!(
                    "{} {} into {} ({}) and {} ({})",
                    style_verb(*dry_run, verb),
                    style.change_id_unique(target_change_prefix),
                    style.change_id_unique(first_change_prefix),
                    style.revision_id_unique(first_rev_prefix),
                    style.change_id_unique(second_change_prefix),
                    style.revision_id_unique(second_rev_prefix),
                )
            }
            Self::Abandon {
                dry_run,
                abandoned_count,
                replayed_descendants,
            } => {
                let verb = if *dry_run {
                    "would abandon"
                } else {
                    "abandoned"
                };
                let mut out = format!(
                    "{} {} {}",
                    style_verb(*dry_run, verb),
                    abandoned_count,
                    if *abandoned_count == 1 {
                        "revision"
                    } else {
                        "revisions"
                    }
                );
                if *replayed_descendants > 0 {
                    let line = format!(
                        "{} {} {}",
                        if *dry_run { "would replay" } else { "replayed" },
                        replayed_descendants,
                        if *replayed_descendants == 1 {
                            "descendant"
                        } else {
                            "descendants"
                        }
                    );
                    out.push('\n');
                    out.push_str(&style.dim(&line));
                }
                out
            }
            Self::None => String::new(),
        }
    }
}

/// Planned rewrite produced by a commit-reshaping command.
pub(crate) struct ReshapePlan {
    pub(crate) old_wc_tree: ObjectId,
    pub(crate) new_wc_tree: ObjectId,
    pub(crate) next_view: View,
    pub(crate) created: Vec<ObjectId>,
    pub(crate) summary: ReshapeSummary,
    pub(crate) conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
    pub(crate) preview_diff: Option<String>,
}

/// Runs a reshaping command under `LockMode::Write`: checks the Git-in-progress
/// guard, snapshots any working-copy edits, computes `plan` inside a store
/// batch, checks out the updated working copy if its tree changed, records a
/// single `op_type::REBASE` operation, and syncs colocated Git.
pub(crate) fn run_reshape<F>(
    ctx: &RunContext,
    key_store: &KeyStore,
    force: bool,
    compute: F,
) -> Result<(), CliError>
where
    F: FnOnce(&Repo, &dyn ObjectStore, &OpIndex, &View) -> Result<ReshapePlan, CliError>,
{
    run_reshape_inner(ctx, key_store, force, false, compute)
}

/// Same as [`run_reshape`], allowing pause-compatible commands (`ord describe`)
/// to run while an interactive rebase is paused.
pub(crate) fn run_reshape_allowing_rebase<F>(
    ctx: &RunContext,
    key_store: &KeyStore,
    force: bool,
    compute: F,
) -> Result<(), CliError>
where
    F: FnOnce(&Repo, &dyn ObjectStore, &OpIndex, &View) -> Result<ReshapePlan, CliError>,
{
    run_reshape_inner(ctx, key_store, force, true, compute)
}

fn run_reshape_inner<F>(
    ctx: &RunContext,
    key_store: &KeyStore,
    force: bool,
    allow_rebase: bool,
    compute: F,
) -> Result<(), CliError>
where
    F: FnOnce(&Repo, &dyn ObjectStore, &OpIndex, &View) -> Result<ReshapePlan, CliError>,
{
    run_reshape_with_output_inner(
        ctx,
        key_store,
        force,
        allow_rebase,
        |repo, store, idx, view| compute(repo, store, idx, view).map(|plan| (Some(plan), ())),
        |ctx, repo, plan, op, ()| {
            let Some(plan) = plan else {
                return Ok(());
            };
            if ctx.is_json() {
                return emit_reshape_json(ctx, plan, op);
            }
            let style = ctx.presentation().style();
            let mut out = plan.summary.render(style);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !plan.conflicted_revs.is_empty() {
                let next_wc = repo.workspace_working_copy(&plan.next_view)?;
                out.push_str(&format_conflict_summary(
                    &plan.conflicted_revs,
                    next_wc,
                    style,
                ));
            }
            ctx.print_human(&out)
        },
    )
}

/// Runs a reshaping command under `LockMode::Write` with custom human/JSON output
/// rendering and optional noop short-circuiting when `compute` returns `None`
/// for the [`ReshapePlan`].
pub(crate) fn run_reshape_with_output<R, F, Emit>(
    ctx: &RunContext,
    key_store: &KeyStore,
    force: bool,
    compute: F,
    emit: Emit,
) -> Result<(), CliError>
where
    F: FnOnce(
        &Repo,
        &dyn ObjectStore,
        &OpIndex,
        &View,
    ) -> Result<(Option<ReshapePlan>, R), CliError>,
    Emit: FnOnce(
        &RunContext,
        &Repo,
        Option<&ReshapePlan>,
        Option<&ObjectId>,
        R,
    ) -> Result<(), CliError>,
{
    run_reshape_with_output_inner(ctx, key_store, force, false, compute, emit)
}

fn run_reshape_with_output_inner<R, F, Emit>(
    ctx: &RunContext,
    key_store: &KeyStore,
    force: bool,
    allow_rebase: bool,
    compute: F,
    emit: Emit,
) -> Result<(), CliError>
where
    F: FnOnce(
        &Repo,
        &dyn ObjectStore,
        &OpIndex,
        &View,
    ) -> Result<(Option<ReshapePlan>, R), CliError>,
    Emit: FnOnce(
        &RunContext,
        &Repo,
        Option<&ReshapePlan>,
        Option<&ObjectId>,
        R,
    ) -> Result<(), CliError>,
{
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer =
        LazySigner::new(&repo, key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = if allow_rebase {
        super::prepare_allowing_rebase(&repo, &mut idx, &signer, &signer, &[])?
    } else {
        super::prepare(&repo, &mut idx, &signer, &signer, &[])?
    };
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &report);
    }
    let snapshot_op = report.op.clone();

    let batch = repo.store().batch();
    let (maybe_plan, extra) = (|| -> Result<(Option<ReshapePlan>, R), CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        compute(&repo, &batch, &idx, &view)
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let Some(plan) = maybe_plan else {
        drop(batch);
        return emit(ctx, &repo, None, None, extra)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    };

    let _ = batch
        .put(&plan.next_view.encode()?)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
    let pending_op = PendingOp {
        op_type: op_type::REBASE,
        view: &plan.next_view,
        created: &plan.created,
        second_input: None,
    };
    let tx_res = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &plan.old_wc_tree,
            to: &plan.new_wc_tree,
            ops: std::slice::from_ref(&pending_op),
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: plan.old_wc_tree == plan.new_wc_tree,
        },
    )
    .map_err(|error| match error {
        CliError::RecordedThenFailed { .. } => error,
        other => after_snapshot(snapshot_op.as_ref(), other),
    })?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    let op = tx_res.op;

    emit(ctx, &repo, Some(&plan), Some(&op), extra)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only `--dry-run` runner shared by the reshaping commands. Opens under
/// `LockMode::Read` and never writes to `.ord/oplog`, `.ord/objects`,
/// `.ord/wc-state`, or the working copy.
pub(crate) fn run_reshape_dry_run<F>(
    ctx: &RunContext,
    force: bool,
    command: &str,
    compute: F,
) -> Result<(), CliError>
where
    F: FnOnce(&Repo, &dyn ObjectStore, &OpIndex, &View) -> Result<ReshapePlan, CliError>,
{
    run_reshape_dry_run_with_output(
        ctx,
        force,
        command,
        |repo, store, idx, view| compute(repo, store, idx, view).map(|plan| (Some(plan), ())),
        |ctx, store, plan, ()| {
            let Some(plan) = plan else {
                return Ok(());
            };
            if ctx.is_json() {
                return emit_reshape_json(ctx, plan, None);
            }
            let style = ctx.presentation().style();
            let mut out = plan.summary.render(style);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format_dry_run_conflicts(&plan.conflicted_revs, style));
            out.push_str(&render_wc_diff(
                store,
                &plan.old_wc_tree,
                &plan.new_wc_tree,
                style,
            )?);
            write_stdout(ctx, &out)
        },
    )
}

/// Read-only `--dry-run` runner with custom human/JSON output rendering.
pub(crate) fn run_reshape_dry_run_with_output<R, F, Emit>(
    ctx: &RunContext,
    force: bool,
    command: &str,
    compute: F,
    emit: Emit,
) -> Result<(), CliError>
where
    F: FnOnce(
        &Repo,
        &dyn ObjectStore,
        &OpIndex,
        &View,
    ) -> Result<(Option<ReshapePlan>, R), CliError>,
    Emit: FnOnce(&RunContext, &dyn ObjectStore, Option<&ReshapePlan>, R) -> Result<(), CliError>,
{
    run_dry_run(ctx, force, command, |state| {
        let view = state.effective_view()?;
        let (plan, extra) = compute(state.repo, state.overlay, state.idx, &view)?;
        emit(ctx, state.overlay, plan.as_ref(), extra)
    })
}

/// Builds a short 8-character prefix for a `ChangeId`.
pub(crate) fn change_prefix(id: &pqvcs_kernel::history::ChangeId) -> String {
    id.render().chars().take(8).collect()
}

fn emit_reshape_json(
    ctx: &RunContext,
    plan: &ReshapePlan,
    op_id: Option<&ObjectId>,
) -> Result<(), CliError> {
    let op_str = op_id.map(ObjectId::render);
    match &plan.summary {
        ReshapeSummary::Describe {
            dry_run,
            change_prefix,
            rev_prefix,
            message,
            replayed_descendants,
        } => json::print_success_stream(ctx, "describe", |w| {
            w.object(|obj| {
                obj.field_str("schema", "pqvcs/describe/v1");
                obj.field_bool("dry_run", *dry_run);
                match op_str.as_deref() {
                    Some(op) => obj.field_str("op_id", op),
                    None => obj.field_null("op_id"),
                }
                obj.field_str("change_prefix", change_prefix);
                obj.field_str("revision_prefix", rev_prefix);
                obj.field_str("description", message);
                obj.field_u64("replayed_descendants", *replayed_descendants as u64);
                obj.field_array("conflicts", |arr| {
                    for (rev_id, paths) in &plan.conflicted_revs {
                        arr.object(|item| {
                            if *dry_run {
                                item.field_null("revision");
                            } else {
                                item.field_str("revision", &rev_id.render());
                            }
                            item.field_array("paths", |p_arr| {
                                for p in paths {
                                    p_arr.str(&utf8_or_escape(p));
                                }
                            });
                        });
                    }
                });
            });
        }),
        ReshapeSummary::Squash {
            dry_run,
            source_change_prefix,
            dest_change_prefix,
            new_dest_rev_prefix,
        } => json::print_success_stream(ctx, "squash", |w| {
            w.object(|obj| {
                obj.field_str("schema", "pqvcs/squash/v1");
                obj.field_bool("dry_run", *dry_run);
                match op_str.as_deref() {
                    Some(op) => obj.field_str("op_id", op),
                    None => obj.field_null("op_id"),
                }
                obj.field_str("source_change_prefix", source_change_prefix);
                obj.field_str("dest_change_prefix", dest_change_prefix);
                obj.field_str("dest_revision_prefix", new_dest_rev_prefix);
                if let Some(preview) = plan.preview_diff.as_deref() {
                    obj.field_str("preview_diff", preview);
                }
                obj.field_array("conflicts", |arr| {
                    for (rev_id, paths) in &plan.conflicted_revs {
                        arr.object(|item| {
                            if *dry_run {
                                item.field_null("revision");
                            } else {
                                item.field_str("revision", &rev_id.render());
                            }
                            item.field_array("paths", |p_arr| {
                                for p in paths {
                                    p_arr.str(&utf8_or_escape(p));
                                }
                            });
                        });
                    }
                });
            });
        }),
        ReshapeSummary::Split {
            dry_run,
            target_change_prefix,
            first_change_prefix,
            first_rev_prefix,
            second_change_prefix,
            second_rev_prefix,
        } => json::print_success_stream(ctx, "split", |w| {
            w.object(|obj| {
                obj.field_str("schema", "pqvcs/split/v1");
                obj.field_bool("dry_run", *dry_run);
                match op_str.as_deref() {
                    Some(op) => obj.field_str("op_id", op),
                    None => obj.field_null("op_id"),
                }
                obj.field_str("target_change_prefix", target_change_prefix);
                obj.field_str("first_change_prefix", first_change_prefix);
                obj.field_str("first_revision_prefix", first_rev_prefix);
                obj.field_str("second_change_prefix", second_change_prefix);
                obj.field_str("second_revision_prefix", second_rev_prefix);
                if let Some(preview) = plan.preview_diff.as_deref() {
                    obj.field_str("preview_diff", preview);
                }
                obj.field_array("conflicts", |arr| {
                    for (rev_id, paths) in &plan.conflicted_revs {
                        arr.object(|item| {
                            if *dry_run {
                                item.field_null("revision");
                            } else {
                                item.field_str("revision", &rev_id.render());
                            }
                            item.field_array("paths", |p_arr| {
                                for p in paths {
                                    p_arr.str(&utf8_or_escape(p));
                                }
                            });
                        });
                    }
                });
            });
        }),
        ReshapeSummary::Abandon {
            dry_run,
            abandoned_count,
            replayed_descendants,
        } => json::print_success_stream(ctx, "abandon", |w| {
            w.object(|obj| {
                obj.field_str("schema", "pqvcs/abandon/v1");
                obj.field_bool("dry_run", *dry_run);
                match op_str.as_deref() {
                    Some(op) => obj.field_str("op_id", op),
                    None => obj.field_null("op_id"),
                }
                obj.field_u64("abandoned_count", *abandoned_count as u64);
                obj.field_u64("replayed_descendants", *replayed_descendants as u64);
                obj.field_array("conflicts", |arr| {
                    for (rev_id, paths) in &plan.conflicted_revs {
                        arr.object(|item| {
                            if *dry_run {
                                item.field_null("revision");
                            } else {
                                item.field_str("revision", &rev_id.render());
                            }
                            item.field_array("paths", |p_arr| {
                                for p in paths {
                                    p_arr.str(&utf8_or_escape(p));
                                }
                            });
                        });
                    }
                });
            });
        }),
        _ => Err(CliError::JsonUnsupported { command: "reshape" }),
    }
}

pub(crate) fn combine_descriptions(dest: &[u8], source: &[u8]) -> Vec<u8> {
    match (dest.is_empty(), source.is_empty()) {
        (true, true) => Vec::new(),
        (false, true) => dest.to_vec(),
        (true, false) => source.to_vec(),
        (false, false) => {
            let mut out = dest.to_vec();
            out.extend_from_slice(b"\n\n");
            out.extend_from_slice(source);
            out
        }
    }
}

pub(crate) fn squash_editor_template(
    combined: &[u8],
    source_id: &ObjectId,
    dest_id: &ObjectId,
) -> String {
    let text = String::from_utf8_lossy(combined);
    let mut out = String::new();
    out.push_str(&text);
    if !text.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!(
        "\n# Enter the description for squashing {} into {}.\n\
         # Lines starting with '#' will be ignored, and an empty message aborts.\n",
        super::integrate::rev_prefix(source_id),
        super::integrate::rev_prefix(dest_id),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::{ReshapeSummary, Style};
    use crate::term::strip_ansi;

    fn assert_parity(summary: &ReshapeSummary, expected_plain: &str) {
        let plain = summary.render(Style::plain());
        let colored = summary.render(Style::colored());
        assert_eq!(plain, expected_plain);
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains("\x1b["));
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn reshape_summary_describe_squash_split_abandon_parity() {
        assert_parity(
            &ReshapeSummary::Describe {
                dry_run: false,
                change_prefix: "chg_1111".into(),
                rev_prefix: "aaaa11112222".into(),
                message: "fix\x1bbug".into(),
                replayed_descendants: 2,
            },
            "described chg_1111 (aaaa11112222): fix\\x1bbug\nreplayed 2 descendants",
        );
        assert_parity(
            &ReshapeSummary::Describe {
                dry_run: true,
                change_prefix: "chg_1111".into(),
                rev_prefix: "aaaa11112222".into(),
                message: String::new(),
                replayed_descendants: 1,
            },
            "would describe chg_1111 (aaaa11112222)\nwould replay 1 descendant",
        );
        assert_parity(
            &ReshapeSummary::Squash {
                dry_run: false,
                source_change_prefix: "chg_src1".into(),
                dest_change_prefix: "chg_dst2".into(),
                new_dest_rev_prefix: "bbbb33334444".into(),
            },
            "squashed chg_src1 into chg_dst2 (bbbb33334444)",
        );
        assert_parity(
            &ReshapeSummary::Squash {
                dry_run: true,
                source_change_prefix: "chg_src1".into(),
                dest_change_prefix: "chg_dst2".into(),
                new_dest_rev_prefix: "bbbb33334444".into(),
            },
            "would squash chg_src1 into chg_dst2 (bbbb33334444)",
        );
        assert_parity(
            &ReshapeSummary::Split {
                dry_run: false,
                target_change_prefix: "chg_tgt0".into(),
                first_change_prefix: "chg_one1".into(),
                first_rev_prefix: "cccc11112222".into(),
                second_change_prefix: "chg_two2".into(),
                second_rev_prefix: "dddd33334444".into(),
            },
            "split chg_tgt0 into chg_one1 (cccc11112222) and chg_two2 (dddd33334444)",
        );
        assert_parity(
            &ReshapeSummary::Split {
                dry_run: true,
                target_change_prefix: "chg_tgt0".into(),
                first_change_prefix: "chg_one1".into(),
                first_rev_prefix: "cccc11112222".into(),
                second_change_prefix: "chg_two2".into(),
                second_rev_prefix: "dddd33334444".into(),
            },
            "would split chg_tgt0 into chg_one1 (cccc11112222) and chg_two2 (dddd33334444)",
        );
        assert_parity(
            &ReshapeSummary::Abandon {
                dry_run: false,
                abandoned_count: 1,
                replayed_descendants: 0,
            },
            "abandoned 1 revision",
        );
        assert_parity(
            &ReshapeSummary::Abandon {
                dry_run: true,
                abandoned_count: 3,
                replayed_descendants: 2,
            },
            "would abandon 3 revisions\nwould replay 2 descendants",
        );
    }
}

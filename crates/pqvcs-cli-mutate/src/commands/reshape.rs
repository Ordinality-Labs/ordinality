//! Shared execution and dry-run helpers for M9-compatible commit-reshaping
//! commands (`ord describe`, `ord squash`, `ord split`, `ord abandon`).
//!
//! Every reshaping command records a single `op_type::REBASE` operation on the
//! frozen M8 1.0 wire format so one `ord undo` reverses the entire rewrite and
//! `super::finish_with_context` keeps colocated Git state synchronized.

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::dry_run::{compute_wc_diff, render_wc_diff, run_dry_run, write_wc_diff_fields};
use super::integrate::{
    after_snapshot, format_conflict_summary, format_dry_run_conflicts, load_current_view,
};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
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
}

/// Runs a reshaping command under `LockMode::Write`: checks the Git-in-progress
/// guard, snapshots any working-copy edits, computes `plan` inside a store
/// batch, checks out the updated working copy if its tree changed, records a
/// single `op_type::REBASE` operation, and syncs colocated Git.
pub(crate) fn run_reshape<F>(
    ctx: &RunContext,
    key_store: &KeyStore,
    force: bool,
    command: &str,
    compute: F,
) -> Result<(), CliError>
where
    F: FnOnce(&Repo, &dyn ObjectStore, &OpIndex, &View) -> Result<ReshapePlan, CliError>,
{
    run_reshape_with_output(
        ctx,
        key_store,
        force,
        |repo, store, idx, view| compute(repo, store, idx, view).map(|plan| (Some(plan), ())),
        |ctx, plan, op, ()| {
            let (Some(plan), Some(op)) = (plan, op) else {
                return Ok(());
            };
            if ctx.is_json() {
                let out = json::success_stream(command, 384, |w| {
                    w.object(|obj| {
                        obj.field_bool("dry_run", false);
                        obj.field_str("op_id", &op.render());
                        obj.field_str("working_copy", &plan.next_view.working_copy.render());
                        obj.field_array("created_revisions", |arr| {
                            for rev in &plan.created {
                                arr.str(&rev.render());
                            }
                        });
                        obj.field_array("conflicts", |arr| {
                            for (rev, paths) in &plan.conflicted_revs {
                                arr.object(|c| {
                                    c.field_str("revision", &rev.render());
                                    c.field_bool(
                                        "is_working_copy",
                                        *rev == plan.next_view.working_copy,
                                    );
                                    c.field_array("paths", |p_arr| {
                                        for p in paths {
                                            p_arr.str(&String::from_utf8_lossy(p));
                                        }
                                    });
                                });
                            }
                        });
                    });
                });
                return write_stdout(ctx, &out);
            }
            let style = ctx.presentation().style();
            let mut out = plan.summary.render(style);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !plan.conflicted_revs.is_empty() {
                out.push_str(&format_conflict_summary(
                    &plan.conflicted_revs,
                    &plan.next_view.working_copy,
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
    Emit: FnOnce(&RunContext, Option<&ReshapePlan>, Option<&ObjectId>, R) -> Result<(), CliError>,
{
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer =
        LazySigner::new(&repo, key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &report);
    }
    let snapshot_op = report.op.clone();

    let (maybe_plan, extra) = (|| -> Result<(Option<ReshapePlan>, R), CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| compute(&repo, batch, &idx, &view))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let Some(plan) = maybe_plan else {
        return emit(ctx, None, None, extra).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    };

    let needs_checkout = plan.old_wc_tree != plan.new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.old_wc_tree, &plan.new_wc_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::REBASE,
        &plan.next_view,
        &plan.created,
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        let (_, wc_state) = checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
            bridge.take_wc_state(),
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
        bridge.set_wc_state(wc_state);
    }

    let finish_result = if ctx.is_json() {
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| emit(ctx, Some(&plan), Some(&op), extra))
    } else {
        emit(ctx, Some(&plan), Some(&op), extra)
            .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
    };
    finish_result.map_err(|source| CliError::RecordedThenFailed {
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
                let json_cmd = command.strip_prefix("ord ").unwrap_or(command);
                let wc_diff = compute_wc_diff(store, &plan.old_wc_tree, &plan.new_wc_tree)?;
                let out = json::success_stream(json_cmd, 384, |w| {
                    w.object(|obj| {
                        obj.field_bool("dry_run", true);
                        obj.field_opt_str("op_id", None);
                        obj.field_str("working_copy", &plan.next_view.working_copy.render());
                        obj.field_array("created_revisions", |arr| {
                            for rev in &plan.created {
                                arr.str(&rev.render());
                            }
                        });
                        obj.field_array("conflicts", |arr| {
                            for (rev, paths) in &plan.conflicted_revs {
                                arr.object(|c| {
                                    c.field_str("revision", &rev.render());
                                    c.field_bool(
                                        "is_working_copy",
                                        *rev == plan.next_view.working_copy,
                                    );
                                    c.field_array("paths", |p_arr| {
                                        for p in paths {
                                            p_arr.str(&String::from_utf8_lossy(p));
                                        }
                                    });
                                });
                            }
                        });
                        write_wc_diff_fields(obj, &wc_diff);
                    });
                });
                return write_stdout(ctx, &out);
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

#[cfg(test)]
mod tests {
    use super::*;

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

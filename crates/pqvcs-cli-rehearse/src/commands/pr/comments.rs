//! Pull/merge request review feedback inspection (`ord pr comments`) and shared
//! rendering helpers reused by `ord pr view --comments`.

use std::fmt::Write as _;

use clap::Args;

use super::resolve::resolve_pr_number;
use super::{resolve_target_releasing_lock, ForgeOverrideArgs, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::{adapter_for, InlineThread, ReviewEntry, ReviewFeedback, TopLevelComment};
use crate::json::{self, Json};

/// Arguments of `ord pr comments`.
#[derive(Debug, Args)]
pub struct PrCommentsArgs {
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
    /// Show only unresolved inline review threads.
    #[arg(long)]
    pub unresolved: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

pub(super) fn comments(args: &PrCommentsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let feedback = adapter.reviews(&target, number)?;

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(number)),
            ("unresolved_only", Json::Bool(args.unresolved)),
        ];
        fields.extend(reviews_json_fields(&feedback, args.unresolved));
        ctx.print_stdout(&json::success("pr comments", Json::Object(fields)))
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} #{} review feedback ({}):",
            target.kind.short_label(),
            number,
            target.repo_arg()
        );
        append_reviews_human(&mut out, &feedback, args.unresolved);
        ctx.print_human(&out)
    }
}

pub(super) fn reviews_json_fields(
    feedback: &ReviewFeedback,
    unresolved_only: bool,
) -> Vec<(&'static str, Json)> {
    let threads: Vec<Json> = feedback
        .sorted_threads(unresolved_only)
        .into_iter()
        .map(thread_to_json)
        .collect();
    vec![
        (
            "review_decision",
            feedback
                .review_decision
                .as_deref()
                .map_or(Json::Null, Json::text),
        ),
        (
            "reviews",
            Json::Array(feedback.reviews.iter().map(review_to_json).collect()),
        ),
        (
            "comments",
            Json::Array(feedback.comments.iter().map(comment_to_json).collect()),
        ),
        ("threads", Json::Array(threads)),
    ]
}

pub(super) fn append_reviews_human(
    out: &mut String,
    feedback: &ReviewFeedback,
    unresolved_only: bool,
) {
    let decision = feedback.review_decision.as_deref().unwrap_or("none");
    let _ = writeln!(out, "Review decision: {decision}");

    let _ = writeln!(out, "Reviews:");
    if feedback.reviews.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for review in &feedback.reviews {
            let author = if review.author.is_empty() {
                "unknown".to_owned()
            } else {
                escape(review.author.as_bytes())
            };
            let body = review.body.trim();
            if body.is_empty() {
                let _ = writeln!(out, "  [{}] @{author}", review.state);
            } else {
                let _ = writeln!(
                    out,
                    "  [{}] @{author}: {}",
                    review.state,
                    escape(body.as_bytes())
                );
            }
        }
    }

    let _ = writeln!(out, "Comments:");
    if feedback.comments.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for comment in &feedback.comments {
            let author = if comment.author.is_empty() {
                "unknown".to_owned()
            } else {
                escape(comment.author.as_bytes())
            };
            let _ = writeln!(
                out,
                "  @{author}: {}",
                escape(comment.body.trim().as_bytes())
            );
        }
    }

    let threads = feedback.sorted_threads(unresolved_only);
    if unresolved_only {
        let _ = writeln!(out, "Inline threads (unresolved only):");
    } else {
        let _ = writeln!(out, "Inline threads:");
    }
    if threads.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for thread in threads {
            let path = if thread.path.is_empty() {
                "<unknown>".to_owned()
            } else {
                escape(thread.path.as_bytes())
            };
            let loc = match thread.line {
                Some(line) => format!("{path}:{line}"),
                None => path,
            };
            let status = if thread.is_resolved {
                "resolved"
            } else {
                "unresolved"
            };
            if thread.id.is_empty() {
                let _ = writeln!(out, "  {loc} [{status}]");
            } else {
                let _ = writeln!(
                    out,
                    "  {loc} [{status}] (id: {})",
                    escape(thread.id.as_bytes())
                );
            }
            for comment in &thread.comments {
                let author = if comment.author.is_empty() {
                    "unknown".to_owned()
                } else {
                    escape(comment.author.as_bytes())
                };
                let _ = writeln!(
                    out,
                    "    @{author}: {}",
                    escape(comment.body.trim().as_bytes())
                );
            }
        }
    }
}

fn review_to_json(review: &ReviewEntry) -> Json {
    Json::Object(vec![
        ("author", Json::text(&review.author)),
        ("state", Json::text(&review.state)),
        ("body", Json::text(&review.body)),
        ("submitted_at", Json::text(&review.submitted_at)),
    ])
}

fn comment_to_json(comment: &TopLevelComment) -> Json {
    Json::Object(vec![
        ("author", Json::text(&comment.author)),
        ("body", Json::text(&comment.body)),
        ("created_at", Json::text(&comment.created_at)),
    ])
}

fn thread_to_json(thread: &InlineThread) -> Json {
    let comments = thread
        .comments
        .iter()
        .map(|c| {
            Json::Object(vec![
                ("author", Json::text(&c.author)),
                ("body", Json::text(&c.body)),
                ("created_at", Json::text(&c.created_at)),
            ])
        })
        .collect();
    Json::Object(vec![
        ("id", Json::text(&thread.id)),
        ("path", Json::text(&thread.path)),
        ("line", thread.line.map_or(Json::Null, Json::Number)),
        ("resolved", Json::Bool(thread.is_resolved)),
        ("comments", Json::Array(comments)),
    ])
}

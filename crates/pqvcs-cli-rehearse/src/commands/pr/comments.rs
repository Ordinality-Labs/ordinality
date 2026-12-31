//! Pull/merge request review feedback inspection (`ord pr comments`) and shared
//! rendering helpers reused by `ord pr view --comments`.

use std::fmt::Write as _;

use super::render::{
    sanitize_multiline_comment, style_review_decision, style_review_state_badge,
    style_thread_status_badge,
};
use super::resolve::resolve_pr_number;
use super::{resolve_target_releasing_lock, ForgeOverrideArgs, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::{adapter_for, InlineThread, ReviewEntry, ReviewFeedback, TopLevelComment};
use crate::json::{self, Json};
use crate::term::Style;

/// Arguments of `ord pr comments`.
#[derive(Debug)]
pub struct PrCommentsArgs {
    /// Pull request or merge request number (inferred from current branch when omitted).
    pub number: Option<u64>,
    /// Show only unresolved inline review threads.
    pub unresolved: bool,
    /// Shared forge overrides.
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
        let style = ctx.presentation().style();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            style.header(&format!(
                "{} #{} review feedback ({}):",
                target.kind.short_label(),
                number,
                escape(target.repo_arg().as_bytes())
            ))
        );
        append_reviews_human(&mut out, &feedback, args.unresolved, style);
        ctx.print_paged(&out)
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
    style: Style,
) {
    let _ = writeln!(
        out,
        "{} {}",
        style.dim("Review decision:"),
        style_review_decision(style, feedback.review_decision.as_deref())
    );

    let _ = writeln!(out, "{}", style.header("Reviews:"));
    if feedback.reviews.is_empty() {
        let _ = writeln!(out, "{}", style.dim("  (none)"));
    } else {
        for review in &feedback.reviews {
            let author = style_author(style, &review.author);
            let state_badge = style_review_state_badge(style, &review.state);
            let body = review.body.trim();
            if body.is_empty() {
                let _ = writeln!(out, "  {state_badge} {author}");
            } else {
                let _ = write!(out, "  {state_badge} {author}: ");
                append_multiline_body(out, body, "    ");
            }
        }
    }

    let _ = writeln!(out, "{}", style.header("Comments:"));
    if feedback.comments.is_empty() {
        let _ = writeln!(out, "{}", style.dim("  (none)"));
    } else {
        for comment in &feedback.comments {
            let author = style_author(style, &comment.author);
            let _ = write!(out, "  {author}: ");
            append_multiline_body(out, comment.body.trim(), "    ");
        }
    }

    let threads = feedback.sorted_threads(unresolved_only);
    if unresolved_only {
        let _ = writeln!(out, "{}", style.header("Inline threads (unresolved only):"));
    } else {
        let _ = writeln!(out, "{}", style.header("Inline threads:"));
    }
    if threads.is_empty() {
        let _ = writeln!(out, "{}", style.dim("  (none)"));
    } else {
        for thread in threads {
            let path = if thread.path.is_empty() {
                "<unknown>".to_owned()
            } else {
                escape(thread.path.as_bytes())
            };
            let loc = match thread.line {
                Some(line) => format!(
                    "{}:{}",
                    style.path(&path),
                    style.line_number(&line.to_string())
                ),
                None => style.path(&path),
            };
            let status_badge = style_thread_status_badge(style, thread.is_resolved);
            match thread.id.as_deref().filter(|s| !s.is_empty()) {
                Some(id) => {
                    let _ = writeln!(
                        out,
                        "  {loc} {status_badge} {}",
                        style.dim(&format!("(id: {})", escape(id.as_bytes())))
                    );
                }
                None => {
                    let _ = writeln!(out, "  {loc} {status_badge}");
                }
            }
            for comment in &thread.comments {
                let author = style_author(style, &comment.author);
                let _ = write!(out, "    {author}: ");
                append_multiline_body(out, comment.body.trim(), "      ");
            }
        }
    }
}

fn style_author(style: Style, raw: &str) -> String {
    let escaped = if raw.is_empty() {
        "unknown".to_owned()
    } else {
        escape(raw.as_bytes())
    };
    style.timestamp(&format!("@{escaped}"))
}

fn append_multiline_body(out: &mut String, body: &str, continuation_indent: &str) {
    let sanitized = sanitize_multiline_comment(body);
    let mut lines = sanitized.split('\n');
    if let Some(first) = lines.next() {
        out.push_str(first);
    }
    for line in lines {
        out.push('\n');
        if !line.is_empty() {
            out.push_str(continuation_indent);
            out.push_str(line);
        }
    }
    out.push('\n');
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
                ("id", c.id.as_deref().map_or(Json::Null, Json::text)),
                ("author", Json::text(&c.author)),
                ("body", Json::text(&c.body)),
                ("created_at", Json::text(&c.created_at)),
            ])
        })
        .collect();
    Json::Object(vec![
        ("id", thread.id.as_deref().map_or(Json::Null, Json::text)),
        ("path", Json::text(&thread.path)),
        ("line", thread.line.map_or(Json::Null, Json::Number)),
        ("resolved", Json::Bool(thread.is_resolved)),
        ("comments", Json::Array(comments)),
    ])
}

impl clap::Args for PrCommentsArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").help("Pull request or merge request number (inferred from current branch when omitted)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("unresolved")
                .long("unresolved")
                .help("Show only unresolved inline review threads"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrCommentsArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            unresolved: pqvcs_cli_runtime::cli_args::take_flag(matches, "unresolved"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

//! Input parsing and upfront validation for `ord pr review` batch inline comments.

use std::io::Read as _;

use pqvcs_kernel::json::JsonValue;

use crate::error::CliError;
use crate::forge::http::JsonExt as _;
use crate::forge::validate::{validate_line_number, validate_review_path, validate_thread_id};
use crate::forge::{parse_forge_json, ReviewAction, ReviewComment};

use super::PrReviewArgs;

/// Validated, normalized review inputs ready to send to a forge adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedReviewInputs {
    pub action: ReviewAction,
    pub summary_body: Option<String>,
    pub comments: Vec<ReviewComment>,
    pub reply_to: Option<String>,
    pub resolve: Option<String>,
    pub unresolve: Option<String>,
}

/// Parses a single `--comment PATH:LINE:BODY` specification.
pub(super) fn parse_inline_comment_spec(spec: &str) -> Result<ReviewComment, CliError> {
    let mut parts = spec.splitn(3, ':');
    let path = parts.next().unwrap_or("");
    let line_str = parts.next().ok_or_else(|| {
        CliError::Forge(format!(
            "invalid --comment specification '{spec}': expected PATH:LINE:BODY"
        ))
    })?;
    let body = parts.next().ok_or_else(|| {
        CliError::Forge(format!(
            "invalid --comment specification '{spec}': expected PATH:LINE:BODY"
        ))
    })?;
    let line = line_str.parse::<u64>().map_err(|_| {
        CliError::Forge(format!(
            "invalid line number '{line_str}' in --comment specification '{spec}': expected positive integer"
        ))
    })?;
    validate_inline_comment(path, line, body, "--comment")?;
    Ok(ReviewComment {
        path: path.to_owned(),
        line,
        body: body.to_owned(),
    })
}

/// Parses a `--comments-file` JSON array of `{"path": string, "line": u64, "body": string}` objects
/// using `pqvcs_kernel::json::JsonValue`.
pub(super) fn parse_comments_json(raw: &str) -> Result<Vec<ReviewComment>, CliError> {
    let value = parse_forge_json(raw)
        .map_err(|err| CliError::Forge(format!("invalid --comments-file JSON: {err}")))?;
    let items = value.as_array().ok_or_else(|| {
        CliError::Forge(
            "invalid --comments-file JSON: top-level value must be a JSON array of comment objects"
                .to_owned(),
        )
    })?;
    let mut comments = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let context = format!("--comments-file entry {idx}");
        if item.as_object().is_none() {
            return Err(CliError::Forge(format!(
                "invalid {context}: expected JSON object with \"path\", \"line\", and \"body\""
            )));
        }
        let path = item
            .get("path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Forge(format!(
                    "invalid {context}: missing or non-string \"path\" field"
                ))
            })?;
        let line = item
            .get("line")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                CliError::Forge(format!(
                    "invalid {context}: missing or invalid positive integer \"line\" field"
                ))
            })?;
        let body = item
            .get("body")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::Forge(format!(
                    "invalid {context}: missing or non-string \"body\" field"
                ))
            })?;
        validate_inline_comment(path, line, body, &context)?;
        comments.push(ReviewComment {
            path: path.to_owned(),
            line,
            body: body.to_owned(),
        });
    }
    Ok(comments)
}

fn load_comments_file(path: &str) -> Result<Vec<ReviewComment>, CliError> {
    let raw = if path == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf).map_err(|err| {
            CliError::Forge(format!("failed to read --comments-file from stdin: {err}"))
        })?;
        buf
    } else {
        std::fs::read_to_string(path).map_err(|err| {
            CliError::Forge(format!("failed to read --comments-file '{path}': {err}"))
        })?
    };
    parse_comments_json(&raw)
}

fn validate_inline_comment(
    path: &str,
    line: u64,
    body: &str,
    source: &str,
) -> Result<(), CliError> {
    validate_review_path(path)?;
    validate_line_number(line)?;
    if body.trim().is_empty() {
        return Err(CliError::Forge(format!(
            "invalid {source}: inline comment body must not be empty"
        )));
    }
    Ok(())
}

/// Validates and normalizes `PrReviewArgs` into [`ResolvedReviewInputs`] before any
/// forge lookup, authorization, or network call.
pub(super) fn resolve_review_inputs(args: &PrReviewArgs) -> Result<ResolvedReviewInputs, CliError> {
    if args.comment && (args.approve || args.request_changes) {
        return Err(CliError::Forge(
            "cannot combine bare --comment with --approve or --request-changes; pass --comment PATH:LINE:BODY to attach inline comments to a verdict"
                .to_owned(),
        ));
    }

    let reply_to = args.reply_to.clone();
    let resolve = match args.resolve.as_deref() {
        Some("") => Some(reply_to.clone().ok_or_else(|| {
            CliError::Forge(
                "--resolve requires a <THREAD_ID> unless paired with --reply-to <THREAD_ID>"
                    .to_owned(),
            )
        })?),
        Some(id) => Some(id.to_owned()),
        None => None,
    };
    let unresolve = match args.unresolve.as_deref() {
        Some("") => Some(reply_to.clone().ok_or_else(|| {
            CliError::Forge(
                "--unresolve requires a <THREAD_ID> unless paired with --reply-to <THREAD_ID>"
                    .to_owned(),
            )
        })?),
        Some(id) => Some(id.to_owned()),
        None => None,
    };
    if let Some(id) = reply_to.as_deref() {
        validate_thread_id(id)?;
        if args.body.as_deref().is_none_or(|b| b.trim().is_empty()) {
            return Err(CliError::Forge(
                "--reply-to requires a non-empty --body <TEXT>".to_owned(),
            ));
        }
    }
    if let Some(id) = resolve.as_deref() {
        validate_thread_id(id)?;
    }
    if let Some(id) = unresolve.as_deref() {
        validate_thread_id(id)?;
    }

    let is_thread_action = reply_to.is_some() || resolve.is_some() || unresolve.is_some();
    let has_legacy_inline = args.path.is_some() || args.line.is_some();
    let has_batch_inline = !args.comments.is_empty() || args.comments_file.is_some();

    if has_legacy_inline && has_batch_inline {
        return Err(CliError::Forge(
            "cannot combine legacy --path/--line with --comment PATH:LINE:BODY or --comments-file"
                .to_owned(),
        ));
    }
    if is_thread_action && (has_batch_inline || args.comment || has_legacy_inline) {
        return Err(CliError::Forge(
            "cannot combine thread actions (--reply-to/--resolve/--unresolve) with --comment, --comments-file, or --path/--line"
                .to_owned(),
        ));
    }

    let mut comments = Vec::new();
    if let Some(file_path) = args.comments_file.as_deref() {
        comments.extend(load_comments_file(file_path)?);
    }
    for spec in &args.comments {
        comments.push(parse_inline_comment_spec(spec)?);
    }

    let summary_body = if has_legacy_inline {
        let path = args
            .path
            .as_deref()
            .ok_or_else(|| CliError::Forge("--line requires --path <PATH>".to_owned()))?;
        let line = args
            .line
            .ok_or_else(|| CliError::Forge("--path requires --line <LINE>".to_owned()))?;
        validate_review_path(path)?;
        validate_line_number(line)?;
        let body = args.body.as_deref().unwrap_or("");
        if body.trim().is_empty() {
            return Err(CliError::Forge(
                "inline review comments (--path/--line) require a non-empty --body <TEXT>"
                    .to_owned(),
            ));
        }
        comments.push(ReviewComment {
            path: path.to_owned(),
            line,
            body: body.to_owned(),
        });
        None
    } else {
        args.body.clone()
    };

    let has_inline = !comments.is_empty();
    let action = if args.approve {
        ReviewAction::Approve
    } else if args.request_changes {
        ReviewAction::RequestChanges
    } else if args.comment
        || has_inline
        || is_thread_action
        || summary_body.as_deref().is_some_and(|b| !b.is_empty())
    {
        ReviewAction::Comment
    } else {
        return Err(CliError::Forge(
            "specify one of --approve, --request-changes, --comment, --comments-file, --body <TEXT>, --reply-to, --resolve, or --unresolve".to_owned(),
        ));
    };

    if action == ReviewAction::Comment
        && !is_thread_action
        && !has_inline
        && summary_body.as_deref().is_none_or(|b| b.trim().is_empty())
    {
        return Err(CliError::Forge(
            "--comment requires a non-empty --body <TEXT>".to_owned(),
        ));
    }

    Ok(ResolvedReviewInputs {
        action,
        summary_body,
        comments,
        reply_to,
        resolve,
        unresolve,
    })
}

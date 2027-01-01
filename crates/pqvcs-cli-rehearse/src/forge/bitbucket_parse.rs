//! JSON response parsers for Bitbucket Cloud REST API 2.0.

use pqvcs_kernel::json::JsonValue as Value;

use crate::forge::http::JsonExt;
use crate::forge::{
    derive_decision_from_reviews, ChangeRequestSummary, ChangeRequestView, CheckStatus,
    InlineComment, InlineThread, ReviewEntry, ReviewFeedback, TopLevelComment,
};

pub(super) fn parse_bb_pr_list(val: &Value) -> Vec<ChangeRequestSummary> {
    let Some(arr) = val.get("values").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter().map(parse_bb_pr_summary).collect()
}

fn parse_bb_pr_summary(item: &Value) -> ChangeRequestSummary {
    let number = item.get("id").and_then(Value::as_u64).unwrap_or(0);
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let state = match item.get("state").and_then(Value::as_str).unwrap_or("OPEN") {
        "DECLINED" | "SUPERSEDED" => "CLOSED",
        other => other,
    }
    .to_owned();
    let author = item
        .get("author")
        .and_then(|a| a.get("nickname").or_else(|| a.get("display_name")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let base_ref = item
        .get("destination")
        .and_then(|d| d.get("branch"))
        .and_then(|b| b.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let head_ref = item
        .get("source")
        .and_then(|s| s.get("branch"))
        .and_then(|b| b.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let head_oid = item
        .get("source")
        .and_then(|s| s.get("commit"))
        .and_then(|c| c.get("hash"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let url = item
        .get("links")
        .and_then(|l| l.get("html"))
        .and_then(|h| h.get("href"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let body = item
        .get("description")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    ChangeRequestSummary {
        number,
        title,
        state,
        author,
        base_ref,
        head_ref,
        head_oid,
        url,
        body,
    }
}

pub(super) fn parse_bb_pr_view(item: &Value) -> ChangeRequestView {
    let s = parse_bb_pr_summary(item);
    let is_draft = item.get("draft").and_then(Value::as_bool).unwrap_or(false);
    ChangeRequestView {
        number: s.number,
        title: s.title,
        state: s.state,
        author: s.author,
        base_ref: s.base_ref,
        head_ref: s.head_ref,
        head_oid: s.head_oid,
        url: s.url,
        body: s.body.unwrap_or_default(),
        is_draft,
    }
}

pub(super) fn parse_bb_statuses(val: &Value) -> Vec<CheckStatus> {
    let Some(arr) = val.get("values").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|s| {
            let name = s
                .get("name")
                .or_else(|| s.get("key"))
                .and_then(Value::as_str)
                .unwrap_or("status")
                .to_owned();
            let raw = s
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("INPROGRESS");
            let (state, bucket) = match raw {
                "SUCCESSFUL" => ("PASS", "pass"),
                "FAILED" => ("FAIL", "fail"),
                "STOPPED" => ("CANCELLED", "cancel"),
                _ => ("PENDING", "pending"),
            };
            CheckStatus {
                name,
                state: state.to_owned(),
                bucket: bucket.to_owned(),
                url: s
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                job_id: s.get("key").and_then(Value::as_str).map(ToOwned::to_owned),
                run_id: None,
                required: None,
            }
        })
        .collect()
}

pub(super) fn parse_bb_reviews(pr_val: &Value, comments_val: &Value) -> ReviewFeedback {
    let mut reviews = Vec::new();
    if let Some(participants) = pr_val.get("participants").and_then(Value::as_array) {
        for p in participants {
            let state_raw = p.get("state").and_then(Value::as_str).unwrap_or("");
            let approved = p.get("approved").and_then(Value::as_bool).unwrap_or(false);
            let state = if approved || state_raw == "approved" {
                "APPROVED"
            } else if state_raw == "changes_requested" {
                "CHANGES_REQUESTED"
            } else {
                continue;
            };
            let author = p
                .get("user")
                .and_then(|u| u.get("nickname").or_else(|| u.get("display_name")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            reviews.push(ReviewEntry {
                author,
                state: state.to_owned(),
                body: String::new(),
                submitted_at: p
                    .get("participated_on")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            });
        }
    }

    let mut comments = Vec::new();
    let mut threads = Vec::new();
    if let Some(arr) = comments_val.get("values").and_then(Value::as_array) {
        for c in arr {
            let id = c
                .get("id")
                .and_then(Value::as_u64)
                .map(|n| n.to_string())
                .unwrap_or_default();
            let author = c
                .get("user")
                .and_then(|u| u.get("nickname").or_else(|| u.get("display_name")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let body = c
                .get("content")
                .and_then(|ct| ct.get("raw"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let created_at = c
                .get("created_on")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(inline) = c.get("inline")
                && let Some(path) = inline.get("path").and_then(Value::as_str)
            {
                let line = inline
                    .get("to")
                    .or_else(|| inline.get("from"))
                    .and_then(Value::as_u64);
                let is_resolved = c.get("resolution").is_some()
                    && !matches!(c.get("resolution"), Some(Value::Null));
                threads.push(InlineThread {
                    id: Some(id.clone()),
                    path: path.to_owned(),
                    line,
                    is_resolved,
                    comments: vec![InlineComment {
                        id: Some(id),
                        author,
                        body,
                        created_at,
                    }],
                });
            } else {
                comments.push(TopLevelComment {
                    author,
                    body,
                    created_at,
                });
            }
        }
    }

    let review_decision = derive_decision_from_reviews(&reviews);
    ReviewFeedback {
        review_decision,
        reviews,
        comments,
        threads,
    }
}

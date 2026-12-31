//! JSON response parsing and filtering helpers for Bitbucket Data Center REST API 1.0.

use pqvcs_kernel::json::JsonValue as Value;

use crate::forge::http::JsonExt;
use crate::forge::{
    derive_decision_from_reviews, ChangeRequestSummary, ChangeRequestView, CheckStatus,
    InlineComment, InlineThread, ListChangeRequestFilters, ReviewEntry, ReviewFeedback,
    TopLevelComment,
};

pub(super) fn parse_dc_pr_list(val: &Value) -> Vec<ChangeRequestSummary> {
    let Some(arr) = val.get("values").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter().map(parse_dc_pr_summary).collect()
}

fn parse_dc_pr_summary(item: &Value) -> ChangeRequestSummary {
    let number = item.get("id").and_then(Value::as_u64).unwrap_or(0);
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let state = match item.get("state").and_then(Value::as_str).unwrap_or("OPEN") {
        "DECLINED" => "CLOSED",
        other => other,
    }
    .to_owned();
    let author = item
        .get("author")
        .and_then(|a| a.get("user"))
        .and_then(|u| u.get("slug").or_else(|| u.get("name")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let base_ref = item
        .get("toRef")
        .and_then(|r| r.get("displayId").or_else(|| r.get("id")))
        .and_then(Value::as_str)
        .map(|s| s.strip_prefix("refs/heads/").unwrap_or(s))
        .unwrap_or("")
        .to_owned();
    let head_ref = item
        .get("fromRef")
        .and_then(|r| r.get("displayId").or_else(|| r.get("id")))
        .and_then(Value::as_str)
        .map(|s| s.strip_prefix("refs/heads/").unwrap_or(s))
        .unwrap_or("")
        .to_owned();
    let head_oid = item
        .get("fromRef")
        .and_then(|r| r.get("latestCommit"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let url = item
        .get("links")
        .and_then(|l| l.get("self"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|o| o.get("href"))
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

pub(super) fn parse_dc_pr_view(item: &Value) -> ChangeRequestView {
    let s = parse_dc_pr_summary(item);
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

pub(super) fn filter_dc_summaries(
    items: &mut Vec<ChangeRequestSummary>,
    filters: &ListChangeRequestFilters,
) {
    items.retain(|item| {
        if let Some(author) = filters.author.as_deref()
            && !item.author.eq_ignore_ascii_case(author)
        {
            return false;
        }
        if let Some(base) = filters.base.as_deref()
            && item.base_ref != base
        {
            return false;
        }
        if let Some(head) = filters.head.as_deref()
            && item.head_ref != head
        {
            return false;
        }
        if let Some(search) = filters.search.as_deref() {
            let needle = search.to_ascii_lowercase();
            let hay = format!("{} {}", item.title, item.body.as_deref().unwrap_or(""))
                .to_ascii_lowercase();
            if !hay.contains(&needle) {
                return false;
            }
        }
        true
    });
}

pub(super) fn parse_dc_statuses(val: &Value) -> Vec<CheckStatus> {
    let Some(arr) = val.get("values").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|s| {
            let name = s
                .get("name")
                .or_else(|| s.get("key"))
                .and_then(Value::as_str)
                .unwrap_or("build")
                .to_owned();
            let raw = s
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("INPROGRESS");
            let (state, bucket) = match raw {
                "SUCCESSFUL" => ("PASS", "pass"),
                "FAILED" => ("FAIL", "fail"),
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

pub(super) fn parse_dc_reviews(pr_val: &Value, activities_val: &Value) -> ReviewFeedback {
    let mut reviews = Vec::new();
    if let Some(reviewers) = pr_val.get("reviewers").and_then(Value::as_array) {
        for r in reviewers {
            let status = r.get("status").and_then(Value::as_str).unwrap_or("");
            let approved = r.get("approved").and_then(Value::as_bool).unwrap_or(false);
            let state = if approved || status == "APPROVED" {
                "APPROVED"
            } else if status == "NEEDS_WORK" {
                "CHANGES_REQUESTED"
            } else {
                continue;
            };
            let author = r
                .get("user")
                .and_then(|u| u.get("slug").or_else(|| u.get("name")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            reviews.push(ReviewEntry {
                author,
                state: state.to_owned(),
                body: String::new(),
                submitted_at: String::new(),
            });
        }
    }

    let mut comments = Vec::new();
    let mut threads = Vec::new();
    if let Some(arr) = activities_val.get("values").and_then(Value::as_array) {
        for act in arr {
            if act.get("action").and_then(Value::as_str) != Some("COMMENTED") {
                continue;
            }
            let Some(c) = act.get("comment") else {
                continue;
            };
            let id = c
                .get("id")
                .and_then(Value::as_u64)
                .map(|n| n.to_string())
                .unwrap_or_default();
            let author = c
                .get("author")
                .and_then(|u| u.get("slug").or_else(|| u.get("name")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let body = c
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let created_at = c
                .get("createdDate")
                .and_then(Value::as_u64)
                .map(|n| n.to_string())
                .unwrap_or_default();
            if let Some(anchor) = act.get("commentAnchor")
                && let Some(path) = anchor.get("path").and_then(Value::as_str)
            {
                let line = anchor.get("line").and_then(Value::as_u64);
                let is_resolved = c.get("state").and_then(Value::as_str) == Some("RESOLVED");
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

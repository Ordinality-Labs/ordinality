//! JSON parsers for Gitea/Forgejo `tea` CLI responses.

use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::{
    derive_decision_from_reviews, parse_forge_json, ChangeRequestSummary, ChangeRequestView,
    ReviewEntry, ReviewFeedback, TopLevelComment,
};

pub(crate) fn parse_tea_pr_list_json(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let items = value
        .as_array()
        .ok_or_else(|| CliError::Forge("tea pulls list JSON was not an array".to_owned()))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| CliError::Forge("tea pulls list item was not an object".to_owned()))?;
        let number = obj
            .get("index")
            .or_else(|| obj.get("number"))
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::Forge("tea pulls list item missing index".to_owned()))?;
        let author = obj
            .get("user")
            .or_else(|| obj.get("poster"))
            .and_then(Value::as_object)
            .and_then(|u| u.get("login").or_else(|| u.get("username")))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let base_ref = obj
            .get("base")
            .and_then(Value::as_object)
            .and_then(|b| b.get("ref"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let head_ref = obj
            .get("head")
            .and_then(Value::as_object)
            .and_then(|h| h.get("ref"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let head_oid = obj
            .get("head")
            .and_then(Value::as_object)
            .and_then(|h| h.get("sha"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        out.push(ChangeRequestSummary {
            number,
            title: obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            state: obj
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("open")
                .to_ascii_uppercase(),
            author,
            base_ref,
            head_ref,
            head_oid,
            url: obj
                .get("html_url")
                .or_else(|| obj.get("url"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            body: obj.get("body").and_then(Value::as_str).map(str::to_owned),
        });
    }
    Ok(out)
}

pub(crate) fn parse_tea_pr_view_json(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "tea returned empty output for pull request view".to_owned(),
        ));
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("tea pull view JSON was not an object".to_owned()))?;
    let number = obj
        .get("index")
        .or_else(|| obj.get("number"))
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("tea pull view JSON missing index".to_owned()))?;
    let author = obj
        .get("user")
        .or_else(|| obj.get("poster"))
        .and_then(Value::as_object)
        .and_then(|u| u.get("login").or_else(|| u.get("username")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let base_ref = obj
        .get("base")
        .and_then(Value::as_object)
        .and_then(|b| b.get("ref"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let head_ref = obj
        .get("head")
        .and_then(Value::as_object)
        .and_then(|h| h.get("ref"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let head_oid = obj
        .get("head")
        .and_then(Value::as_object)
        .and_then(|h| h.get("sha"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    Ok(ChangeRequestView {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state: obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_ascii_uppercase(),
        author,
        base_ref,
        head_ref,
        head_oid,
        url: obj
            .get("html_url")
            .or_else(|| obj.get("url"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft: obj.get("draft").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn normalize_tea_review_state(raw: &str) -> String {
    match raw.trim().to_ascii_uppercase().as_str() {
        "APPROVED" | "APPROVE" => "APPROVED".to_owned(),
        "REQUEST_CHANGES" | "CHANGES_REQUESTED" | "REJECT" | "REJECTED" => {
            "CHANGES_REQUESTED".to_owned()
        }
        "COMMENT" | "COMMENTED" => "COMMENTED".to_owned(),
        "DISMISSED" => "DISMISSED".to_owned(),
        "PENDING" => "PENDING".to_owned(),
        other => other.to_owned(),
    }
}

fn tea_login(obj: &std::collections::BTreeMap<String, Value>) -> String {
    obj.get("user")
        .or_else(|| obj.get("poster"))
        .or_else(|| obj.get("author"))
        .and_then(Value::as_object)
        .and_then(|u| u.get("login").or_else(|| u.get("username")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

pub(crate) fn parse_tea_reviews_json(stdout: &str) -> Result<ReviewFeedback, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(ReviewFeedback::default());
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("tea pull comments JSON was not an object".to_owned()))?;

    let mut reviews = Vec::new();
    if let Some(raw_reviews) = obj.get("reviews").and_then(Value::as_array) {
        for rev_obj in raw_reviews.iter().filter_map(Value::as_object) {
            let raw_state = rev_obj
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("COMMENTED");
            reviews.push(ReviewEntry {
                author: tea_login(rev_obj),
                state: normalize_tea_review_state(raw_state),
                body: rev_obj
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                submitted_at: rev_obj
                    .get("submitted_at")
                    .or_else(|| rev_obj.get("created_at"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
    }

    let mut comments = Vec::new();
    if let Some(raw_comments) = obj.get("comments").and_then(Value::as_array) {
        for c in raw_comments.iter().filter_map(Value::as_object) {
            comments.push(TopLevelComment {
                author: tea_login(c),
                body: c
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                created_at: c
                    .get("created_at")
                    .or_else(|| c.get("created"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
    }

    let review_decision = obj
        .get("review_decision")
        .or_else(|| obj.get("reviewDecision"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| derive_decision_from_reviews(&reviews));
    Ok(ReviewFeedback {
        review_decision,
        reviews,
        comments,
        threads: Vec::new(),
    })
}

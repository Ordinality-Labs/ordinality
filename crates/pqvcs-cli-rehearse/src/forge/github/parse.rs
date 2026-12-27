//! Output parsers for `gh` CLI JSON and TSV responses.

use std::collections::BTreeMap;

use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::{
    parse_forge_json, ChangeRequestSummary, ChangeRequestView, CheckStatus, ForgeStatus,
};

pub(super) fn parse_pr_list(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let value = parse_forge_json(trimmed)?;
        let items = value
            .as_array()
            .ok_or_else(|| CliError::Forge("gh pr list JSON was not an array".to_owned()))?;
        let mut prs = Vec::with_capacity(items.len());
        for item in items {
            let obj = item.as_object().ok_or_else(|| {
                CliError::Forge("gh pr list element was not an object".to_owned())
            })?;
            let number = obj
                .get("number")
                .and_then(Value::as_u64)
                .ok_or_else(|| CliError::Forge("gh pr list item missing number".to_owned()))?;
            let author = obj
                .get("author")
                .and_then(Value::as_object)
                .and_then(|a| a.get("login"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            prs.push(ChangeRequestSummary {
                number,
                title: obj
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                state: obj
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("OPEN")
                    .to_owned(),
                author,
                base_ref: obj
                    .get("baseRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                head_ref: obj
                    .get("headRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                head_oid: obj
                    .get("headRefOid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                url: obj
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                body: obj.get("body").and_then(Value::as_str).map(str::to_owned),
            });
        }
        return Ok(prs);
    }

    let mut prs = Vec::new();
    for line in stdout.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 8 {
            let number_raw = fields.first().copied().unwrap_or_default();
            let number = number_raw.parse::<u64>().map_err(|_| {
                CliError::Forge("gh printed a PR number this version cannot read".to_owned())
            })?;
            let body = fields.get(8).copied().map(unescape_tsv_field);
            prs.push(ChangeRequestSummary {
                number,
                title: unescape_tsv_field(fields.get(1).copied().unwrap_or_default()),
                state: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
                author: unescape_tsv_field(fields.get(3).copied().unwrap_or_default()),
                base_ref: unescape_tsv_field(fields.get(4).copied().unwrap_or_default()),
                head_ref: unescape_tsv_field(fields.get(5).copied().unwrap_or_default()),
                head_oid: unescape_tsv_field(fields.get(6).copied().unwrap_or_default())
                    .to_ascii_lowercase(),
                url: unescape_tsv_field(fields.get(7).copied().unwrap_or_default()),
                body,
            });
        } else if fields.len() == 3 {
            // Backward-compatible 3-column TSV (`number`, `head_oid`, `head_ref`).
            let number_raw = fields.first().copied().unwrap_or_default();
            let number = number_raw.parse::<u64>().map_err(|_| {
                CliError::Forge("gh printed a PR number this version cannot read".to_owned())
            })?;
            prs.push(ChangeRequestSummary {
                number,
                title: String::new(),
                state: "OPEN".to_owned(),
                author: String::new(),
                base_ref: String::new(),
                head_ref: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
                head_oid: unescape_tsv_field(fields.get(1).copied().unwrap_or_default())
                    .to_ascii_lowercase(),
                url: String::new(),
                body: None,
            });
        } else {
            return Err(CliError::Forge(
                "gh printed a line this version cannot read".to_owned(),
            ));
        }
    }
    Ok(prs)
}

pub(super) fn parse_pr_view(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "gh returned empty output for pr view".to_owned(),
        ));
    }
    if trimmed.starts_with('{') {
        return parse_pr_view_json(trimmed);
    }
    let line = stdout
        .lines()
        .find(|line| !line.is_empty())
        .ok_or_else(|| CliError::Forge("gh returned empty output for pr view".to_owned()))?;
    parse_pr_view_tsv(line)
}

pub(super) fn parse_pr_view_json(input: &str) -> Result<ChangeRequestView, CliError> {
    let value = parse_forge_json(input)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("gh pr view JSON was not an object".to_owned()))?;
    let number = obj
        .get("number")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("gh pr view JSON missing number".to_owned()))?;
    let author = obj
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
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
            .unwrap_or_default()
            .to_owned(),
        author,
        base_ref: obj
            .get("baseRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_ref: obj
            .get("headRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_oid: obj
            .get("headRefOid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase(),
        url: obj
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft: obj.get("isDraft").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn parse_pr_view_tsv(line: &str) -> Result<ChangeRequestView, CliError> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() < 9 {
        return Err(CliError::Forge(
            "gh printed a pr view line this version cannot read".to_owned(),
        ));
    }
    let number_raw = fields.first().copied().unwrap_or_default();
    let number = number_raw.parse::<u64>().map_err(|_| {
        CliError::Forge("gh printed a PR number this version cannot read".to_owned())
    })?;
    let is_draft = fields
        .get(9)
        .copied()
        .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("true"));
    Ok(ChangeRequestView {
        number,
        title: unescape_tsv_field(fields.get(1).copied().unwrap_or_default()),
        state: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
        author: unescape_tsv_field(fields.get(3).copied().unwrap_or_default()),
        base_ref: unescape_tsv_field(fields.get(4).copied().unwrap_or_default()),
        head_ref: unescape_tsv_field(fields.get(5).copied().unwrap_or_default()),
        head_oid: unescape_tsv_field(fields.get(6).copied().unwrap_or_default())
            .to_ascii_lowercase(),
        url: unescape_tsv_field(fields.get(7).copied().unwrap_or_default()),
        body: unescape_tsv_field(fields.get(8).copied().unwrap_or_default()),
        is_draft,
    })
}

fn parse_summary_object(obj: &BTreeMap<String, Value>) -> Result<ChangeRequestSummary, CliError> {
    let number = obj
        .get("number")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("gh PR JSON item missing number".to_owned()))?;
    let author = obj
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(ChangeRequestSummary {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state: obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("OPEN")
            .to_owned(),
        author,
        base_ref: obj
            .get("baseRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_ref: obj
            .get("headRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_oid: obj
            .get("headRefOid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase(),
        url: obj
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj.get("body").and_then(Value::as_str).map(str::to_owned),
    })
}

pub(super) fn parse_pr_checks(stdout: &str) -> Result<Vec<CheckStatus>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let value = parse_forge_json(trimmed)?;
        let items = value
            .as_array()
            .ok_or_else(|| CliError::Forge("gh pr checks JSON was not an array".to_owned()))?;
        let mut checks = Vec::with_capacity(items.len());
        for item in items {
            let obj = item.as_object().ok_or_else(|| {
                CliError::Forge("gh pr checks element was not an object".to_owned())
            })?;
            let state = obj
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN")
                .to_owned();
            let bucket = obj
                .get("bucket")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| normalize_check_bucket(&state));
            checks.push(CheckStatus {
                name: obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                state,
                bucket,
                url: obj
                    .get("link")
                    .or_else(|| obj.get("url"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
        return Ok(checks);
    }

    let mut checks = Vec::new();
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 2 {
            let name = fields
                .first()
                .copied()
                .unwrap_or_default()
                .trim()
                .to_owned();
            let state = fields
                .get(1)
                .copied()
                .unwrap_or_default()
                .trim()
                .to_ascii_uppercase();
            let bucket = normalize_check_bucket(&state);
            let url = fields
                .get(3)
                .or_else(|| fields.get(2))
                .copied()
                .map(str::trim)
                .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                .unwrap_or_default()
                .to_owned();
            checks.push(CheckStatus {
                name,
                state,
                bucket,
                url,
            });
        }
    }
    Ok(checks)
}

fn normalize_check_bucket(state: &str) -> String {
    match state.to_ascii_lowercase().as_str() {
        "pass" | "success" | "neutral" | "completed" => "pass".to_owned(),
        "fail" | "failure" | "error" | "timed_out" | "action_required" => "fail".to_owned(),
        "skipping" | "skipped" => "skipping".to_owned(),
        "cancel" | "cancelled" | "canceled" => "cancel".to_owned(),
        _ => "pending".to_owned(),
    }
}

pub(super) fn parse_pr_status_json(stdout: &str) -> Result<ForgeStatus, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(ForgeStatus::default());
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("gh pr status JSON was not an object".to_owned()))?;
    let current_branch = match obj.get("currentBranch") {
        Some(Value::Object(map)) => Some(parse_summary_object(map)?),
        _ => None,
    };
    let parse_list = |key: &str| -> Result<Vec<ChangeRequestSummary>, CliError> {
        let Some(arr) = obj.get(key).and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(map) = item.as_object() {
                out.push(parse_summary_object(map)?);
            }
        }
        Ok(out)
    };
    let created_by_you = parse_list("createdBy")?;
    let review_requested = if obj.contains_key("needsReview") {
        parse_list("needsReview")?
    } else {
        parse_list("reviewRequested")?
    };
    Ok(ForgeStatus {
        current_branch,
        created_by_you,
        review_requested,
    })
}

fn unescape_tsv_field(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

//! Shared pagination helpers for native forge HTTP adapters:
//! - RFC 8288 `Link` headers (`rel="next"`) — GitHub, Gitea, Forgejo
//! - `X-Next-Page` headers — GitLab, Gitea, Forgejo
//! - JSON `"next"` URLs — Bitbucket Cloud
//! - `isLastPage` / `nextPageStart` — Bitbucket Data Center
//! - `x-ms-continuationtoken` / `$skip` — Azure DevOps

use pqvcs_kernel::json::JsonValue;

use crate::error::CliError;
use crate::forge::auth::ForgeAuth;
use crate::forge::http::{ForgeHttpClient, HttpResponse, JsonExt};
use crate::forge::http_util::url_encode;

/// Upper bound on paginated list items matching `commands::pr::MAX_LIST_LIMIT`.
pub(crate) const MAX_LIST_LIMIT: usize = 1000;

/// Hard safety cap on pages fetched for a single paginated query.
pub(crate) const MAX_PAGINATION_PAGES: usize = 100;

/// Parses RFC 8288 `Link` response headers and returns the first URL with `rel="next"`.
pub(crate) fn parse_link_next(headers: &[(String, String)]) -> Option<String> {
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("link") {
            continue;
        }
        for part in value.split(',') {
            let trimmed = part.trim();
            let Some(after_lt) = trimmed.strip_prefix('<') else {
                continue;
            };
            let Some((url, params)) = after_lt.split_once('>') else {
                continue;
            };
            let is_next = params.split(';').skip(1).any(|param| {
                let Some((k, v)) = param.split_once('=') else {
                    return false;
                };
                if !k.trim().eq_ignore_ascii_case("rel") {
                    return false;
                }
                let unquoted = v.trim().trim_matches('"');
                unquoted
                    .split_whitespace()
                    .any(|token| token.eq_ignore_ascii_case("next"))
            });
            if is_next {
                let clean = url.trim();
                if !clean.is_empty() {
                    return Some(clean.to_owned());
                }
            }
        }
    }
    None
}

/// Extracts a positive page number from the `X-Next-Page` response header.
pub(crate) fn parse_next_page_header(headers: &[(String, String)]) -> Option<u32> {
    headers.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case("x-next-page") {
            v.trim().parse::<u32>().ok().filter(|&n| n > 0)
        } else {
            None
        }
    })
}

/// Extracts a non-empty `"next"` URL from a JSON object (e.g. Bitbucket Cloud).
pub(crate) fn extract_json_next_url(val: &JsonValue) -> Option<String> {
    val.get("next")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Extracts a non-empty Azure DevOps `x-ms-continuationtoken` response header.
pub(crate) fn extract_continuation_token(headers: &[(String, String)]) -> Option<String> {
    headers.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case("x-ms-continuationtoken") {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        } else {
            None
        }
    })
}

/// Extracts `nextPageStart` from a Bitbucket Data Center paged response when `isLastPage == false`.
pub(crate) fn extract_bitbucket_dc_next_start(val: &JsonValue) -> Option<u64> {
    let is_last = val
        .get("isLastPage")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    if is_last {
        return None;
    }
    val.get("nextPageStart").and_then(JsonValue::as_u64)
}

/// Appends or replaces a query parameter `key=value` on `url` (percent-encoding `value`).
pub(crate) fn set_query_param(url: &str, key: &str, value: &str) -> String {
    let (without_frag, frag) = match url.split_once('#') {
        Some((before, f)) => (before, Some(f)),
        None => (url, None),
    };
    let encoded_val = url_encode(value);
    let mut out = match without_frag.split_once('?') {
        None => format!("{without_frag}?{key}={encoded_val}"),
        Some((base, query)) => {
            let mut replaced = false;
            let mut params = Vec::new();
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let param_key = pair.split_once('=').map_or(pair, |(k, _)| k);
                if param_key == key {
                    if !replaced {
                        params.push(format!("{key}={encoded_val}"));
                        replaced = true;
                    }
                } else {
                    params.push(pair.to_owned());
                }
            }
            if !replaced {
                params.push(format!("{key}={encoded_val}"));
            }
            format!("{base}?{}", params.join("&"))
        }
    };
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Resolves a potentially relative URL (`Location`, `Link`, or JSON `next`) against `base_url`.
pub(crate) fn resolve_relative_url(base_url: &str, target: &str) -> Result<String, CliError> {
    let target = target.trim();
    if target.is_empty() {
        return Err(CliError::Forge(
            "empty redirect or pagination URL".to_owned(),
        ));
    }
    if target.starts_with("https://") || target.starts_with("http://") {
        return Ok(target.to_owned());
    }
    let (scheme, after_scheme) = if let Some(rest) = base_url.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(CliError::Forge(
            "cannot resolve relative URL against unsupported base scheme".to_owned(),
        ));
    };

    if let Some(schemeless) = target.strip_prefix("//") {
        return Ok(format!("{scheme}://{schemeless}"));
    }

    let (authority, base_path_query) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, "/"),
    };
    let origin = format!("{scheme}://{authority}");

    if target.starts_with('/') {
        return Ok(format!("{origin}{target}"));
    }
    let base_path = base_path_query
        .split_once('?')
        .map_or(base_path_query, |(p, _)| p);
    if target.starts_with('?') {
        return Ok(format!("{origin}{base_path}{target}"));
    }
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..idx.saturating_add(1)],
        None => "/",
    };
    let (rel_path, rel_query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let normalized = normalize_dot_segments(&format!("{dir}{rel_path}"));
    match rel_query {
        Some(q) => Ok(format!("{origin}{normalized}?{q}")),
        None => Ok(format!("{origin}{normalized}")),
    }
}

fn normalize_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = format!("/{}", stack.join("/"));
    if trailing_slash && out.len() > 1 {
        out.push('/');
    }
    out
}

/// Fetches a paginated JSON array using RFC 8288 `Link: rel="next"` (with `X-Next-Page` fallback).
pub(crate) fn fetch_paginated_link_array(
    client: &ForgeHttpClient,
    initial_url: &str,
    auth: Option<&ForgeAuth>,
    extra_headers: &[(&str, &str)],
    forge_label: &str,
    max_items: usize,
) -> Result<Vec<JsonValue>, CliError> {
    let mut items = Vec::new();
    let mut next_url = Some(initial_url.to_owned());
    let mut pages = 0usize;
    while let Some(url) = next_url.take() {
        if pages >= MAX_PAGINATION_PAGES || items.len() >= max_items {
            break;
        }
        pages = pages.saturating_add(1);
        let resp = get_json_response(client, &url, auth, extra_headers)?;
        let val = resp.json(forge_label)?;
        if let Some(arr) = val.as_array() {
            items.extend(arr.iter().cloned());
        }
        if items.len() >= max_items {
            break;
        }
        if let Some(link) = parse_link_next(&resp.headers) {
            next_url = Some(resolve_relative_url(&url, &link)?);
        } else if let Some(next_page) = parse_next_page_header(&resp.headers) {
            next_url = Some(set_query_param(&url, "page", &next_page.to_string()));
        }
    }
    items.truncate(max_items);
    Ok(items)
}

/// Fetches a paginated JSON object field array (e.g. GitHub `{"check_runs": [...]}`) via `Link: rel="next"`.
pub(crate) fn fetch_paginated_link_field(
    client: &ForgeHttpClient,
    initial_url: &str,
    field: &str,
    auth: Option<&ForgeAuth>,
    extra_headers: &[(&str, &str)],
    forge_label: &str,
    max_items: usize,
) -> Result<Vec<JsonValue>, CliError> {
    let mut items = Vec::new();
    let mut next_url = Some(initial_url.to_owned());
    let mut pages = 0usize;
    while let Some(url) = next_url.take() {
        if pages >= MAX_PAGINATION_PAGES || items.len() >= max_items {
            break;
        }
        pages = pages.saturating_add(1);
        let resp = get_json_response(client, &url, auth, extra_headers)?;
        let val = resp.json(forge_label)?;
        if let Some(arr) = val.get(field).and_then(JsonValue::as_array) {
            items.extend(arr.iter().cloned());
        }
        if items.len() >= max_items {
            break;
        }
        if let Some(link) = parse_link_next(&resp.headers) {
            next_url = Some(resolve_relative_url(&url, &link)?);
        }
    }
    items.truncate(max_items);
    Ok(items)
}

/// Fetches a paginated JSON `"values"` array following JSON `"next"` URLs (Bitbucket Cloud).
pub(crate) fn fetch_paginated_json_next_values(
    client: &ForgeHttpClient,
    initial_url: &str,
    auth: Option<&ForgeAuth>,
    extra_headers: &[(&str, &str)],
    forge_label: &str,
    max_items: usize,
) -> Result<Vec<JsonValue>, CliError> {
    let mut items = Vec::new();
    let mut next_url = Some(initial_url.to_owned());
    let mut pages = 0usize;
    while let Some(url) = next_url.take() {
        if pages >= MAX_PAGINATION_PAGES || items.len() >= max_items {
            break;
        }
        pages = pages.saturating_add(1);
        let val = client.get_json(&url, auth, extra_headers, forge_label)?;
        if let Some(arr) = val.get("values").and_then(JsonValue::as_array) {
            items.extend(arr.iter().cloned());
        }
        if items.len() >= max_items {
            break;
        }
        if let Some(next) = extract_json_next_url(&val) {
            next_url = Some(resolve_relative_url(&url, &next)?);
        }
    }
    items.truncate(max_items);
    Ok(items)
}

/// Fetches a paginated Bitbucket Data Center `"values"` array using `isLastPage` / `nextPageStart`.
pub(crate) fn fetch_paginated_dc_values(
    client: &ForgeHttpClient,
    initial_url: &str,
    auth: Option<&ForgeAuth>,
    extra_headers: &[(&str, &str)],
    forge_label: &str,
    max_items: usize,
) -> Result<Vec<JsonValue>, CliError> {
    let mut items = Vec::new();
    let mut next_url = Some(initial_url.to_owned());
    let mut pages = 0usize;
    while let Some(url) = next_url.take() {
        if pages >= MAX_PAGINATION_PAGES || items.len() >= max_items {
            break;
        }
        pages = pages.saturating_add(1);
        let val = client.get_json(&url, auth, extra_headers, forge_label)?;
        if let Some(arr) = val.get("values").and_then(JsonValue::as_array) {
            items.extend(arr.iter().cloned());
        }
        if items.len() >= max_items {
            break;
        }
        if let Some(next_start) = extract_bitbucket_dc_next_start(&val) {
            next_url = Some(set_query_param(&url, "start", &next_start.to_string()));
        }
    }
    items.truncate(max_items);
    Ok(items)
}

fn get_json_response(
    client: &ForgeHttpClient,
    url: &str,
    auth: Option<&ForgeAuth>,
    extra_headers: &[(&str, &str)],
) -> Result<HttpResponse, CliError> {
    client.request(
        "GET",
        url,
        auth,
        None,
        None,
        Some("application/json"),
        extra_headers,
    )
}

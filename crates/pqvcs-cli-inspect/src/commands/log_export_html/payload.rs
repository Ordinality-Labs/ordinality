//! Inline JSON payload serialization for the offline HTML DAG viewer.

use std::collections::HashMap;
use std::fmt::Write as _;

use pqvcs_cli_engine::commands::diff_core::{
    detect_language, tokenize_line, Language, TokenKind, TokenSpan,
};
use pqvcs_kernel::hash::ObjectId;

use super::super::log_export::{ExportMode, ExportNode, RunCluster};
use super::{
    escape_json_string, kind_class, kind_label, node_center_x, node_center_y, run_accent_index,
    CARD_WIDTH,
};

const MAX_PATCH_SYNTAX_LINE_BYTES: usize = 1024;

fn token_kind_code(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Plain => "",
        TokenKind::Keyword => "kw",
        TokenKind::String => "str",
        TokenKind::Comment => "com",
        TokenKind::Number => "num",
        TokenKind::Type => "typ",
    }
}

fn tokenize_patch_line(line: &str, lang: Language) -> Option<Vec<(&'static str, &str)>> {
    if line.starts_with("diff ")
        || line.starts_with("---")
        || line.starts_with("+++")
        || line.starts_with("@@")
    {
        return None;
    }
    let first = line.as_bytes().first().copied()?;
    if !matches!(first, b'+' | b'-' | b' ') {
        return None;
    }
    let code = line.get(1..)?;
    if code.is_empty() || code.len() > MAX_PATCH_SYNTAX_LINE_BYTES {
        return None;
    }
    let spans: Vec<TokenSpan<'_>> = tokenize_line(code, lang, MAX_PATCH_SYNTAX_LINE_BYTES);
    if !spans.iter().any(|span| span.kind != TokenKind::Plain) {
        return None;
    }
    Some(
        spans
            .into_iter()
            .map(|span| (token_kind_code(span.kind), span.text))
            .collect(),
    )
}

fn write_json_patch_tokens(out: &mut String, path: &str, patch: &str) {
    let Some(lang) = detect_language(path.as_bytes()) else {
        return;
    };
    let lines: Vec<Option<Vec<(&'static str, &str)>>> = patch
        .split('\n')
        .map(|raw| {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            tokenize_patch_line(line, lang)
        })
        .collect();
    if !lines.iter().any(Option::is_some) {
        return;
    }
    out.push_str(",\"patchTokens\":[");
    for (line_idx, maybe_spans) in lines.iter().enumerate() {
        if line_idx > 0 {
            out.push(',');
        }
        match maybe_spans {
            None => out.push_str("null"),
            Some(spans) => {
                out.push('[');
                for (span_idx, &(kind_code, text)) in spans.iter().enumerate() {
                    if span_idx > 0 {
                        out.push(',');
                    }
                    out.push_str("[\"");
                    out.push_str(kind_code);
                    out.push_str("\",\"");
                    out.push_str(&escape_json_string(text));
                    out.push_str("\"]");
                }
                out.push(']');
            }
        }
    }
    out.push(']');
}

fn write_json_string_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&escape_json_string(item));
        out.push('"');
    }
    out.push(']');
}

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push('"');
            out.push_str(&escape_json_string(text));
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

pub(super) fn build_json_payload(
    mode: ExportMode,
    nodes: &[ExportNode],
    node_ids: &HashMap<ObjectId, String>,
    index_by_id: &HashMap<&ObjectId, usize>,
    clusters: &[RunCluster],
    lanes: &[usize],
    card_x: usize,
) -> String {
    let mut children_by_idx: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for (idx, node) in nodes.iter().enumerate() {
        for parent in &node.parents {
            if let Some(&p_idx) = index_by_id.get(parent)
                && let Some(children) = children_by_idx.get_mut(p_idx)
            {
                children.push(idx);
            }
        }
    }

    let mode_str = match mode {
        ExportMode::Log => "log",
        ExportMode::Evolog => "evolog",
    };
    let mut out = format!("{{\"mode\":\"{mode_str}\",\"nodes\":[");
    for (idx, node) in nodes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let dom_id = node_ids.get(&node.id).map_or("", String::as_str);
        let col = lanes.get(idx).copied().unwrap_or(0);
        let cx = node_center_x(col);
        let cy = node_center_y(idx);
        let center_x = cx.saturating_add(card_x.saturating_add(CARD_WIDTH)) / 2;
        let _ = write!(
            out,
            "{{\"idx\":{idx},\"id\":\"{}\",\"x\":{center_x},\"y\":{cy},\"change\":\"{}\",\"rev\":\"{}\",\"kind\":\"{}\",\"kindClass\":\"{}\",\"hasConflict\":{},\"description\":\"{}\",\"signer\":\"{}\",\"timestamp\":\"{}\",\"runId\":",
            escape_json_string(dom_id),
            escape_json_string(&node.change_prefix),
            escape_json_string(&node.rev_prefix),
            escape_json_string(kind_label(node.kind, node.has_conflict)),
            escape_json_string(kind_class(node.kind, node.has_conflict)),
            node.has_conflict,
            escape_json_string(&node.description),
            escape_json_string(&node.signer),
            escape_json_string(&node.timestamp),
        );
        write_json_opt_str(&mut out, node.run_id.as_deref());
        out.push_str(",\"opType\":");
        write_json_opt_str(&mut out, node.op_type.as_deref());
        out.push_str(",\"opTag\":");
        write_json_opt_str(&mut out, node.op_tag.as_deref());
        out.push_str(",\"branches\":");
        write_json_string_array(&mut out, &node.branches);
        out.push_str(",\"tags\":");
        write_json_string_array(&mut out, &node.tags);
        out.push_str(",\"remotes\":");
        write_json_string_array(&mut out, &node.remotes);
        out.push_str(",\"parents\":[");
        let mut first_parent = true;
        for parent in &node.parents {
            if let Some(&p_idx) = index_by_id.get(parent) {
                if !first_parent {
                    out.push(',');
                }
                first_parent = false;
                let p_rev = nodes.get(p_idx).map_or("", |n| n.rev_prefix.as_str());
                let p_change = nodes.get(p_idx).map_or("", |n| n.change_prefix.as_str());
                let _ = write!(
                    out,
                    "{{\"idx\":{p_idx},\"change\":\"{}\",\"rev\":\"{}\"}}",
                    escape_json_string(p_change),
                    escape_json_string(p_rev)
                );
            }
        }
        out.push_str("],\"children\":[");
        if let Some(children) = children_by_idx.get(idx) {
            for (c_pos, &c_idx) in children.iter().enumerate() {
                if c_pos > 0 {
                    out.push(',');
                }
                let c_rev = nodes.get(c_idx).map_or("", |n| n.rev_prefix.as_str());
                let c_change = nodes.get(c_idx).map_or("", |n| n.change_prefix.as_str());
                let _ = write!(
                    out,
                    "{{\"idx\":{c_idx},\"change\":\"{}\",\"rev\":\"{}\"}}",
                    escape_json_string(c_change),
                    escape_json_string(c_rev)
                );
            }
        }
        out.push_str("],\"files\":[");
        for (f_pos, file) in node.files.iter().enumerate() {
            if f_pos > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"path\":\"{}\",\"status\":\"{}\",\"stat\":",
                escape_json_string(&file.path),
                escape_json_string(&file.status),
            );
            write_json_opt_str(&mut out, file.stat.as_deref());
            if let Some(patch) = file.patch.as_deref() {
                out.push_str(",\"patch\":\"");
                out.push_str(&escape_json_string(patch));
                out.push('"');
                write_json_patch_tokens(&mut out, &file.path, patch);
            }
            out.push('}');
        }
        let _ = write!(out, "],\"filesOverflow\":{}}}", node.files_overflow);
    }
    out.push_str("],\"runs\":[");
    for (c_idx, cluster) in clusters.iter().enumerate() {
        if c_idx > 0 {
            out.push(',');
        }
        let accent_idx = run_accent_index(c_idx);
        let _ = write!(
            out,
            "{{\"runId\":\"{}\",\"safeId\":\"{}\",\"count\":{},\"accent\":\"var(--run-accent-{accent_idx})\"}}",
            escape_json_string(&cluster.run_id),
            escape_json_string(&cluster.safe_id),
            cluster.node_indices.len(),
        );
    }
    out.push_str("]}");
    out
}

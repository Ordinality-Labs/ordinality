//! Read-only file inspection MCP tools (`ord file show|list|search|annotate`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{
    opt_bool, opt_str, opt_str_list, opt_u64, read_only_annotations, req_non_empty_str,
    ToolArgsError,
};

/// Read-only file inspection tools.
pub(super) fn read_only_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_file_show".to_owned(),
            description: "Read bounded contents of a tracked file at any revision without modifying the working copy (`ord file show --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1, "description": "Repository path to the file to read." },
                    "revision": { "type": "string", "minLength": 1, "description": "Revision to read from (default `@`)." },
                    "max_bytes": { "type": "integer", "minimum": 1, "description": "Maximum number of file bytes to return before truncating (`--max-bytes`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Show File Contents"),
        },
        ToolDefinition {
            name: "ord_file_list".to_owned(),
            description: "List tracked files in a revision tree in sorted order (`ord file list --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "minLength": 1, "description": "Revision to list (default `@`)." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional path prefixes to filter listed files."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("List Tracked Files"),
        },
        ToolDefinition {
            name: "ord_file_search".to_owned(),
            description: "Search tracked text files in a revision tree for a regex or literal pattern (`ord file search --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["pattern"],
                "properties": {
                    "pattern": { "type": "string", "minLength": 1, "description": "Regular expression (or literal string with `fixed_strings: true`) to search for." },
                    "revision": { "type": "string", "minLength": 1, "description": "Revision to search (default `@`)." },
                    "fixed_strings": { "type": "boolean", "description": "Interpret `pattern` as a literal string (`-F`)." },
                    "ignore_case": { "type": "boolean", "description": "Perform case-insensitive matching (`-i`)." },
                    "context": { "type": "integer", "minimum": 0, "description": "Lines of leading and trailing context around each match (`-C`)." },
                    "after_context": { "type": "integer", "minimum": 0, "description": "Lines of trailing context after each match (`-A`)." },
                    "before_context": { "type": "integer", "minimum": 0, "description": "Lines of leading context before each match (`-B`)." },
                    "files_with_matches": { "type": "boolean", "description": "Return only paths of files with at least one match (`-l`)." },
                    "count": { "type": "boolean", "description": "Return only matching line counts per file (`-c`)." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional path prefixes to restrict the search."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Search Tracked Files"),
        },
        ToolDefinition {
            name: "ord_file_annotate".to_owned(),
            description: "Attribute each line of a file to its originating revision and signer (`ord file annotate --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1, "description": "Repository path to the file to annotate." },
                    "revision": { "type": "string", "minLength": 1, "description": "Revision to inspect (default `@`)." },
                    "lines": { "type": "string", "minLength": 1, "description": "Inclusive 1-based line range `START,END` (`-L`)." },
                    "ignore_all_space": { "type": "boolean", "description": "Ignore all whitespace when comparing lines across revisions (`-w`)." },
                    "ignore_revs": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Ignore edits introduced by these revisions (`--ignore-rev`)."
                    },
                    "ignore_revs_file": { "type": "string", "description": "Read revisions to ignore from file, or `\"\"` to disable (`--ignore-revs-file`)." },
                    "no_follow": { "type": "boolean", "description": "Do not follow file renames when attributing lines (`--no-follow`)." },
                    "find_renames": { "type": "integer", "minimum": 0, "maximum": 100, "description": "Detect renamed files with similarity percentage 0..=100 (`-M`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Annotate File Lines"),
        },
    ]
}

pub(super) fn build_file_show_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let path = req_non_empty_str(map, "path")?;
    let mut out = vec!["file".to_owned(), "show".to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        if rev.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`revision` must be a non-empty string".to_owned(),
            ));
        }
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if let Some(max_bytes) = opt_u64(map, "max_bytes")? {
        if max_bytes == 0 {
            return Err(ToolArgsError::InvalidParams(
                "`max_bytes` must be at least 1".to_owned(),
            ));
        }
        out.push("--max-bytes".to_owned());
        out.push(max_bytes.to_string());
    }
    out.push("--".to_owned());
    out.push(path.to_owned());
    Ok(out)
}

pub(super) fn build_file_list_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["file".to_owned(), "list".to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        if rev.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`revision` must be a non-empty string".to_owned(),
            ));
        }
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    let paths = opt_str_list(map, "paths")?;
    if paths.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`paths` elements must be non-empty strings".to_owned(),
        ));
    }
    if !paths.is_empty() {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}

pub(super) fn build_file_search_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let pattern = req_non_empty_str(map, "pattern")?;
    let files_with_matches = opt_bool(map, "files_with_matches")?;
    let count = opt_bool(map, "count")?;
    if files_with_matches && count {
        return Err(ToolArgsError::InvalidParams(
            "`files_with_matches` and `count` are mutually exclusive".to_owned(),
        ));
    }

    let mut out = vec!["file".to_owned(), "search".to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        if rev.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`revision` must be a non-empty string".to_owned(),
            ));
        }
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if opt_bool(map, "fixed_strings")? {
        out.push("-F".to_owned());
    }
    if opt_bool(map, "ignore_case")? {
        out.push("-i".to_owned());
    }
    if let Some(ctx) = opt_u64(map, "context")? {
        out.push("--context".to_owned());
        out.push(ctx.to_string());
    }
    if let Some(after) = opt_u64(map, "after_context")? {
        out.push("--after-context".to_owned());
        out.push(after.to_string());
    }
    if let Some(before) = opt_u64(map, "before_context")? {
        out.push("--before-context".to_owned());
        out.push(before.to_string());
    }
    if files_with_matches {
        out.push("--files-with-matches".to_owned());
    }
    if count {
        out.push("--count".to_owned());
    }
    let paths = opt_str_list(map, "paths")?;
    if paths.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`paths` elements must be non-empty strings".to_owned(),
        ));
    }
    out.push("--".to_owned());
    out.push(pattern.to_owned());
    out.extend(paths);
    Ok(out)
}

pub(super) fn build_file_annotate_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let path = req_non_empty_str(map, "path")?;
    let mut out = vec!["file".to_owned(), "annotate".to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        if rev.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`revision` must be a non-empty string".to_owned(),
            ));
        }
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if let Some(lines) = opt_str(map, "lines")? {
        if lines.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`lines` must be a non-empty string (`START,END`)".to_owned(),
            ));
        }
        out.push("-L".to_owned());
        out.push(lines.to_owned());
    }
    if opt_bool(map, "ignore_all_space")? {
        out.push("--ignore-all-space".to_owned());
    }
    for rev in opt_str_list(map, "ignore_revs")? {
        if rev.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`ignore_revs` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--ignore-rev".to_owned());
        out.push(rev);
    }
    if let Some(file) = opt_str(map, "ignore_revs_file")? {
        out.push("--ignore-revs-file".to_owned());
        out.push(file.to_owned());
    }
    if opt_bool(map, "no_follow")? {
        out.push("--no-follow".to_owned());
    }
    if let Some(pct) = opt_u64(map, "find_renames")? {
        if pct > 100 {
            return Err(ToolArgsError::InvalidParams(
                "`find_renames` must be between 0 and 100".to_owned(),
            ));
        }
        out.push(format!("--find-renames={pct}"));
    }
    out.push("--".to_owned());
    out.push(path.to_owned());
    Ok(out)
}

//! Workspace-wide source-scanning hint guard that walks all non-test Rust
//! source files under `crates/pqvcs-cli*/src/`, extracts quoted `'ord ...'`
//! and backticked `` `ord ...` `` commands from string literals, and validates
//! them through `clap` and post-parse semantic checks.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::hint_guard_tests::{check_command_valid, extract_quoted_ord_commands};

fn is_excluded_test_path(path: &Path) -> bool {
    if path.components().any(|c| c.as_os_str() == "tests") {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name == "tests.rs" || name.ends_with("_tests.rs") || name.starts_with("tests_")
}

fn collect_cli_source_files() -> Vec<PathBuf> {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let crates_dir = manifest_dir
        .parent()
        .expect("pqvcs-cli manifest should live under crates/");
    let mut files = Vec::new();
    let mut crate_dirs: Vec<PathBuf> = fs::read_dir(crates_dir)
        .expect("read crates/")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| {
                        name.starts_with("pqvcs-cli") && name != "pqvcs-cli-test-support"
                    })
        })
        .collect();
    crate_dirs.sort();
    for crate_dir in crate_dirs {
        let src_dir = crate_dir.join("src");
        if src_dir.is_dir() {
            walk_rust_sources(&src_dir, &mut files);
        }
    }
    files.sort();
    files
}

fn walk_rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read source dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            if !is_excluded_test_path(&path) {
                walk_rust_sources(&path, out);
            }
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && !is_excluded_test_path(&path)
        {
            out.push(path);
        }
    }
}

/// Extracts non-test Rust string literals (with 1-based starting line numbers)
/// from `source`, skipping comments and `#[cfg(test)]` items/modules.
fn extract_non_test_string_literals(source: &str) -> Vec<(usize, String)> {
    let bytes = source.as_bytes();
    let mut literals = Vec::new();
    let mut i = 0;
    let mut line = 1usize;

    while i < bytes.len() {
        // Line comment.
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment.
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i, &mut line);
            continue;
        }
        // `#[cfg(test)]` attribute: skip the attached item/module.
        if bytes[i] == b'#'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'['
            && let Some(attr_end) = match_cfg_test_attribute(bytes, i)
        {
            line += count_newlines(&bytes[i..attr_end]);
            i = skip_attributed_item(bytes, attr_end, &mut line);
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#.
        if let Some((next_i, content)) = try_parse_raw_string(bytes, i, &mut line) {
            literals.push((line, content));
            i = next_i;
            continue;
        }
        // Byte string literal `b"..."` or regular string literal `"..."`.
        if bytes[i] == b'"'
            || (bytes[i] == b'b'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'"'
                && (i == 0 || !is_ident_continue(bytes[i - 1])))
        {
            let start_line = line;
            let quote_pos = if bytes[i] == b'b' { i + 1 } else { i };
            let (next_i, content) = parse_regular_string(bytes, quote_pos, &mut line);
            literals.push((start_line, content));
            i = next_i;
            continue;
        }
        // Character literal `'a'` or `'\''` (avoid mistaking lifetimes like `'a`).
        if bytes[i] == b'\''
            && let Some(next_i) = try_skip_char_literal(bytes, i)
        {
            i = next_i;
            continue;
        }
        if bytes[i] == b'\n' {
            line += 1;
        }
        i += 1;
    }

    literals
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn count_newlines(slice: &[u8]) -> usize {
    slice.iter().filter(|&&b| b == b'\n').count()
}

fn skip_block_comment(bytes: &[u8], mut i: usize, line: &mut usize) -> usize {
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return i;
            }
        } else {
            if bytes[i] == b'\n' {
                *line += 1;
            }
            i += 1;
        }
    }
    i
}

fn match_cfg_test_attribute(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 2; // past `#[`
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        match bytes[i] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            b'"' => {
                let mut dummy = 0;
                let (next_i, _) = parse_regular_string(bytes, i, &mut dummy);
                i = next_i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return None;
    }
    let inner = std::str::from_utf8(&bytes[start + 2..i - 1]).ok()?;
    let compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact == "cfg(test)" || compact.starts_with("cfg(all(test,") || compact.contains(",test)")
    {
        Some(i)
    } else {
        None
    }
}

fn skip_attributed_item(bytes: &[u8], mut i: usize, line: &mut usize) -> usize {
    let mut brace_depth = 0usize;
    let mut seen_brace = false;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i, line);
            continue;
        }
        if let Some((next_i, _)) = try_parse_raw_string(bytes, i, line) {
            i = next_i;
            continue;
        }
        if bytes[i] == b'"' {
            let (next_i, _) = parse_regular_string(bytes, i, line);
            i = next_i;
            continue;
        }
        if bytes[i] == b'\''
            && let Some(next_i) = try_skip_char_literal(bytes, i)
        {
            i = next_i;
            continue;
        }
        match bytes[i] {
            b'{' => {
                seen_brace = true;
                brace_depth += 1;
            }
            b'}' => {
                if brace_depth > 0 {
                    brace_depth -= 1;
                    if seen_brace && brace_depth == 0 {
                        return i + 1;
                    }
                }
            }
            b';' if !seen_brace => {
                return i + 1;
            }
            b'\n' => *line += 1,
            _ => {}
        }
        i += 1;
    }
    i
}

fn try_parse_raw_string(bytes: &[u8], start: usize, line: &mut usize) -> Option<(usize, String)> {
    let mut i = start;
    if bytes[i] == b'b' {
        if i > 0 && is_ident_continue(bytes[i - 1]) {
            return None;
        }
        i += 1;
        if i >= bytes.len() || bytes[i] != b'r' {
            return None;
        }
    } else if bytes[i] == b'r' {
        if i > 0 && is_ident_continue(bytes[i - 1]) {
            return None;
        }
    } else {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    let content_start = i;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut end_hashes = 0usize;
            while end_hashes < hashes && i + 1 + end_hashes < bytes.len() {
                if bytes[i + 1 + end_hashes] == b'#' {
                    end_hashes += 1;
                } else {
                    break;
                }
            }
            if end_hashes == hashes {
                let content = String::from_utf8_lossy(&bytes[content_start..i]).into_owned();
                *line += count_newlines(&bytes[content_start..i]);
                return Some((i + 1 + hashes, content));
            }
        }
        i += 1;
    }
    None
}

fn parse_regular_string(bytes: &[u8], quote_start: usize, line: &mut usize) -> (usize, String) {
    let mut i = quote_start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                i += 1;
                match bytes[i] {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'\'' => out.push('\''),
                    b'0' => out.push('\0'),
                    b'\n' => {
                        *line += 1;
                        while i + 1 < bytes.len()
                            && matches!(bytes[i + 1], b' ' | b'\t' | b'\r' | b'\n')
                        {
                            i += 1;
                            if bytes[i] == b'\n' {
                                *line += 1;
                            }
                        }
                    }
                    b'\r' if i + 1 < bytes.len() && bytes[i + 1] == b'\n' => {
                        i += 1;
                        *line += 1;
                        while i + 1 < bytes.len()
                            && matches!(bytes[i + 1], b' ' | b'\t' | b'\r' | b'\n')
                        {
                            i += 1;
                            if bytes[i] == b'\n' {
                                *line += 1;
                            }
                        }
                    }
                    other => {
                        out.push('\\');
                        out.push(other as char);
                    }
                }
                i += 1;
            }
            b'"' => return (i + 1, out),
            b'\n' => {
                *line += 1;
                out.push('\n');
                i += 1;
            }
            other => {
                out.push(other as char);
                i += 1;
            }
        }
    }
    (i, out)
}

fn try_skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    if start + 2 >= bytes.len() {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        let mut i = start + 2;
        while i < bytes.len() && i < start + 10 {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            if bytes[i] == b'\n' {
                return None;
            }
            i += 1;
        }
        None
    } else if bytes[start + 2] == b'\'' {
        Some(start + 3)
    } else {
        None
    }
}

fn scan_source_for_invalid_hints(label: &str, source: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (line, literal) in extract_non_test_string_literals(source) {
        for command in extract_quoted_ord_commands(&literal) {
            let loc = format!("{label}:{line}");
            if let Err(err) = check_command_valid(&loc, &command) {
                errors.push(err);
            }
        }
    }
    errors
}

/// Audited prose command-name references (not copy-pasteable invocations)
/// embedded in help prose, deprecation notices, or advisory banners.
/// Every entry must be matched during the workspace scan so stale entries fail CI.
const ALLOWED_PROSE_COMMAND_REFERENCES: &[(&str, &str)] = &[
    (
        "crates/pqvcs-cli/src/cli/dispatch/about.rs",
        "ord file annotate",
    ),
    (
        "crates/pqvcs-cli/src/cli/help/git_migration.rs",
        "ord clone",
    ),
    (
        "crates/pqvcs-cli/src/cli/help/git_migration.rs",
        "ord git clone",
    ),
    (
        "crates/pqvcs-cli/src/cli/help/git_migration.rs",
        "ord file untrack",
    ),
    (
        "crates/pqvcs-cli/src/cli/help/git_migration.rs",
        "ord file annotate",
    ),
    (
        "crates/pqvcs-cli/src/cli/help/git_migration.rs",
        "ord checkout",
    ),
    (
        "crates/pqvcs-cli/src/cli/help/git_migration.rs",
        "ord shelve",
    ),
    ("crates/pqvcs-cli/src/cli/help/git_migration.rs", "ord pick"),
    (
        "crates/pqvcs-cli/src/cli/help/git_migration.rs",
        "ord backout",
    ),
    (
        "crates/pqvcs-cli/src/cli/help/top_level.rs",
        "ord file annotate",
    ),
    ("crates/pqvcs-cli/src/cli/help/top_level.rs", "ord --json"),
    ("crates/pqvcs-cli/src/cli/help.rs", "ord --json"),
    ("crates/pqvcs-cli/src/cli/help.rs", "ord clone"),
    ("crates/pqvcs-cli/src/cli/help.rs", "ord pr"),
    ("crates/pqvcs-cli/src/cli/help.rs", "ord git"),
    ("crates/pqvcs-cli/src/cli/help.rs", "ord rehearse"),
    ("crates/pqvcs-cli/src/cli/help.rs", "ord hosted"),
    (
        "crates/pqvcs-cli-inspect/src/commands/provenance.rs",
        "ord proof verify",
    ),
    (
        "crates/pqvcs-cli-inspect/src/commands/status/status_render.rs",
        "ord git submodule",
    ),
    (
        "crates/pqvcs-cli-mutate/src/commands/rebase/interactive.rs",
        "ord rebase",
    ),
    (
        "crates/pqvcs-cli-mutate/src/commands/rebase_interactive.rs",
        "ord rebase",
    ),
    (
        "crates/pqvcs-cli-mutate/src/commands/sparse.rs",
        "ord sparse",
    ),
    (
        "crates/pqvcs-cli-mutate/src/commands/sparse.rs",
        "ord git sparse",
    ),
    (
        "crates/pqvcs-cli-rehearse/src/commands/pr/checkout.rs",
        "ord pr checkout",
    ),
    (
        "crates/pqvcs-cli-rehearse/src/commands/rehearse.rs",
        "ord rehearse pr",
    ),
    ("crates/pqvcs-cli/src/cli/cli_args.rs", "ord file annotate"),
    (
        "crates/pqvcs-cli-agent/src/commands/agent/promote/mod.rs",
        "ord agent --isolated",
    ),
    (
        "crates/pqvcs-cli-hosted/src/hosted/cli_args.rs",
        "ord hosted preview --out",
    ),
    (
        "crates/pqvcs-cli-hosted/src/hosted/cli_args.rs",
        "ord hosted preview",
    ),
    (
        "crates/pqvcs-cli-inspect/src/commands/bisect/cli_args.rs",
        "ord bisect run --isolated",
    ),
    (
        "crates/pqvcs-cli-inspect/src/commands/context.rs",
        "ord agent",
    ),
    (
        "crates/pqvcs-cli-inspect/src/commands/gc/cli_args.rs",
        "ord agent",
    ),
    (
        "crates/pqvcs-cli-inspect/src/commands/op/cli_args.rs",
        "ord agent",
    ),
    (
        "crates/pqvcs-cli-mutate/src/commands/apply/mod.rs",
        "ord agent",
    ),
    (
        "crates/pqvcs-cli-mutate/src/commands/bundle/mod.rs",
        "ord key import",
    ),
    (
        "crates/pqvcs-cli-mutate/src/commands/git/cli_args.rs",
        "ord agent",
    ),
    ("crates/pqvcs-cli-core/src/diagnostic.rs", "ord op abandon"),
    (
        "crates/pqvcs-cli-core/src/error/format.rs",
        "ord op abandon",
    ),
    (
        "crates/pqvcs-cli-proof/src/commands/save/args.rs",
        "ord agent",
    ),
];

fn normalize_crate_relative_path(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    normalized
        .rsplit_once("/crates/")
        .map(|(_, rest)| format!("crates/{rest}"))
        .unwrap_or(normalized)
}

#[test]
fn every_quoted_ord_command_in_cli_sources_parses_and_validates() {
    let files = collect_cli_source_files();
    assert!(
        !files.is_empty(),
        "expected to discover non-test CLI Rust source files under crates/pqvcs-cli*/src/"
    );
    let allowlist: BTreeSet<(&str, &str)> =
        ALLOWED_PROSE_COMMAND_REFERENCES.iter().copied().collect();
    let mut matched_allowlist: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut total_commands = 0usize;
    let mut failures = Vec::new();
    for path in files {
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        let rel = normalize_crate_relative_path(&path);
        for (line, literal) in extract_non_test_string_literals(&source) {
            for command in extract_quoted_ord_commands(&literal) {
                if let Some(entry) = ALLOWED_PROSE_COMMAND_REFERENCES
                    .iter()
                    .copied()
                    .find(|&(p, c)| p == rel && c == command)
                {
                    matched_allowlist.insert(entry);
                    continue;
                }
                total_commands += 1;
                let loc = format!("{rel}:{line}");
                if let Err(err) = check_command_valid(&loc, &command) {
                    failures.push(err);
                }
            }
        }
    }
    let stale: Vec<(&str, &str)> = allowlist.difference(&matched_allowlist).copied().collect();
    assert!(
        stale.is_empty(),
        "stale entries in ALLOWED_PROSE_COMMAND_REFERENCES: {stale:?}"
    );
    assert!(
        total_commands >= 100,
        "expected source scan to check at least 100 quoted ord commands, found {total_commands}"
    );
    assert!(
        failures.is_empty(),
        "found {} invalid quoted ord command(s) in CLI sources:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

#[test]
fn source_scanner_rejects_broken_hints_and_ignores_cfg_test() {
    let broken_mark_resolved =
        r#"const MSG: &str = "run 'ord resolve --mark-resolved' to finish";"#;
    let errs = scan_source_for_invalid_hints("broken_mark_resolved.rs", broken_mark_resolved);
    assert_eq!(errs.len(), 1, "expected 1 error, got {errs:?}");
    assert!(errs[0].contains("--mark-resolved"), "{}", errs[0]);

    let broken_take = r#"const MSG: &str = "run 'ord resolve --take ours' to finish";"#;
    let errs = scan_source_for_invalid_hints("broken_take.rs", broken_take);
    assert_eq!(errs.len(), 1, "expected 1 error, got {errs:?}");
    assert!(errs[0].contains("--take"), "{}", errs[0]);

    let broken_config = r#"const MSG: &str = "configure with 'ord config set'";"#;
    let errs = scan_source_for_invalid_hints("broken_config.rs", broken_config);
    assert_eq!(errs.len(), 1, "expected 1 error, got {errs:?}");

    let cfg_test_only = r#"
        pub fn ok() -> &'static str { "run 'ord resolve --mark-resolved -- <path>'" }
        #[cfg(test)]
        mod tests {
            const NEGATIVE_FIXTURE: &str = "run 'ord config set' and 'ord resolve --mark-resolved'";
        }
    "#;
    let errs = scan_source_for_invalid_hints("cfg_test_only.rs", cfg_test_only);
    assert!(
        errs.is_empty(),
        "expected #[cfg(test)] fixture to be ignored, got {errs:?}"
    );
}

#[test]
fn normalizes_windows_and_unix_paths_and_handles_crlf_continuations() {
    assert_eq!(
        normalize_crate_relative_path(Path::new(
            r"D:\a\ordinality\ordinality\crates\pqvcs-cli\src\cli\help.rs"
        )),
        "crates/pqvcs-cli/src/cli/help.rs"
    );
    assert_eq!(
        normalize_crate_relative_path(Path::new(
            "/app/ordinality/crates/pqvcs-cli/src/cli/help.rs"
        )),
        "crates/pqvcs-cli/src/cli/help.rs"
    );
    assert_eq!(
        normalize_crate_relative_path(Path::new(r"crates\pqvcs-cli\src\cli\help.rs")),
        "crates/pqvcs-cli/src/cli/help.rs"
    );

    let crlf_continuation =
        "const MSG: &str = \"run 'ord resolve \\\r\n    --mark-resolved -- <path>' to finish\";\r\n";
    let errs = scan_source_for_invalid_hints("crlf.rs", crlf_continuation);
    assert!(
        errs.is_empty(),
        "expected CRLF line continuation to parse cleanly, got {errs:?}"
    );
}

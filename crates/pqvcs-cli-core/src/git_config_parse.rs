//! Subprocess-free line-level parsing helpers for Git INI configuration files.

/// Returns the file's logical lines, joining a line to the next only when it
/// ends with an odd number of trailing backslashes (after stripping a trailing
/// `\r`).
pub(crate) fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut joined = String::new();
    for raw in text.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trailing_backslashes = line.bytes().rev().take_while(|&b| b == b'\\').count();
        if trailing_backslashes & 1 == 1 {
            if let Some(head) = line.strip_suffix('\\') {
                joined.push_str(head);
            }
        } else {
            joined.push_str(line);
            lines.push(std::mem::take(&mut joined));
        }
    }
    if !joined.is_empty() {
        lines.push(joined);
    }
    lines
}

/// Splits one configuration line at its `=`, or else at its first run of
/// whitespace, into the key and the value after it.
pub(crate) fn split_key_value(line: &str) -> (&str, Option<&str>) {
    if let Some(i) = line.find('=') {
        let key = line.get(..i).unwrap_or_default().trim_end();
        let value = line.get(i.saturating_add(1)..).unwrap_or_default();
        return (key, Some(value));
    }
    match line.split_once(char::is_whitespace) {
        Some((key, value)) => (key, Some(value)),
        None => (line, None),
    }
}

/// Drops a trailing comment: any unquoted, unescaped `#` or `;`.
pub(crate) fn strip_comment(value: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && (c == '#' || c == ';') {
            return value.get(..i).unwrap_or(value);
        }
    }
    value
}

/// Unquotes a Git configuration value by toggling quoted spans on unescaped `"`
/// and unescaping `\\`, `\"`, `\n`, `\t`, and `\b` both inside and outside
/// double quotes.
pub(crate) fn unquote(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut escaped = false;
    for c in value.chars() {
        if escaped {
            out.push(match c {
                'n' => '\n',
                't' => '\t',
                'b' => '\u{8}',
                other => other,
            });
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            // Unescaped double quotes toggle Git's quoted spans and are not
            // emitted into the parsed value.
        } else {
            out.push(c);
        }
    }
    out
}

/// Returns `true` when `contents` (from `common_dir/config`) enables
/// `extensions.worktreeConfig` with a Git-truthy boolean value.
pub(crate) fn worktree_config_enabled(contents: &[u8]) -> bool {
    let text = String::from_utf8_lossy(contents);
    let mut in_extensions = false;
    let mut enabled = false;
    for line in logical_lines(&text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.split(']').next().unwrap_or_default().trim();
            in_extensions = !name.is_empty()
                && !name.contains(char::is_whitespace)
                && name.eq_ignore_ascii_case("extensions");
            continue;
        }
        if !in_extensions {
            continue;
        }
        let (key, value) = split_key_value(line);
        if !key.eq_ignore_ascii_case("worktreeConfig") {
            continue;
        }
        enabled = match value {
            None => true,
            Some(raw) => {
                let cleaned = unquote(strip_comment(raw).trim());
                parse_git_bool(&cleaned).unwrap_or(false)
            }
        };
    }
    enabled
}

fn parse_git_bool(value: &str) -> Option<bool> {
    if value.eq_ignore_ascii_case("true")
        || value.eq_ignore_ascii_case("yes")
        || value.eq_ignore_ascii_case("on")
    {
        return Some(true);
    }
    if value.is_empty()
        || value.eq_ignore_ascii_case("false")
        || value.eq_ignore_ascii_case("no")
        || value.eq_ignore_ascii_case("off")
    {
        return Some(false);
    }
    value.parse::<i64>().ok().map(|n| n != 0)
}

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

pub const REDACTED: &str = "[redacted]";

static URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://)(?:[^\s/@:]+(?::[^\s/@]*)?|:[^\s/@]+)@")
        .expect("valid URL userinfo regex")
});
static AUTH_SCHEME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+").expect("valid auth scheme regex")
});

const NO_POSITION: usize = usize::MAX;

struct QuoteIndex {
    next_double_quote: Vec<usize>,
    next_single_quote: Vec<usize>,
    next_newline: Vec<usize>,
}

impl QuoteIndex {
    fn new(input: &str) -> Self {
        let bytes = input.as_bytes();
        let len = bytes.len();
        let mut escaped = vec![false; len];
        let mut backslashes = 0_usize;
        for (index, byte) in bytes.iter().copied().enumerate() {
            if byte == b'\\' {
                backslashes = backslashes.saturating_add(1);
            } else {
                escaped[index] = backslashes % 2 == 1;
                backslashes = 0;
            }
        }

        let mut next_double_quote = vec![NO_POSITION; len + 1];
        let mut next_single_quote = vec![NO_POSITION; len + 1];
        let mut next_newline = vec![NO_POSITION; len + 1];
        for index in (0..len).rev() {
            next_double_quote[index] = if bytes[index] == b'\"' && !escaped[index] {
                index
            } else {
                next_double_quote[index + 1]
            };
            next_single_quote[index] = if bytes[index] == b'\'' && !escaped[index] {
                index
            } else {
                next_single_quote[index + 1]
            };
            next_newline[index] = if matches!(bytes[index], b'\r' | b'\n') {
                index
            } else {
                next_newline[index + 1]
            };
        }

        Self {
            next_double_quote,
            next_single_quote,
            next_newline,
        }
    }

    fn quoted_span(&self, start: usize, quote: u8, input_len: usize) -> (usize, usize) {
        let content_start = start.saturating_add(1);
        let next_quote = if quote == b'\"' {
            &self.next_double_quote
        } else {
            &self.next_single_quote
        };
        let close = next_quote[content_start];
        let newline = self.next_newline[content_start];
        if close != NO_POSITION {
            (close, close.saturating_add(1))
        } else {
            let end = if newline == NO_POSITION {
                input_len
            } else {
                newline
            };
            (end, end)
        }
    }
}

struct Assignment {
    key_start: usize,
    key_end: usize,
    separator: char,
}

struct AssignmentScanner<'a> {
    input: &'a str,
    pos: usize,
    quoted_inner_endings: Vec<usize>,
    quote_index: QuoteIndex,
}

impl<'a> AssignmentScanner<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            pos: 0,
            quoted_inner_endings: Vec::new(),
            quote_index: QuoteIndex::new(input),
        }
    }

    fn current_char(&self) -> Option<char> {
        self.input.get(self.pos..)?.chars().next()
    }

    fn advance_char(&mut self) -> Option<char> {
        let ch = self.current_char()?;
        self.pos = self.pos.saturating_add(ch.len_utf8());
        Some(ch)
    }

    fn is_word_char(ch: char) -> bool {
        ch == '_' || ch.is_alphanumeric()
    }

    fn is_key_char(ch: char) -> bool {
        ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-')
    }

    fn at_key_boundary(&self) -> bool {
        let Some(ch) = self.current_char() else {
            return false;
        };
        if !(ch.is_ascii_alphanumeric() || ch == '_') {
            return false;
        }
        if self.pos == 0 {
            return true;
        }
        let Some(previous) = self.input[..self.pos].chars().next_back() else {
            return false;
        };
        !Self::is_word_char(previous)
    }

    fn scan_assignment(&mut self) -> Option<Assignment> {
        if !self.at_key_boundary() {
            self.advance_char();
            return None;
        }

        let key_start = self.pos;
        while self.current_char().is_some_and(Self::is_key_char) {
            self.advance_char();
        }
        let key_end = self.pos;

        if matches!(self.current_char(), Some('\"') | Some('\'')) {
            self.advance_char();
        }
        while self.current_char().is_some_and(|ch| ch.is_whitespace()) {
            self.advance_char();
        }
        let separator = match self.current_char() {
            Some('=') => '=',
            Some(':') => ':',
            _ => return None,
        };
        self.advance_char();
        while self.current_char().is_some_and(|ch| ch.is_whitespace()) {
            self.advance_char();
        }

        if self.current_char().is_none() || matches!(self.current_char(), Some(',') | Some(';')) {
            return None;
        }
        Some(Assignment {
            key_start,
            key_end,
            separator,
        })
    }

    fn prune_quoted_inner_endings(&mut self) {
        while self
            .quoted_inner_endings
            .last()
            .is_some_and(|end| *end <= self.pos)
        {
            self.quoted_inner_endings.pop();
        }
    }

    fn enter_nonsensitive_value(&mut self) {
        let Some(ch) = self.current_char() else {
            return;
        };
        if !matches!(ch, '\"' | '\'') {
            return;
        }
        let quote = if ch == '\"' { b'\"' } else { b'\'' };
        let (inner_end, _) = self
            .quote_index
            .quoted_span(self.pos, quote, self.input.len());
        self.quoted_inner_endings.push(inner_end);
        self.advance_char();
    }

    fn consume_sensitive_value(&mut self, quoted_inner_end: Option<usize>) -> usize {
        let start = self.pos;
        let limit = quoted_inner_end.unwrap_or(self.input.len());
        let Some(first) = self.current_char() else {
            return start;
        };

        let end = if matches!(first, '\"' | '\'') {
            let quote = if first == '\"' { b'\"' } else { b'\'' };
            let (_, whole_end) = self.quote_index.quoted_span(start, quote, self.input.len());
            whole_end.min(limit).max(start)
        } else {
            let mut end = start;
            while end < self.input.len() && end < limit {
                let ch = self.input[end..]
                    .chars()
                    .next()
                    .expect("scanner position is a character boundary");
                if ch.is_whitespace() || matches!(ch, ',' | ';') {
                    break;
                }
                end = end.saturating_add(ch.len_utf8());
            }
            end
        };
        self.pos = end;
        end
    }
}

fn is_authorization_scheme_value(input: &str, start: usize) -> bool {
    ["basic", "bearer"].iter().any(|scheme| {
        let end = start.saturating_add(scheme.len());
        if !input
            .get(start..end)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        {
            return false;
        }
        match input[end..].chars().next() {
            None => true,
            Some(ch) => ch.is_whitespace() || matches!(ch, ',' | ';'),
        }
    })
}

fn scrub_secret_assignments(input: &str) -> String {
    let mut scrubbed = String::with_capacity(input.len());
    let mut copied_through = 0_usize;
    let mut scanner = AssignmentScanner::new(input);
    while scanner.pos < input.len() {
        scanner.prune_quoted_inner_endings();
        let quoted_inner_end = scanner.quoted_inner_endings.last().copied();
        let Some(assignment) = scanner.scan_assignment() else {
            continue;
        };
        let key = &input[assignment.key_start..assignment.key_end];
        let redact = is_sensitive_key(key)
            && !(key.eq_ignore_ascii_case("authorization")
                && is_authorization_scheme_value(input, scanner.pos));
        if redact {
            scrubbed.push_str(&input[copied_through..assignment.key_start]);
            scrubbed.push_str(key);
            scrubbed.push(assignment.separator);
            scrubbed.push_str(REDACTED);
            copied_through = scanner.consume_sensitive_value(quoted_inner_end);
        } else {
            scanner.enter_nonsensitive_value();
        }
    }
    scrubbed.push_str(&input[copied_through..]);
    scrubbed
}

/// Scrubs common secret shapes from free-form text before it is sent as telemetry.
pub fn scrub_text(input: &str) -> String {
    let without_userinfo = URL_USERINFO.replace_all(input, "${1}[redacted]@");
    let without_auth = AUTH_SCHEME.replace_all(&without_userinfo, "${1} [redacted]");
    scrub_secret_assignments(&without_auth)
}

fn normalized_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    let mut normalized = String::with_capacity(key.len());
    for (index, ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() && index > 0 {
            let previous = chars[index - 1];
            let next = chars.get(index + 1);
            if previous.is_ascii_lowercase()
                || previous.is_ascii_digit()
                || (previous.is_ascii_uppercase()
                    && next.is_some_and(|next| next.is_ascii_lowercase()))
            {
                normalized.push('_');
            }
        }
        normalized.push(ch.to_ascii_lowercase());
    }
    normalized
}

pub(crate) fn is_sensitive_key(key: &str) -> bool {
    normalized_key(key)
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|part| {
            matches!(
                part,
                "token"
                    | "secret"
                    | "password"
                    | "passwd"
                    | "credential"
                    | "credentials"
                    | "dsn"
                    | "authorization"
                    | "auth"
                    | "apikey"
                    | "key"
                    | "private"
            )
        })
}

/// Recursively scrubs JSON values and redacts values whose object key is secret-like.
pub fn scrub_json_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = scrub_text(text),
        Value::Array(items) => {
            for item in items {
                scrub_json_value(item);
            }
        }
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                if is_sensitive_key(key) {
                    *item = Value::from(REDACTED);
                } else {
                    scrub_json_value(item);
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn scrub_output_line(line: &str) -> String {
    if let Ok(mut value) = serde_json::from_str::<Value>(line) {
        scrub_json_value(&mut value);
        value.to_string()
    } else {
        scrub_text(line)
    }
}

pub(crate) fn scrub_output_text(input: &str) -> String {
    let mut scrubbed = String::new();
    for (index, line) in input.lines().enumerate() {
        if index > 0 {
            scrubbed.push('\n');
        }
        scrubbed.push_str(&scrub_output_line(line));
    }
    if input.ends_with('\n') {
        scrubbed.push('\n');
    }
    scrubbed
}

fn is_sensitive_flag(arg: &str) -> bool {
    let name = arg
        .trim_start_matches('-')
        .split('=')
        .next()
        .unwrap_or_default();
    is_sensitive_key(name)
}

fn has_option_flag_syntax(arg: &str) -> bool {
    arg.starts_with('-') && !arg.trim_start_matches('-').is_empty()
}

/// Produces a displayable argv with conservative redaction. Non-UTF-8 input is lossy.
pub fn redacted_argv(argv: &[OsString]) -> Vec<String> {
    let mut redact_next = false;
    argv.iter()
        .map(|arg| {
            let text = arg.to_string_lossy();
            if redact_next {
                redact_next = text.split_once('=').is_none()
                    && has_option_flag_syntax(&text)
                    && is_sensitive_flag(&text);
                return REDACTED.to_owned();
            }
            if let Some((name, _value)) = text.split_once('=') {
                if is_sensitive_flag(name) {
                    return format!("{name}={REDACTED}");
                }
            }
            if has_option_flag_syntax(&text) && is_sensitive_flag(&text) {
                redact_next = true;
            }
            scrub_text(&text)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_assignments_bearer_and_url_userinfo() {
        let input = "token=abc123 Authorization: Bearer abcdefghi password: swordfish https://user@example.invalid/path";
        let scrubbed = scrub_text(input);
        assert!(!scrubbed.contains("abc123"));
        assert!(!scrubbed.contains("abcdefghi"));
        assert!(!scrubbed.contains("swordfish"));
        assert!(!scrubbed.contains("public@"));
        assert!(scrubbed.contains(REDACTED));
    }

    #[test]
    fn scrubs_short_authorization_credentials() {
        let scrubbed = scrub_text("Authorization: Basic YTpi");
        assert!(!scrubbed.contains("YTpi"));
        assert!(scrubbed.contains("Basic [redacted]"));
    }

    #[test]
    fn scrubs_complete_quoted_assignment_values() {
        let input = r#"password="alpha \"beta\" gamma" token=abc123"#;
        let scrubbed = scrub_text(input);
        assert!(!scrubbed.contains("alpha"));
        assert!(!scrubbed.contains("beta"));
        assert!(!scrubbed.contains("gamma"));
        assert!(!scrubbed.contains("abc123"));
    }

    #[test]
    fn scrubs_json_like_keys_in_incomplete_records() {
        let input = r#"{"message":"ok","password":"alpha beta"#;
        let scrubbed = scrub_text(input);
        assert!(!scrubbed.contains("alpha"));
        assert!(!scrubbed.contains("beta"));
    }

    #[test]
    fn scrubs_closed_quoted_assignment_values_across_newlines() {
        let scrubbed = scrub_text("password=\"alpha\nbeta\" after");
        assert!(!scrubbed.contains("alpha"));
        assert!(!scrubbed.contains("beta"));
        assert!(scrubbed.contains("after"));
    }

    #[test]
    fn scrubs_json_by_key_and_string_content() {
        let mut value = serde_json::json!({
            "token": "abc123",
            "nested": { "password": "swordfish", "note": "api_key=abc123" },
            "count": 3
        });
        scrub_json_value(&mut value);
        assert_eq!(value["token"], REDACTED);
        assert_eq!(value["nested"]["password"], REDACTED);
        assert!(!value["nested"]["note"]
            .as_str()
            .unwrap_or_default()
            .contains("abc123"));
        assert_eq!(value["count"], 3);
    }

    #[test]
    fn recognizes_camel_case_sensitive_keys() {
        let mut value = serde_json::json!({
            "accessToken": "abc123",
            "APIKey": "key123",
            "nested": { "clientSecret": "secret123" }
        });
        scrub_json_value(&mut value);
        assert_eq!(value["accessToken"], REDACTED);
        assert_eq!(value["APIKey"], REDACTED);
        assert_eq!(value["nested"]["clientSecret"], REDACTED);
    }

    #[test]
    fn scrub_output_text_redacts_structured_json_records() {
        let scrubbed = scrub_output_text(r#"{"message":"ok","password":"swordfish"}"#);
        assert!(!scrubbed.contains("swordfish"));
        assert!(scrubbed.contains(REDACTED));
    }

    #[test]
    fn redacts_sensitive_flag_values() {
        let argv = vec![
            OsString::from("ord"),
            OsString::from("--token"),
            OsString::from("abc123"),
            OsString::from("--password=swordfish"),
            OsString::from("--accessToken"),
            OsString::from("token123"),
            OsString::from("status"),
        ];
        assert_eq!(
            redacted_argv(&argv),
            vec![
                "ord".to_owned(),
                "--token".to_owned(),
                REDACTED.to_owned(),
                format!("--password={REDACTED}"),
                "--accessToken".to_owned(),
                REDACTED.to_owned(),
                "status".to_owned()
            ]
        );
    }

    #[test]
    fn sensitive_executable_and_positional_names_do_not_consume_flags() {
        let argv = vec![
            OsString::from("token-tool"),
            OsString::from("--password"),
            OsString::from("swordfish"),
            OsString::from("create-key"),
            OsString::from("--token"),
            OsString::from("abc123"),
        ];
        assert_eq!(
            redacted_argv(&argv),
            vec![
                "token-tool".to_owned(),
                "--password".to_owned(),
                REDACTED.to_owned(),
                "create-key".to_owned(),
                "--token".to_owned(),
                REDACTED.to_owned()
            ]
        );
    }

    #[test]
    fn scrubs_empty_username_url_passwords() {
        assert_eq!(
            scrub_text("https://:example-only@example.invalid/path"),
            "https://[redacted]@example.invalid/path"
        );
        assert_eq!(
            scrub_text("https://user:example-only@example.invalid/path"),
            "https://[redacted]@example.invalid/path"
        );
        assert_eq!(
            scrub_text("https://user@example.invalid/path"),
            "https://[redacted]@example.invalid/path"
        );
    }

    #[test]
    fn scrubs_non_http_url_userinfo() {
        assert_eq!(
            scrub_text("redis://:example-only@example.invalid/0"),
            "redis://[redacted]@example.invalid/0"
        );
        assert_eq!(
            scrub_text("postgresql://user:example-only@example.invalid/db"),
            "postgresql://[redacted]@example.invalid/db"
        );
        assert_eq!(
            scrub_text("postgres://user@example.invalid/db"),
            "postgres://[redacted]@example.invalid/db"
        );
    }

    #[test]
    fn long_nonsensitive_assignment_chains_still_reveal_nested_secrets() {
        let mut input = "a=".repeat(8_192);
        input.push_str("token=example-only");
        let scrubbed = scrub_text(&input);
        assert!(!scrubbed.contains("example-only"));
        assert!(scrubbed.ends_with("token=[redacted]"));
        assert_eq!(
            scrubbed.len(),
            input.len() - "example-only".len() + REDACTED.len()
        );
    }

    #[test]
    fn bare_nonsensitive_assignment_values_do_not_hide_secrets() {
        assert_eq!(
            scrub_text("wrapper=token=example-only"),
            "wrapper=token=[redacted]"
        );
    }

    #[test]
    fn nonsensitive_assignment_wrappers_do_not_hide_secrets() {
        assert_eq!(
            scrub_text("INFO: token=example-only"),
            "INFO: token=[redacted]"
        );
        assert_eq!(
            scrub_text("INFO: password: swordfish"),
            "INFO: password:[redacted]"
        );
        assert_eq!(
            scrub_text(r#"message="password=example-only""#),
            r#"message="password=[redacted]""#
        );
    }

    #[test]
    fn scrubs_private_key_assignments_in_text() {
        let bare = scrub_text("PRIVATE_KEY=example-only");
        assert!(!bare.contains("example-only"));
        assert!(bare.contains(REDACTED));

        let pretty_json = scrub_text(r#""private_key": "alpha beta","#);
        assert!(!pretty_json.contains("alpha"));
        assert!(!pretty_json.contains("beta"));
        assert!(pretty_json.contains(REDACTED));

        assert_eq!(scrub_text("mode=fast"), "mode=fast");
    }

    #[test]
    fn sensitive_flag_masked_as_value_still_masks_its_own_value() {
        let argv = vec![
            OsString::from("ord"),
            OsString::from("--private"),
            OsString::from("--password"),
            OsString::from("example-only"),
        ];
        assert_eq!(
            redacted_argv(&argv),
            vec![
                "ord".to_owned(),
                "--private".to_owned(),
                REDACTED.to_owned(),
                REDACTED.to_owned()
            ]
        );
    }
}

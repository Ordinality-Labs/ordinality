//! Command alias tokenization and cycle-checked expansion helpers.

use std::collections::{BTreeMap, BTreeSet};

use crate::display::escape;
use crate::error::CliError;
use crate::repo::bad;

use super::{is_builtin_command, MAX_COMMAND_ALIAS_DEPTH};

pub(super) fn tokenize_alias_value_impl(input: &str) -> Result<Vec<String>, CliError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => match chars.peek().copied() {
                    Some('"' | '\\') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                },
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                in_token = true;
                match chars.peek().copied() {
                    Some(next) if next.is_whitespace() || matches!(next, '"' | '\'' | '\\') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                current.push(ch);
            }
        }
    }

    if in_single || in_double {
        return Err(bad("alias", "unterminated quote"));
    }
    if in_token {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(bad("alias", "alias expansion is empty"));
    }
    Ok(tokens)
}

pub(super) fn expand_command_alias_impl(
    name: &str,
    aliases: &BTreeMap<String, String>,
) -> Result<Option<Vec<String>>, CliError> {
    if is_builtin_command(name) {
        return Ok(None);
    }
    let Some(initial) = aliases.get(name) else {
        return Ok(None);
    };

    let mut seen: BTreeSet<String> = BTreeSet::new();
    seen.insert(name.to_owned());
    let mut expanded = tokenize_alias_value_impl(initial)?;
    let mut depth: usize = 1;

    loop {
        let Some(head) = expanded.first().cloned() else {
            return Err(bad(name, "alias expansion is empty"));
        };
        if is_builtin_command(&head) {
            return Ok(Some(expanded));
        }
        let Some(next_raw) = aliases.get(&head) else {
            return Ok(Some(expanded));
        };
        if !seen.insert(head.clone()) {
            return Err(bad(
                &format!("alias.{name}"),
                &format!("recursive alias cycle at '{}'", escape(head.as_bytes())),
            ));
        }
        if depth >= MAX_COMMAND_ALIAS_DEPTH {
            return Err(bad(
                &format!("alias.{name}"),
                &format!("alias expansion exceeded maximum depth ({MAX_COMMAND_ALIAS_DEPTH})"),
            ));
        }
        let mut next_tokens = tokenize_alias_value_impl(next_raw)?;
        let tail = expanded.split_off(1);
        next_tokens.extend(tail);
        expanded = next_tokens;
        depth = depth.saturating_add(1);
    }
}

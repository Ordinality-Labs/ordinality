//! Command alias tokenization and cycle-checked expansion helpers.

use std::collections::{BTreeMap, BTreeSet};

use crate::command_tokens::tokenize_command;
use crate::display::escape;
use crate::error::CliError;
use crate::repo::bad;

use super::{is_builtin_command, MAX_COMMAND_ALIAS_DEPTH};

pub(super) fn tokenize_alias_value_impl(input: &str) -> Result<Vec<String>, CliError> {
    let tokens = tokenize_command(input).map_err(|_| bad("alias", "unterminated quote"))?;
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

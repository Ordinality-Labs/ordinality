//! Parsing helpers for remote, branch tracking, and URL rewrite keys in
//! `git config -z --list --show-origin`.

use super::{ConfigEntry, GitConfig};

/// Extracts the case-sensitive `<subsection>` from `<prefix><subsection><suffix>`,
/// matching `<prefix>` and `<suffix>` ASCII case-insensitively.
fn subsection_between<'a>(key: &'a [u8], prefix: &[u8], suffix: &[u8]) -> Option<&'a [u8]> {
    let min_len = prefix.len().checked_add(suffix.len())?.checked_add(1)?;
    if key.len() < min_len {
        return None;
    }
    let head = key.get(..prefix.len())?;
    let tail_start = key.len().checked_sub(suffix.len())?;
    let tail = key.get(tail_start..)?;
    if !head.eq_ignore_ascii_case(prefix) || !tail.eq_ignore_ascii_case(suffix) {
        return None;
    }
    key.get(prefix.len()..tail_start)
}

/// Applies `remote.<name>.url`, `branch.<name>.remote`, `branch.<name>.merge`,
/// and `url.<base>.insteadOf` entries to `config`. Returns `true` if `entry`
/// matched one of those keys.
pub(super) fn apply_remote_or_branch_entry(config: &mut GitConfig, entry: &ConfigEntry) -> bool {
    if let Some(remote) = subsection_between(&entry.key, b"remote.", b".url") {
        // `git remote get-url <remote>` returns the first configured URL.
        if entry.has_value && !entry.value.is_empty() {
            config
                .remote_urls
                .entry(remote.to_vec())
                .or_insert_with(|| entry.value.clone());
        }
        return true;
    }
    if let Some(branch) = subsection_between(&entry.key, b"branch.", b".remote") {
        if entry.has_value && !entry.value.is_empty() {
            config
                .branch_remotes
                .insert(branch.to_vec(), entry.value.clone());
        } else {
            config.branch_remotes.remove(branch);
        }
        return true;
    }
    if let Some(branch) = subsection_between(&entry.key, b"branch.", b".merge") {
        if entry.has_value && !entry.value.is_empty() {
            config
                .branch_merges
                .insert(branch.to_vec(), entry.value.clone());
        } else {
            config.branch_merges.remove(branch);
        }
        return true;
    }
    if subsection_between(&entry.key, b"url.", b".insteadof").is_some() {
        if entry.has_value && !entry.value.is_empty() {
            config.has_url_instead_of = true;
        }
        return true;
    }
    false
}

/// Whether `key` names a `filter.<name>.clean`, `.smudge`, or `.process`
/// command, preserving the case-sensitive `<name>` subsection.
pub(super) fn is_filter_command_key(key: &[u8]) -> bool {
    if key.contains(&b'=') {
        return false;
    }
    let Some(rest) = key.strip_prefix(b"filter.") else {
        return false;
    };
    let name = rest
        .strip_suffix(b".clean")
        .or_else(|| rest.strip_suffix(b".smudge"))
        .or_else(|| rest.strip_suffix(b".process"));
    name.is_some_and(|name| !name.is_empty())
}

/// Extracts the case-sensitive `<name>` subsection from a `filter.<name><suffix>`
/// boolean key.
pub(super) fn filter_bool_driver<'a>(key: &'a [u8], suffix: &[u8]) -> Option<&'a [u8]> {
    if key.contains(&b'=') {
        return None;
    }
    let rest = key.strip_prefix(b"filter.")?;
    let name = rest.strip_suffix(suffix)?;
    (!name.is_empty()).then_some(name)
}

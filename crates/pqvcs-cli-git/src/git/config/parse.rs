//! Parsing helpers for Git configuration keys and values.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_core::wc::portable::Normalization;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::ObjectFormat;

use super::path_helpers::LocalConfigMatcher;
use super::{AutoCrlf, ConfigEntry, Eol, GitConfig, RefStorage};

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            autocrlf: AutoCrlf::False,
            eol: Eol::Native,
            symlinks: true,
            ignorecase: false,
            normalization: Normalization::None,
            name: None,
            email: None,
            editor: None,
            commit_template: None,
            excludes_file: None,
            attributes_file: None,
            attributes_file_exists: false,
            info_attributes_exists: false,
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            sparse_checkout_cone: None,
            partial_clone_remote: None,
            partial_clone_filter: None,
            worktree: None,
            bare: false,
            filters: BTreeMap::new(),
            filter_required: BTreeSet::new(),
            non_deterministic_filters: BTreeSet::new(),
            lfs_storage: None,
            hooks_path: None,
            branch_remotes: BTreeMap::new(),
            branch_merges: BTreeMap::new(),
            local_tracking_branches: BTreeSet::new(),
            remote_fetches: BTreeMap::new(),
            remote_urls: BTreeMap::new(),
            remote_push_urls: BTreeMap::new(),
            has_url_rewrites: false,
        }
    }
}

/// Parses one Boolean-valued config entry. A key written without `=` is
/// true, while an explicitly empty value follows Git's normal false rules.
pub(super) fn parse_entry_bool(entry: &ConfigEntry) -> Result<bool, CliError> {
    if entry.has_value {
        parse_bool(&entry.value)
    } else {
        Ok(true)
    }
}

/// Parses Git's Boolean syntax: an explicitly empty value is false, words
/// are case-insensitive, and a number is true when nonzero.
#[doc(hidden)]
pub fn parse_bool(value: &[u8]) -> Result<bool, CliError> {
    if value.is_empty() {
        return Ok(false);
    }
    let lower = ascii_lower(value);
    match lower.as_slice() {
        b"true" | b"yes" | b"on" => Ok(true),
        b"false" | b"no" | b"off" => Ok(false),
        _ => std::str::from_utf8(&lower)
            .ok()
            .and_then(|text| text.parse::<i64>().ok())
            .map(|number| number != 0)
            .ok_or(CliError::GitData("invalid Git boolean setting")),
    }
}

/// Parses one `core.autocrlf` entry, including the no-`=` Boolean form.
#[doc(hidden)]
pub fn parse_entry_autocrlf(entry: &ConfigEntry) -> Result<AutoCrlf, CliError> {
    if entry.has_value && ascii_lower(&entry.value) == b"input" {
        return Ok(AutoCrlf::Input);
    }
    match parse_entry_bool(entry)? {
        true => Ok(AutoCrlf::True),
        false => Ok(AutoCrlf::False),
    }
}

/// Parses `core.eol`.
pub(super) fn parse_eol(value: &[u8]) -> Result<Eol, CliError> {
    match ascii_lower(value).as_slice() {
        b"native" => Ok(Eol::Native),
        b"lf" => Ok(Eol::Lf),
        b"crlf" => Ok(Eol::Crlf),
        _ => Err(CliError::GitData("invalid core.eol")),
    }
}

/// Parses `extensions.objectFormat`.
pub(super) fn parse_object_format(value: &[u8]) -> Result<ObjectFormat, CliError> {
    match ascii_lower(value).as_slice() {
        b"sha1" => Ok(ObjectFormat::Sha1),
        b"sha256" => Ok(ObjectFormat::Sha256),
        _ => Err(CliError::GitData("invalid extensions.objectFormat")),
    }
}

/// Parses `extensions.refStorage`.
pub(super) fn parse_ref_storage(value: &[u8]) -> Result<RefStorage, CliError> {
    match ascii_lower(value).as_slice() {
        b"files" => Ok(RefStorage::Files),
        b"reftable" => Ok(RefStorage::Reftable),
        _ => Err(CliError::GitData("invalid extensions.refStorage")),
    }
}

/// ASCII-lowercases a key or enum value.
pub(super) fn ascii_lower(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b.to_ascii_lowercase()).collect()
}

/// Extracts the case-sensitive `<name>` subsection from a `<section>.<name>.<var>`
/// key where `<section>` and `<var>` are matched ASCII-case-insensitively.
pub(super) fn subsection_key<'a>(key: &'a [u8], prefix: &[u8], suffix: &[u8]) -> Option<&'a [u8]> {
    let min_len = prefix.len().saturating_add(suffix.len());
    if key.len() <= min_len {
        return None;
    }
    let (head, rest) = key.split_at_checked(prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let name_len = rest.len().checked_sub(suffix.len())?;
    let (name, tail) = rest.split_at_checked(name_len)?;
    if name.is_empty() || !tail.eq_ignore_ascii_case(suffix) {
        return None;
    }
    Some(name)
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

/// Applies `branch.<name>.{remote,merge}`, `remote.<name>.{fetch,url,pushurl}`,
/// and `url.<base>.{insteadOf,pushInsteadOf}` entries to `config`, recording
/// local-origin branch tracking names (including empty values) in
/// `config.local_tracking_branches`.
pub(super) fn apply_remote_and_branch_entry(
    config: &mut GitConfig,
    entry: &ConfigEntry,
    local_matcher: Option<&mut LocalConfigMatcher<'_>>,
) -> bool {
    if let Some(branch) = subsection_key(&entry.key, b"branch.", b".remote") {
        if local_matcher.is_some_and(|m| m.matches(&entry.origin)) {
            config.local_tracking_branches.insert(branch.to_vec());
        }
        if entry.has_value && !entry.value.is_empty() {
            config
                .branch_remotes
                .insert(branch.to_vec(), entry.value.clone());
        } else {
            config.branch_remotes.remove(branch);
        }
        return true;
    }
    if let Some(branch) = subsection_key(&entry.key, b"branch.", b".merge") {
        if local_matcher.is_some_and(|m| m.matches(&entry.origin)) {
            config.local_tracking_branches.insert(branch.to_vec());
        }
        if entry.has_value && !entry.value.is_empty() {
            config
                .branch_merges
                .insert(branch.to_vec(), entry.value.clone());
        } else {
            config.branch_merges.remove(branch);
        }
        return true;
    }
    if let Some(remote) = subsection_key(&entry.key, b"remote.", b".fetch") {
        if entry.has_value && !entry.value.is_empty() {
            config
                .remote_fetches
                .entry(remote.to_vec())
                .or_default()
                .push(entry.value.clone());
        } else {
            // An empty `remote.<name>.fetch` entry resets the refspec list.
            config.remote_fetches.remove(remote);
        }
        return true;
    }
    if let Some(remote) = subsection_key(&entry.key, b"remote.", b".url") {
        if entry.has_value && !entry.value.is_empty() {
            config
                .remote_urls
                .insert(remote.to_vec(), entry.value.clone());
        } else {
            config.remote_urls.remove(remote);
        }
        return true;
    }
    if let Some(remote) = subsection_key(&entry.key, b"remote.", b".pushurl") {
        if entry.has_value && !entry.value.is_empty() {
            config
                .remote_push_urls
                .insert(remote.to_vec(), entry.value.clone());
        } else {
            config.remote_push_urls.remove(remote);
        }
        return true;
    }
    if subsection_key(&entry.key, b"url.", b".insteadof").is_some()
        || subsection_key(&entry.key, b"url.", b".pushinsteadof").is_some()
    {
        config.has_url_rewrites = true;
        return true;
    }
    false
}

/// Whether `entries` contains any `includeIf.onbranch:` conditional include
/// entry (matched ASCII case-insensitively on the prefix).
pub(super) fn has_onbranch_include(entries: &[ConfigEntry]) -> bool {
    const PREFIX: &[u8] = b"includeif.onbranch:";
    entries.iter().any(|entry| {
        entry
            .key
            .get(..PREFIX.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(PREFIX))
    })
}

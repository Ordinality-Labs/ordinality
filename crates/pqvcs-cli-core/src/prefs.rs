//! Layered user-global and repository-local preferences, aliases, and log
//! templates.
//!
//! Preferences are stored separately from the strict repository storage
//! configuration in `.ord/config` so storage invariants remain unchanged.
//!
//! Precedence from lowest to highest:
//! 1. Built-in defaults
//! 2. User-global preferences (`$ORD_CONFIG_HOME/preferences`, or
//!    `$XDG_CONFIG_HOME/ord/preferences`, or `~/.config/ord/preferences` on
//!    Unix; `%APPDATA%\ord\preferences` on Windows)
//! 3. Repository-local preferences (`<repo_dir>/preferences`)
//! 4. Environment variables (for example `ORD_MERGETOOL`)
//! 5. Explicit CLI flags
//!
//! File formats in Ordinality are early preview drafts.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::history::ChangeId;

use crate::diag::{closest_match, format_span_diagnostic};
use crate::display::escape;
use crate::error::CliError;
use crate::repo::{bad, flush_dir};

mod agent;
use agent::merge_additive_deny;
pub use agent::{
    normalize_scope_pattern, parse_agent_hours, parse_agent_pattern_list, validate_agent_name,
    validate_agent_pref_value, validate_agent_profile_name, DEFAULT_AGENT_HOURS,
    DEFAULT_AGENT_HOURS_STR, DEFAULT_AGENT_NAME, DEFAULT_AGENT_SCOPE,
};

/// Largest preference file read (64 KiB). Files larger than this are refused
/// unread to keep parsing bounded.
pub const MAX_PREFS_LEN: u64 = 64 * 1024;

/// Maximum command alias expansion depth before failing cleanly.
pub const MAX_COMMAND_ALIAS_DEPTH: usize = 8;

/// Maximum revset alias expansion depth before failing cleanly.
pub const MAX_REVSET_ALIAS_DEPTH: usize = 16;

/// Built-in default revset for `ord log` when neither `--revision` nor
/// `log.default_revset` is configured.
pub const DEFAULT_LOG_REVSET: &str = "@";

/// Environment variable overriding the user-global configuration directory.
pub const CONFIG_HOME_ENV: &str = "ORD_CONFIG_HOME";

/// Maximum length of an alias or revset-alias identifier.
const MAX_ALIAS_NAME_LEN: usize = 64;

/// Attempts at a unique sibling temporary file name for atomic writes.
const TEMP_TRIES: u32 = 16;

/// Built-in top-level `ord` subcommands that command aliases may not shadow.
pub const BUILTIN_COMMANDS: &[&str] = &[
    "init",
    "status",
    "diff",
    "save",
    "rebase",
    "merge",
    "duplicate",
    "resolve",
    "restore",
    "apply",
    "undo",
    "log",
    "evolog",
    "op",
    "who",
    "verify",
    "config",
    "proof",
    "version",
    "agent",
    "hosted",
    "git",
    "file",
    "blame",
    "tag",
    "rehearse",
    "help",
];

/// Reserved revset symbols and function names that revset aliases may not
/// shadow.
const RESERVED_REVSET_NAMES: &[&str] = &[
    "@",
    "all",
    "heads",
    "ancestors",
    "description",
    "author",
    "tag",
];

/// Source scope of an effective configuration or preference value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefScope {
    /// Built-in default value.
    Default,
    /// User-global preferences file.
    Global,
    /// Repository-local preferences file.
    Local,
    /// Repository storage configuration file (`.ord/config`).
    Repo,
    /// Combined additively across user-global and repository-local preferences.
    Merged,
}

impl PrefScope {
    /// Stable string label for JSON and display output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Global => "global",
            Self::Local => "local",
            Self::Repo => "repo",
            Self::Merged => "merged",
        }
    }
}

/// Supported fields under `agent.profile.<name>.<field>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentProfileField {
    /// Agent workload name (`name`).
    Name,
    /// Delegation duration in hours (`hours`).
    Hours,
    /// Comma-separated allowed repository-relative path globs (`scope`).
    Scope,
    /// Comma-separated denied repository-relative path globs (`deny_paths`).
    DenyPaths,
}

impl AgentProfileField {
    /// Parses a profile field suffix.
    pub fn parse(field: &str) -> Option<Self> {
        match field {
            "name" => Some(Self::Name),
            "hours" => Some(Self::Hours),
            "scope" => Some(Self::Scope),
            "deny_paths" => Some(Self::DenyPaths),
            _ => None,
        }
    }

    /// Canonical string form of this profile field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Hours => "hours",
            Self::Scope => "scope",
            Self::DenyPaths => "deny_paths",
        }
    }
}

/// Supported preference keys in the layered preference store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrefKey {
    /// Preferred interactive commit/merge editor (`core.editor`).
    CoreEditor,
    /// Default merge tool preset or `custom`/`env` (`merge.tool`).
    MergeTool,
    /// Custom merge tool command template (`merge.tool_cmd`).
    MergeToolCmd,
    /// Default revset expression for `ord log` (`log.default_revset`).
    LogDefaultRevset,
    /// Default row template for `ord log` (`log.template`).
    LogTemplate,
    /// Default agent workload name (`agent.default_name`).
    AgentDefaultName,
    /// Default agent delegation duration in hours (`agent.default_hours`).
    AgentDefaultHours,
    /// Default allowed repository-relative path globs (`agent.default_scope`).
    AgentDefaultScope,
    /// Baseline denied repository-relative path globs (`agent.deny_paths`).
    AgentDenyPaths,
    /// Named agent profile field (`agent.profile.<name>.<field>`).
    AgentProfile {
        /// Validated profile identifier.
        name: String,
        /// Profile field (`name`, `hours`, `scope`, or `deny_paths`).
        field: AgentProfileField,
    },
    /// Command alias (`alias.<name>`).
    Alias(String),
    /// Revset alias (`revset-alias.<name>`).
    RevsetAlias(String),
}

impl PrefKey {
    /// Parses a preference key string, validating namespace, profile, and alias names.
    pub fn parse(key: &str) -> Result<Self, CliError> {
        match key {
            "core.editor" => Ok(Self::CoreEditor),
            "merge.tool" => Ok(Self::MergeTool),
            "merge.tool_cmd" => Ok(Self::MergeToolCmd),
            "log.default_revset" => Ok(Self::LogDefaultRevset),
            "log.template" => Ok(Self::LogTemplate),
            "agent.default_name" => Ok(Self::AgentDefaultName),
            "agent.default_hours" => Ok(Self::AgentDefaultHours),
            "agent.default_scope" => Ok(Self::AgentDefaultScope),
            "agent.deny_paths" => Ok(Self::AgentDenyPaths),
            _ => {
                if let Some(rest) = key.strip_prefix("agent.profile.") {
                    if let Some((name, raw_field)) = rest.rsplit_once('.') {
                        if let Some(field) = AgentProfileField::parse(raw_field) {
                            validate_agent_profile_name(name)?;
                            return Ok(Self::AgentProfile {
                                name: name.to_owned(),
                                field,
                            });
                        }
                    }
                    return Err(CliError::ConfigUnknownKey(key.to_owned()));
                }
                if let Some(name) = key.strip_prefix("alias.") {
                    validate_command_alias_name(name)?;
                    return Ok(Self::Alias(name.to_owned()));
                }
                if let Some(name) = key.strip_prefix("revset-alias.") {
                    validate_revset_alias_name(name)?;
                    return Ok(Self::RevsetAlias(name.to_owned()));
                }
                Err(CliError::ConfigUnknownKey(key.to_owned()))
            }
        }
    }

    /// Canonical string form of this preference key.
    pub fn as_key_string(&self) -> String {
        match self {
            Self::CoreEditor => "core.editor".to_owned(),
            Self::MergeTool => "merge.tool".to_owned(),
            Self::MergeToolCmd => "merge.tool_cmd".to_owned(),
            Self::LogDefaultRevset => "log.default_revset".to_owned(),
            Self::LogTemplate => "log.template".to_owned(),
            Self::AgentDefaultName => "agent.default_name".to_owned(),
            Self::AgentDefaultHours => "agent.default_hours".to_owned(),
            Self::AgentDefaultScope => "agent.default_scope".to_owned(),
            Self::AgentDenyPaths => "agent.deny_paths".to_owned(),
            Self::AgentProfile { name, field } => {
                format!("agent.profile.{name}.{}", field.as_str())
            }
            Self::Alias(name) => format!("alias.{name}"),
            Self::RevsetAlias(name) => format!("revset-alias.{name}"),
        }
    }

    /// Built-in default value for this key, if any.
    pub fn builtin_default(&self) -> Option<&'static str> {
        match self {
            Self::LogDefaultRevset => Some(DEFAULT_LOG_REVSET),
            Self::AgentDefaultName => Some(DEFAULT_AGENT_NAME),
            Self::AgentDefaultHours => Some(DEFAULT_AGENT_HOURS_STR),
            Self::AgentDefaultScope => Some(DEFAULT_AGENT_SCOPE),
            _ => None,
        }
    }

    /// Whether this key combines additively across global and local layers.
    pub fn is_additive_deny(&self) -> bool {
        matches!(
            self,
            Self::AgentDenyPaths
                | Self::AgentProfile {
                    field: AgentProfileField::DenyPaths,
                    ..
                }
        )
    }
}

/// Validates a command alias name: non-empty ASCII identifier that does not
/// shadow any built-in `ord` subcommand.
pub fn validate_command_alias_name(name: &str) -> Result<(), CliError> {
    if !is_valid_alias_ident(name) {
        return Err(bad(
            &format!("alias.{name}"),
            "alias name must be 1..=64 ASCII letters, digits, '-' or '_' starting with a letter or digit",
        ));
    }
    if is_builtin_command(name) {
        return Err(bad(
            &format!("alias.{name}"),
            "cannot shadow a built-in command",
        ));
    }
    Ok(())
}

/// Validates a revset alias name: non-empty ASCII identifier that does not
/// shadow reserved revset symbols or functions.
pub fn validate_revset_alias_name(name: &str) -> Result<(), CliError> {
    if !is_valid_alias_ident(name) {
        return Err(bad(
            &format!("revset-alias.{name}"),
            "revset alias name must be 1..=64 ASCII letters, digits, '-' or '_' starting with a letter or digit",
        ));
    }
    if RESERVED_REVSET_NAMES.contains(&name) {
        return Err(bad(
            &format!("revset-alias.{name}"),
            "cannot shadow a built-in revset symbol or function",
        ));
    }
    Ok(())
}

fn is_valid_alias_ident(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_ALIAS_NAME_LEN {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `name` is a built-in top-level `ord` subcommand.
pub fn is_builtin_command(name: &str) -> bool {
    BUILTIN_COMMANDS.contains(&name)
}

/// Validates that a preference value can be safely stored on a single line.
pub fn validate_raw_value(key: &str, value: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(bad(key, "value cannot be empty"));
    }
    if value.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
        return Err(bad(key, "value cannot contain newlines or NUL bytes"));
    }
    Ok(())
}

/// Parsed contents of a single preferences file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preferences {
    entries: BTreeMap<PrefKey, String>,
}

impl Preferences {
    /// An empty preference set.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Whether no preference entries are set.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up `key` in this single layer.
    pub fn get(&self, key: &PrefKey) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    /// Inserts or updates `key` with `value` after raw and domain validation.
    pub fn set(&mut self, key: PrefKey, value: String) -> Result<(), CliError> {
        let key_str = key.as_key_string();
        validate_raw_value(&key_str, &value)?;
        validate_agent_pref_value(&key, &value)?;
        self.entries.insert(key, value);
        Ok(())
    }

    /// Removes `key`, returning its previous value if present.
    pub fn unset(&mut self, key: &PrefKey) -> Option<String> {
        self.entries.remove(key)
    }

    /// Iterates over all entries in deterministic sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&PrefKey, &str)> {
        self.entries.iter().map(|(k, v)| (k, v.as_str()))
    }

    /// Renders all entries in deterministic sorted `key = value\n` format.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (key, value) in &self.entries {
            out.push_str(&key.as_key_string());
            out.push_str(" = ");
            out.push_str(value);
            out.push('\n');
        }
        out
    }

    /// Strictly parses UTF-8 preference file bytes without panicking.
    ///
    /// Accepts empty files, blank lines, `#` comment lines, and `key = value`
    /// lines. Rejects invalid UTF-8, malformed lines, duplicate keys, unknown
    /// keys, shadowed built-ins, and control bytes (`\0`, `\r`, `\n`).
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(bad("preferences", "not UTF-8"));
        };
        if text.is_empty() {
            return Ok(Self::new());
        }
        let body = text.strip_suffix('\n').unwrap_or(text);
        let mut entries = BTreeMap::new();
        for raw_line in body.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((raw_key, value)) = line.split_once(" = ") else {
                return Err(bad(line, "expected 'key = value'"));
            };
            let key = PrefKey::parse(raw_key).map_err(|err| match err {
                CliError::ConfigUnknownKey(unknown) => bad(&unknown, "unknown preference key"),
                other => other,
            })?;
            validate_raw_value(raw_key, value)?;
            validate_agent_pref_value(&key, value)?;
            if entries.insert(key, value.to_owned()).is_some() {
                return Err(bad(raw_key, "duplicate key"));
            }
        }
        Ok(Self { entries })
    }
}

/// Merged view of user-global and repository-local preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayeredPreferences {
    global: Preferences,
    local: Preferences,
}

impl LayeredPreferences {
    /// Builds a layered view from preloaded global and local preferences.
    pub fn from_layers(global: Preferences, local: Preferences) -> Self {
        Self { global, local }
    }

    /// Loads global preferences and, if `repo_dir` is `Some`, repository-local
    /// preferences from `<repo_dir>/preferences`. Missing files load as empty.
    pub fn load(repo_dir: Option<&Path>) -> Result<Self, CliError> {
        let global = match global_preferences_path() {
            Ok(path) => read_preferences_if_exists(&path)?,
            Err(_) => Preferences::new(),
        };
        let local = match repo_dir {
            Some(dir) => read_preferences_if_exists(&local_preferences_path(dir))?,
            None => Preferences::new(),
        };
        Ok(Self { global, local })
    }

    /// The user-global layer.
    pub fn global(&self) -> &Preferences {
        &self.global
    }

    /// The repository-local layer.
    pub fn local(&self) -> &Preferences {
        &self.local
    }

    /// Resolves `key` with precedence: Local > Global > Built-in Default.
    ///
    /// Additive deny-path keys (`agent.deny_paths` and
    /// `agent.profile.<name>.deny_paths`) merge global and local values
    /// additively with [`PrefScope::Merged`] when both layers define the key.
    pub fn effective_get(&self, key: &PrefKey) -> Option<(String, PrefScope)> {
        if key.is_additive_deny() {
            return match (self.global.get(key), self.local.get(key)) {
                (Some(global), Some(local)) => {
                    Some((merge_additive_deny(key, global, local), PrefScope::Merged))
                }
                (None, Some(local)) => Some((local.to_owned(), PrefScope::Local)),
                (Some(global), None) => Some((global.to_owned(), PrefScope::Global)),
                (None, None) => None,
            };
        }
        if let Some(value) = self.local.get(key) {
            return Some((value.to_owned(), PrefScope::Local));
        }
        if let Some(value) = self.global.get(key) {
            return Some((value.to_owned(), PrefScope::Global));
        }
        key.builtin_default()
            .map(|default| (default.to_owned(), PrefScope::Default))
    }

    /// Resolves `key` from explicit layers only (Local > Global), ignoring
    /// built-in defaults.
    pub fn configured_get(&self, key: &PrefKey) -> Option<(&str, PrefScope)> {
        if let Some(value) = self.local.get(key) {
            return Some((value, PrefScope::Local));
        }
        if let Some(value) = self.global.get(key) {
            return Some((value, PrefScope::Global));
        }
        None
    }

    /// Returns all configured effective entries in deterministic sorted order
    /// with their active source scope (`Local` overrides `Global`, except
    /// additive deny-path keys which combine into `Merged`).
    pub fn effective_entries(&self) -> Vec<(String, String, PrefScope)> {
        let mut merged: BTreeMap<String, (String, PrefScope)> = BTreeMap::new();
        for (key, value) in self.global.iter() {
            merged.insert(key.as_key_string(), (value.to_owned(), PrefScope::Global));
        }
        for (key, value) in self.local.iter() {
            let key_str = key.as_key_string();
            if key.is_additive_deny() {
                if let Some((global_val, _)) = merged.get(&key_str) {
                    let combined = merge_additive_deny(key, global_val, value);
                    merged.insert(key_str, (combined, PrefScope::Merged));
                    continue;
                }
            }
            merged.insert(key_str, (value.to_owned(), PrefScope::Local));
        }
        merged
            .into_iter()
            .map(|(k, (v, scope))| (k, v, scope))
            .collect()
    }

    /// Returns all configured agent profile names in sorted order across both
    /// global and local layers.
    pub fn agent_profile_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for (key, _) in self.global.iter().chain(self.local.iter()) {
            if let PrefKey::AgentProfile { name, .. } = key {
                names.insert(name.clone());
            }
        }
        names.into_iter().collect()
    }

    /// Whether any `agent.profile.<name>.*` key is configured in either layer.
    pub fn has_agent_profile(&self, target: &str) -> bool {
        self.global
            .iter()
            .chain(self.local.iter())
            .any(|(key, _)| matches!(key, PrefKey::AgentProfile { name, .. } if name == target))
    }

    /// Effective command aliases (`name -> value`) with local overriding global.
    pub fn command_aliases(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in self.global.iter() {
            if let PrefKey::Alias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        for (key, value) in self.local.iter() {
            if let PrefKey::Alias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        out
    }

    /// Effective revset aliases (`name -> value`) with local overriding global.
    pub fn revset_aliases(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in self.global.iter() {
            if let PrefKey::RevsetAlias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        for (key, value) in self.local.iter() {
            if let PrefKey::RevsetAlias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        out
    }
}

/// Resolves the user-global preferences file path using `crate::env::var_os`.
///
/// Order:
/// 1. `$ORD_CONFIG_HOME/preferences`
/// 2. Unix: `$XDG_CONFIG_HOME/ord/preferences`, then `$HOME/.config/ord/preferences`
/// 3. Windows: `%APPDATA%\ord\preferences`
pub fn global_preferences_path() -> Result<PathBuf, CliError> {
    if let Some(dir) = non_empty_env(CONFIG_HOME_ENV) {
        return Ok(PathBuf::from(dir).join("preferences"));
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = non_empty_env("APPDATA") {
            return Ok(PathBuf::from(appdata).join("ord").join("preferences"));
        }
        Err(bad(
            "preferences",
            "cannot locate global preferences directory: set ORD_CONFIG_HOME or APPDATA",
        ))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
            return Ok(PathBuf::from(xdg).join("ord").join("preferences"));
        }
        if let Some(home) = non_empty_env("HOME") {
            return Ok(PathBuf::from(home)
                .join(".config")
                .join("ord")
                .join("preferences"));
        }
        Err(bad(
            "preferences",
            "cannot locate global preferences directory: set ORD_CONFIG_HOME, XDG_CONFIG_HOME, or HOME",
        ))
    }
}

/// Path to the repository-local preferences file inside `repo_dir`.
pub fn local_preferences_path(repo_dir: &Path) -> PathBuf {
    repo_dir.join("preferences")
}

fn non_empty_env(name: &str) -> Option<OsString> {
    crate::env::var_os(name).filter(|v| !v.is_empty())
}

/// Reads and parses a preferences file if it exists, returning an empty
/// [`Preferences`] when the file does not exist.
pub fn read_preferences_if_exists(path: &Path) -> Result<Preferences, CliError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Preferences::new()),
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let read_cap = MAX_PREFS_LEN.saturating_add(1);
    let hinted = file
        .metadata()
        .ok()
        .map(|meta| meta.len())
        .filter(|&len| len > 0)
        .map_or(1024, |len| len.saturating_add(32))
        .min(read_cap);
    let initial_cap = usize::try_from(hinted).unwrap_or(1024);
    let mut bytes = Vec::with_capacity(initial_cap);
    file.take(read_cap)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_PREFS_LEN) {
        return Err(bad("preferences", "too long"));
    }
    Preferences::parse(&bytes)
}

/// Atomically writes `prefs` to `path` using a sibling temporary file,
/// `sync_all`, rename, and directory flush.
pub fn write_preferences(path: &Path, prefs: &Preferences) -> Result<(), CliError> {
    let rendered = prefs.render();
    let bytes = rendered.as_bytes();
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_PREFS_LEN) {
        return Err(bad("preferences", "too long"));
    }
    Preferences::parse(bytes)?;

    let parent = path.parent().ok_or_else(|| CliError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            "preferences path has no parent directory",
        ),
    })?;
    fs::create_dir_all(parent).map_err(|source| CliError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let (temp, mut file) = make_prefs_temp(parent)?;
    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io { path: temp, source });
    }
    drop(file);

    if let Err(source) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    flush_dir(parent)?;
    Ok(())
}

fn make_prefs_temp(parent: &Path) -> Result<(PathBuf, File), CliError> {
    for _ in 0..TEMP_TRIES {
        let nonce = hex::encode(ChangeId::random()?.0);
        let path = parent.join(format!("preferences.tmp-{nonce}"));
        match File::create_new(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(CliError::Io { path, source }),
        }
    }
    Err(CliError::Io {
        path: parent.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary preferences file name",
        ),
    })
}

/// Splits a command alias value into `ord` argument tokens without invoking a
/// shell. Supports single quotes, double quotes, and backslash escapes.
pub fn tokenize_alias_value(input: &str) -> Result<Vec<String>, CliError> {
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

/// Expands a command alias `name` into an `ord` argument vector, enforcing
/// built-in command precedence, cycle detection, and [`MAX_COMMAND_ALIAS_DEPTH`].
///
/// Returns `Ok(None)` when `name` is a built-in command or not a defined alias.
pub fn expand_command_alias(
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
    let mut expanded = tokenize_alias_value(initial)?;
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
        let mut next_tokens = tokenize_alias_value(next_raw)?;
        let tail = expanded.split_off(1);
        next_tokens.extend(tail);
        expanded = next_tokens;
        depth = depth.saturating_add(1);
    }
}

/// Supported placeholders in an `ord log` formatting template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogPlaceholder {
    /// Full Change_ID (`{change_id}`).
    ChangeId,
    /// Short 8-character Change_ID prefix (`{change_id_short}`, `{change}`).
    ChangeIdShort,
    /// Full Revision hex digest (`{revision}`, `{commit_id}`).
    Revision,
    /// Short 12-character Revision hex prefix (`{revision_short}`, `{rev}`).
    RevisionShort,
    /// UTC timestamp (`{time}`).
    Time,
    /// Signer label (`{signer}`).
    Signer,
    /// Escaped revision description (`{description}`, `{desc}`).
    Description,
    /// Comma-separated escaped branch names (`{branches}`).
    Branches,
    /// Comma-separated escaped tag names (`{tags}`).
    Tags,
    /// Mapped short Git commit hex, if colocated (`{git}`).
    Git,
    /// Escaped observed Git author, if any (`{git_author}`).
    GitAuthor,
    /// Escaped observed Git committer, if any (`{git_committer}`).
    GitCommitter,
    /// Operation tag (`rescue` / `run closed`), if any (`{op_tag}`).
    OpTag,
    /// `@` for the working-copy revision, empty otherwise (`{working_copy}`).
    WorkingCopy,
}

impl LogPlaceholder {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "change_id" => Some(Self::ChangeId),
            "change_id_short" | "change" => Some(Self::ChangeIdShort),
            "revision" | "commit_id" => Some(Self::Revision),
            "revision_short" | "rev" => Some(Self::RevisionShort),
            "time" => Some(Self::Time),
            "signer" => Some(Self::Signer),
            "description" | "desc" => Some(Self::Description),
            "branches" => Some(Self::Branches),
            "tags" => Some(Self::Tags),
            "git" => Some(Self::Git),
            "git_author" => Some(Self::GitAuthor),
            "git_committer" => Some(Self::GitCommitter),
            "op_tag" => Some(Self::OpTag),
            "working_copy" => Some(Self::WorkingCopy),
            _ => None,
        }
    }
}

/// One segment of a parsed [`LogTemplate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateSegment {
    /// Literal text.
    Literal(String),
    /// A revision field placeholder.
    Placeholder(LogPlaceholder),
}

/// All accepted log template placeholder names (14 canonical + 4 shorthands)
/// used for Levenshtein typo suggestions.
pub const ALL_LOG_PLACEHOLDER_NAMES: &[&str] = &[
    "change_id",
    "change_id_short",
    "change",
    "revision",
    "commit_id",
    "revision_short",
    "rev",
    "time",
    "signer",
    "description",
    "desc",
    "branches",
    "tags",
    "git",
    "git_author",
    "git_committer",
    "op_tag",
    "working_copy",
];

/// Full untruncated list of supported placeholders for diagnostic hints.
const SUPPORTED_PLACEHOLDERS_SUMMARY: &str = "change_id, change_id_short (change), revision (commit_id), revision_short (rev), time, signer, description (desc), branches, tags, git, git_author, git_committer, op_tag, working_copy";

/// Parsed, validated `ord log` formatting template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTemplate {
    segments: Vec<TemplateSegment>,
}

impl LogTemplate {
    /// Parses and validates a `log.template` preference value without panicking.
    ///
    /// Returns [`CliError::Config`] with key `"log.template"` (preserving
    /// `stable_kind() == "invalid_config"`), safe escaping via
    /// [`crate::display::escape`], caret underlines, typo hints, and the full
    /// untruncated placeholder list.
    pub fn parse(input: &str) -> Result<Self, CliError> {
        Self::parse_inner(input).map_err(|diag| CliError::Config {
            key: "log.template".to_owned(),
            value: diag,
        })
    }

    /// Parses and validates a CLI `-T` / `--template` argument without panicking.
    ///
    /// Decoupled from `log.template` config errors so CLI diagnostics report
    /// CLI template context with caret underlines, typo hints, and the full
    /// untruncated placeholder list.
    pub fn parse_cli(input: &str) -> Result<Self, CliError> {
        Self::parse_inner(input).map_err(CliError::InvalidTemplate)
    }

    /// Parses and validates a log template string, returning a formatted caret
    /// diagnostic on error.
    ///
    /// Supports `{placeholder}`, `{{` / `}}` for literal braces, and `\n`,
    /// `\t`, `\\`, `\{`, `\}` escape sequences.
    fn parse_inner(input: &str) -> Result<Self, String> {
        if input.is_empty() {
            return Err(format_span_diagnostic(
                input,
                0,
                0,
                "template cannot be empty",
                Some(&format!(
                    "supported placeholders: {SUPPORTED_PLACEHOLDERS_SUMMARY}"
                )),
            ));
        }
        let mut segments = Vec::new();
        let mut literal = String::new();
        let mut chars = input.char_indices().peekable();

        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some((_, 'n')) => literal.push('\n'),
                    Some((_, 't')) => literal.push('\t'),
                    Some((_, '\\')) => literal.push('\\'),
                    Some((_, '{')) => literal.push('{'),
                    Some((_, '}')) => literal.push('}'),
                    Some((_, other)) => {
                        literal.push('\\');
                        literal.push(other);
                    }
                    None => literal.push('\\'),
                },
                '{' => {
                    if chars.peek().is_some_and(|&(_, next)| next == '{') {
                        let _ = chars.next();
                        literal.push('{');
                        continue;
                    }
                    let mut name = String::new();
                    let mut close_end: Option<usize> = None;
                    for (next_idx, next) in chars.by_ref() {
                        if next == '}' {
                            close_end = Some(next_idx.saturating_add(1));
                            break;
                        }
                        if next == '{' {
                            return Err(format_span_diagnostic(
                                input,
                                next_idx,
                                next_idx.saturating_add(1),
                                "unexpected '{' inside placeholder",
                                Some(
                                    "close the placeholder with '}' or escape a literal brace with '{{'",
                                ),
                            ));
                        }
                        name.push(next);
                    }
                    let Some(end_idx) = close_end else {
                        return Err(format_span_diagnostic(
                            input,
                            idx,
                            input.len(),
                            "unclosed '{' placeholder",
                            Some("add a matching '}' or escape a literal brace with '{{'"),
                        ));
                    };
                    let trimmed = name.trim();
                    let placeholder = LogPlaceholder::parse(trimmed).ok_or_else(|| {
                        let hint = match closest_match(
                            trimmed,
                            ALL_LOG_PLACEHOLDER_NAMES.iter().copied(),
                            2,
                        ) {
                            Some(suggestion) => format!(
                                "did you mean '{suggestion}'? Supported placeholders: {SUPPORTED_PLACEHOLDERS_SUMMARY}"
                            ),
                            None => {
                                format!("supported placeholders: {SUPPORTED_PLACEHOLDERS_SUMMARY}")
                            }
                        };
                        format_span_diagnostic(
                            input,
                            idx,
                            end_idx,
                            &format!("unknown placeholder '{}'", escape(trimmed.as_bytes())),
                            Some(&hint),
                        )
                    })?;
                    if !literal.is_empty() {
                        segments.push(TemplateSegment::Literal(std::mem::take(&mut literal)));
                    }
                    segments.push(TemplateSegment::Placeholder(placeholder));
                }
                '}' => {
                    if chars.peek().is_some_and(|&(_, next)| next == '}') {
                        let _ = chars.next();
                        literal.push('}');
                    } else {
                        return Err(format_span_diagnostic(
                            input,
                            idx,
                            idx.saturating_add(1),
                            "unmatched '}' in template",
                            Some("escape a literal closing brace with '}}'"),
                        ));
                    }
                }
                other => literal.push(other),
            }
        }

        if !literal.is_empty() {
            segments.push(TemplateSegment::Literal(literal));
        }
        Ok(Self { segments })
    }

    /// Returns the parsed template segments.
    pub fn segments(&self) -> &[TemplateSegment] {
        &self.segments
    }
}

#[cfg(test)]
mod tests;

//! User-scoped configuration, custom alias expansion, and terminal/tool
//! preference resolution.
//!
//! User preferences live outside any repository in a dedicated user config
//! file (`ORD_CONFIG`, `$XDG_CONFIG_HOME/ord/config`, `$HOME/.config/ord/config`
//! on Unix, or `%APPDATA%\ord\config` on Windows) so repository format rules
//! in `.sor/config` remain strictly isolated.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqvcs_kernel::history::ChangeId;

use crate::display::escape;
use crate::error::CliError;
use crate::repo::bad;

/// Environment variable that overrides the user config file path.
pub const USER_CONFIG_ENV: &str = "ORD_CONFIG";

/// Maximum user config file size read (64 KiB).
const MAX_USER_CONFIG_LEN: u64 = 64 * 1024;

/// Maximum depth for chained alias expansion.
pub const MAX_ALIAS_EXPANSION_DEPTH: usize = 8;

/// Maximum attempts to create a unique temporary file during atomic save.
const TEMP_FILE_TRIES: u32 = 16;

/// Built-in top-level subcommands and built-in short aliases that user aliases
/// must never shadow.
const BUILTIN_COMMANDS_AND_ALIASES: &[&str] = &[
    "init",
    "status",
    "st",
    "save",
    "sv",
    "rebase",
    "rb",
    "merge",
    "duplicate",
    "dup",
    "resolve",
    "restore",
    "undo",
    "log",
    "lg",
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
    "completions",
    "help",
];

/// Returns `true` if `name` is a built-in subcommand or built-in short alias.
pub fn is_builtin_command(name: &str) -> bool {
    BUILTIN_COMMANDS_AND_ALIASES.contains(&name)
}

/// Color output policy stored in user config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorChoice {
    /// Emit ANSI colors only when stdout is a terminal and `TERM != "dumb"`.
    Auto,
    /// Always emit ANSI colors unless `--json` or `NO_COLOR` is active.
    Always,
    /// Never emit ANSI colors.
    Never,
}

impl ColorChoice {
    /// Parses `"auto"`, `"always"`, or `"never"`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "always" => Some(Self::Always),
            "never" => Some(Self::Never),
            _ => None,
        }
    }

    /// Canonical string representation of the color choice.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

/// Valid keys in the user-scoped config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserConfigKey {
    /// Color output policy (`auto`, `always`, `never`).
    Color,
    /// Pager command for long human-readable output.
    Pager,
    /// Default text editor command.
    Editor,
    /// Default merge tool preset or command template.
    Mergetool,
    /// Custom command alias (`alias.<name>`).
    Alias(String),
}

impl UserConfigKey {
    /// Parses and validates a user config key name.
    pub fn parse(key: &str) -> Result<Self, CliError> {
        match key {
            "color" => Ok(Self::Color),
            "pager" => Ok(Self::Pager),
            "editor" => Ok(Self::Editor),
            "mergetool" => Ok(Self::Mergetool),
            _ => {
                if let Some(name) = key.strip_prefix("alias.") {
                    validate_alias_name(name)?;
                    Ok(Self::Alias(name.to_owned()))
                } else {
                    Err(CliError::ConfigUnknownKey(key.to_owned()))
                }
            }
        }
    }

    /// Canonical key string as written in the user config file.
    pub fn to_key_string(&self) -> String {
        match self {
            Self::Color => "color".to_owned(),
            Self::Pager => "pager".to_owned(),
            Self::Editor => "editor".to_owned(),
            Self::Mergetool => "mergetool".to_owned(),
            Self::Alias(name) => format!("alias.{name}"),
        }
    }
}

/// Validates a custom alias name (the `<name>` portion of `alias.<name>`).
pub fn validate_alias_name(name: &str) -> Result<(), CliError> {
    if name.is_empty() {
        return Err(CliError::Alias("alias name cannot be empty".to_owned()));
    }
    if name.starts_with('-') {
        return Err(CliError::Alias(format!(
            "alias name '{}' cannot start with '-'",
            escape(name.as_bytes())
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CliError::Alias(format!(
            "alias name '{}' may contain only ASCII letters, digits, '-' and '_'",
            escape(name.as_bytes())
        )));
    }
    if is_builtin_command(name) {
        return Err(CliError::Alias(format!(
            "alias '{}' cannot shadow built-in command or alias",
            escape(name.as_bytes())
        )));
    }
    Ok(())
}

/// Parsed user-scoped configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserConfig {
    /// Color policy (`color`).
    pub color: Option<ColorChoice>,
    /// Pager command (`pager`).
    pub pager: Option<String>,
    /// Editor command (`editor`).
    pub editor: Option<String>,
    /// Merge tool preset or command template (`mergetool`).
    pub mergetool: Option<String>,
    /// Custom command aliases (`alias.<name>`).
    pub aliases: BTreeMap<String, String>,
}

impl UserConfig {
    /// Parses user config text (`key = value` per line).
    ///
    /// Ignores blank lines and `#` comments. Rejects unknown keys, repeated
    /// keys, invalid values, and colliding alias names. Never panics.
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(bad("user config", "not UTF-8"));
        };
        let mut cfg = Self::default();
        for raw_line in text.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_value)) = line.split_once(" = ") else {
                return Err(bad(line, ""));
            };
            let key = UserConfigKey::parse(raw_key)?;
            let repeated = match &key {
                UserConfigKey::Color => {
                    let parsed =
                        ColorChoice::parse(raw_value).ok_or_else(|| bad(raw_key, raw_value))?;
                    cfg.color.replace(parsed).is_some()
                }
                UserConfigKey::Pager => {
                    validate_single_line_value(raw_key, raw_value)?;
                    cfg.pager.replace(raw_value.to_owned()).is_some()
                }
                UserConfigKey::Editor => {
                    validate_single_line_value(raw_key, raw_value)?;
                    cfg.editor.replace(raw_value.to_owned()).is_some()
                }
                UserConfigKey::Mergetool => {
                    validate_single_line_value(raw_key, raw_value)?;
                    cfg.mergetool.replace(raw_value.to_owned()).is_some()
                }
                UserConfigKey::Alias(name) => {
                    validate_alias_value(raw_key, raw_value)?;
                    cfg.aliases
                        .insert(name.clone(), raw_value.to_owned())
                        .is_some()
                }
            };
            if repeated {
                return Err(bad(raw_key, raw_value));
            }
        }
        Ok(cfg)
    }

    /// Renders the user config deterministically in `key = value\n` format.
    pub fn render(&self) -> String {
        let mut out = String::new();
        if let Some(color) = self.color {
            let _ = writeln!(out, "color = {}", color.as_str());
        }
        if let Some(pager) = &self.pager {
            let _ = writeln!(out, "pager = {pager}");
        }
        if let Some(editor) = &self.editor {
            let _ = writeln!(out, "editor = {editor}");
        }
        if let Some(mergetool) = &self.mergetool {
            let _ = writeln!(out, "mergetool = {mergetool}");
        }
        for (name, value) in &self.aliases {
            let _ = writeln!(out, "alias.{name} = {value}");
        }
        out
    }

    /// Gets the formatted string value for `key`, if set.
    pub fn get(&self, key: &UserConfigKey) -> Option<String> {
        match key {
            UserConfigKey::Color => self.color.map(|c| c.as_str().to_owned()),
            UserConfigKey::Pager => self.pager.clone(),
            UserConfigKey::Editor => self.editor.clone(),
            UserConfigKey::Mergetool => self.mergetool.clone(),
            UserConfigKey::Alias(name) => self.aliases.get(name).cloned(),
        }
    }

    /// Validates and sets `key` to `value`, returning the stored string value.
    pub fn set(&mut self, key: &UserConfigKey, value: &str) -> Result<String, CliError> {
        let key_name = key.to_key_string();
        match key {
            UserConfigKey::Color => {
                let parsed = ColorChoice::parse(value).ok_or_else(|| bad(&key_name, value))?;
                self.color = Some(parsed);
                Ok(parsed.as_str().to_owned())
            }
            UserConfigKey::Pager => {
                validate_single_line_value(&key_name, value)?;
                self.pager = Some(value.to_owned());
                Ok(value.to_owned())
            }
            UserConfigKey::Editor => {
                validate_single_line_value(&key_name, value)?;
                self.editor = Some(value.to_owned());
                Ok(value.to_owned())
            }
            UserConfigKey::Mergetool => {
                validate_single_line_value(&key_name, value)?;
                self.mergetool = Some(value.to_owned());
                Ok(value.to_owned())
            }
            UserConfigKey::Alias(name) => {
                validate_alias_value(&key_name, value)?;
                self.aliases.insert(name.clone(), value.to_owned());
                Ok(value.to_owned())
            }
        }
    }

    /// Removes `key` from the user config. Returns `true` if it was previously set.
    pub fn unset(&mut self, key: &UserConfigKey) -> bool {
        match key {
            UserConfigKey::Color => self.color.take().is_some(),
            UserConfigKey::Pager => self.pager.take().is_some(),
            UserConfigKey::Editor => self.editor.take().is_some(),
            UserConfigKey::Mergetool => self.mergetool.take().is_some(),
            UserConfigKey::Alias(name) => self.aliases.remove(name).is_some(),
        }
    }

    /// Loads user config from `path`, returning [`Self::default`] when `path`
    /// does not exist.
    pub fn load_from(path: &Path) -> Result<Self, CliError> {
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(CliError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let mut bytes = Vec::new();
        let limit = MAX_USER_CONFIG_LEN.saturating_add(1);
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|source| CliError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_USER_CONFIG_LEN {
            return Err(bad("user config", "file exceeds 64 KiB limit"));
        }
        Self::parse(&bytes)
    }

    /// Loads user config from the resolved platform path.
    pub fn load() -> Result<Self, CliError> {
        let path = user_config_path()?;
        Self::load_from(&path)
    }

    /// Best-effort load for runtime preference lookups: returns defaults if
    /// the path cannot be resolved or the file is absent or unreadable.
    pub fn load_or_default() -> Self {
        user_config_path()
            .ok()
            .and_then(|path| Self::load_from(&path).ok())
            .unwrap_or_default()
    }

    /// Atomically writes this user config to `path`, creating parent
    /// directories if needed.
    pub fn save_to(&self, path: &Path) -> Result<(), CliError> {
        let rendered = self.render();
        let bytes = rendered.as_bytes();
        // Verify round-trip before touching disk.
        Self::parse(bytes)?;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

        let (temp, mut file) = make_temp_file(parent)?;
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
}

/// Resolves the platform user config path without adding external crates:
///
/// 1. `$ORD_CONFIG` if set and non-empty.
/// 2. Windows: `%APPDATA%\ord\config`.
/// 3. Unix: `$XDG_CONFIG_HOME/ord/config`, else `$HOME/.config/ord/config`.
pub fn user_config_path() -> Result<PathBuf, CliError> {
    user_config_path_with(crate::env::var_os)
}

fn user_config_path_with(env: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf, CliError> {
    let non_empty = |name: &str| env(name).filter(|v| !v.is_empty());
    if let Some(explicit) = non_empty(USER_CONFIG_ENV) {
        return Ok(PathBuf::from(explicit));
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = non_empty("APPDATA") {
            return Ok(PathBuf::from(appdata).join("ord").join("config"));
        }
        Err(bad(
            "user_config",
            "cannot determine user config path; set ORD_CONFIG or APPDATA",
        ))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty("XDG_CONFIG_HOME") {
            return Ok(PathBuf::from(xdg).join("ord").join("config"));
        }
        if let Some(home) = non_empty("HOME") {
            return Ok(PathBuf::from(home)
                .join(".config")
                .join("ord")
                .join("config"));
        }
        Err(bad(
            "user_config",
            "cannot determine user config path; set ORD_CONFIG, XDG_CONFIG_HOME, or HOME",
        ))
    }
}

fn validate_single_line_value(key: &str, value: &str) -> Result<(), CliError> {
    if value.trim().is_empty()
        || value
            .bytes()
            .any(|b| b == b'\n' || b == b'\r' || b == b'\0')
    {
        return Err(bad(key, value));
    }
    Ok(())
}

fn validate_alias_value(key: &str, value: &str) -> Result<(), CliError> {
    validate_single_line_value(key, value)?;
    let tokens =
        tokenize_command_line(value).map_err(|msg| CliError::Alias(format!("{key}: {msg}")))?;
    if tokens.is_empty() {
        return Err(CliError::Alias(format!(
            "{key}: alias target cannot be empty"
        )));
    }
    Ok(())
}

fn make_temp_file(dir: &Path) -> Result<(PathBuf, File), CliError> {
    for _ in 0..TEMP_FILE_TRIES {
        let nonce = ChangeId::random()?.render();
        let path = dir.join(format!("config.tmp-{}-{nonce}", std::process::id()));
        match File::create_new(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(CliError::Io { path, source }),
        }
    }
    Err(CliError::Io {
        path: dir.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary user config file name",
        ),
    })
}

#[cfg(unix)]
fn flush_dir(dir: &Path) -> Result<(), CliError> {
    match File::open(dir).and_then(|d| d.sync_all()) {
        Ok(()) => Ok(()),
        Err(source) => Err(CliError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

#[cfg(not(unix))]
fn flush_dir(_dir: &Path) -> Result<(), CliError> {
    Ok(())
}

/// Splits a command string into tokens without invoking a shell.
///
/// Supports single quotes, double quotes, and backslash escapes before quotes,
/// spaces, or backslashes (preserving Windows path separators like `C:\foo`).
pub fn tokenize_command_line(input: &str) -> Result<Vec<String>, String> {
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
        return Err("unterminated quote in command string".to_owned());
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Finds the index of the subcommand token in `args` (skipping `args[0]` and
/// any leading global `-C` / `-R` / `--repository` options).
fn find_subcommand_index(args: &[OsString]) -> Option<usize> {
    let mut idx = 1usize;
    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "--" {
            return None;
        }
        if matches!(text, "-C" | "-R" | "--repository") {
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("-C") || text.starts_with("-R") || text.starts_with("--repository=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        return Some(idx);
    }
    None
}

/// Expands user-defined `alias.<name>` entries before `Cli::parse_from`.
///
/// Built-in subcommands and built-in aliases are never shadowed. Chained
/// aliases are expanded up to [`MAX_ALIAS_EXPANSION_DEPTH`] steps with cycle
/// detection.
pub fn expand_aliases(args: Vec<OsString>) -> Result<Vec<OsString>, CliError> {
    let Some(subcmd_idx) = find_subcommand_index(&args) else {
        return Ok(args);
    };
    let Some(first_name) = args.get(subcmd_idx).and_then(|s| s.to_str()) else {
        return Ok(args);
    };
    if is_builtin_command(first_name) {
        return Ok(args);
    }
    let user_cfg = UserConfig::load_or_default();
    expand_aliases_with(args, &user_cfg)
}

/// Pure helper for expanding aliases against a supplied [`UserConfig`].
pub fn expand_aliases_with(
    mut args: Vec<OsString>,
    user_cfg: &UserConfig,
) -> Result<Vec<OsString>, CliError> {
    let mut visited: Vec<String> = Vec::new();
    for _ in 0..=MAX_ALIAS_EXPANSION_DEPTH {
        let Some(subcmd_idx) = find_subcommand_index(&args) else {
            return Ok(args);
        };
        let Some(name) = args
            .get(subcmd_idx)
            .and_then(|s| s.to_str())
            .map(str::to_owned)
        else {
            return Ok(args);
        };
        if is_builtin_command(&name) {
            return Ok(args);
        }
        let Some(target) = user_cfg.aliases.get(&name) else {
            return Ok(args);
        };
        if visited.iter().any(|seen| seen == &name) {
            let mut chain = visited;
            chain.push(name);
            return Err(CliError::Alias(format!(
                "cyclic alias expansion detected: {}",
                chain.join(" -> ")
            )));
        }
        if visited.len() >= MAX_ALIAS_EXPANSION_DEPTH {
            return Err(CliError::Alias(format!(
                "alias expansion exceeded maximum depth of {MAX_ALIAS_EXPANSION_DEPTH}"
            )));
        }
        visited.push(name);

        let replacement = tokenize_command_line(target).map_err(CliError::Alias)?;
        if replacement.is_empty() {
            return Err(CliError::Alias(
                "alias expansion produced no arguments".to_owned(),
            ));
        }

        let mut next = Vec::with_capacity(args.len().saturating_add(replacement.len()));
        if let Some(prefix) = args.get(..subcmd_idx) {
            next.extend_from_slice(prefix);
        }
        for tok in replacement {
            next.push(OsString::from(tok));
        }
        if let Some(suffix) = args.get(subcmd_idx.saturating_add(1)..) {
            next.extend_from_slice(suffix);
        }
        args = next;
    }
    Err(CliError::Alias(format!(
        "alias expansion exceeded maximum depth of {MAX_ALIAS_EXPANSION_DEPTH}"
    )))
}

/// Returns `true` if ANSI color output should be emitted.
///
/// Always `false` when `is_json` is true or `NO_COLOR` is set and non-empty.
pub fn should_use_color(is_json: bool) -> bool {
    let cfg = UserConfig::load_or_default();
    let is_tty = io::stdout().is_terminal();
    should_use_color_with(is_json, is_tty, &cfg, crate::env::var_os)
}

/// Pure helper for [`should_use_color`].
pub fn should_use_color_with(
    is_json: bool,
    is_tty: bool,
    user_cfg: &UserConfig,
    env: impl Fn(&str) -> Option<OsString>,
) -> bool {
    if is_json {
        return false;
    }
    if env("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    match user_cfg.color.unwrap_or(ColorChoice::Auto) {
        ColorChoice::Never => false,
        ColorChoice::Always => true,
        ColorChoice::Auto => {
            if !is_tty {
                return false;
            }
            !matches!(
                env("TERM").and_then(|v| v.into_string().ok()).as_deref(),
                Some("dumb")
            )
        }
    }
}

/// Resolves the active pager command, or `None` when paging should be disabled.
///
/// Always `None` when `is_json` is true or stdout is not a terminal.
/// `PAGER` overrides user config `pager`; setting `PAGER=""` disables paging.
pub fn resolve_pager(is_json: bool) -> Option<String> {
    let cfg = UserConfig::load_or_default();
    let is_tty = io::stdout().is_terminal();
    resolve_pager_with(is_json, is_tty, &cfg, crate::env::var_os)
}

/// Pure helper for [`resolve_pager`].
pub fn resolve_pager_with(
    is_json: bool,
    is_tty: bool,
    user_cfg: &UserConfig,
    env: impl Fn(&str) -> Option<OsString>,
) -> Option<String> {
    if is_json || !is_tty {
        return None;
    }
    if let Some(env_pager) = env("PAGER") {
        let s = env_pager.to_string_lossy().trim().to_owned();
        if s.is_empty() || matches!(s.as_str(), "cat" | "none") {
            return None;
        }
        return Some(s);
    }
    user_cfg
        .pager
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !matches!(*s, "cat" | "none"))
        .map(str::to_owned)
}

/// Resolves the active editor command: `VISUAL`, then `EDITOR`, then user config
/// `editor`.
pub fn resolve_editor() -> Option<String> {
    let cfg = UserConfig::load_or_default();
    resolve_editor_with(&cfg, crate::env::var_os)
}

/// Pure helper for [`resolve_editor`].
pub fn resolve_editor_with(
    user_cfg: &UserConfig,
    env: impl Fn(&str) -> Option<OsString>,
) -> Option<String> {
    for var_name in ["VISUAL", "EDITOR"] {
        if let Some(val) = env(var_name) {
            let trimmed = val.to_string_lossy().trim().to_owned();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    user_cfg
        .editor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Resolves the fallback merge tool setting: `ORD_MERGETOOL`, then user config
/// `mergetool`.
pub fn resolve_mergetool() -> Option<String> {
    let cfg = UserConfig::load_or_default();
    resolve_mergetool_with(&cfg, crate::env::var_os)
}

/// Pure helper for [`resolve_mergetool`].
pub fn resolve_mergetool_with(
    user_cfg: &UserConfig,
    env: impl Fn(&str) -> Option<OsString>,
) -> Option<String> {
    if let Some(val) = env("ORD_MERGETOOL") {
        let trimmed = val.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    user_cfg
        .mergetool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Writes human-readable text to stdout, piping through the resolved pager when
/// active. Always writes directly to stdout when `is_json` is true or stdout
/// is not a terminal.
pub fn write_paged_stdout(text: &str, is_json: bool) -> Result<(), CliError> {
    if let Some(pager_cmd) = resolve_pager(is_json) {
        if let Ok(tokens) = tokenize_command_line(&pager_cmd) {
            if let Some((program, args)) = tokens.split_first() {
                let mut cmd = Command::new(program);
                crate::env::apply_to_command(&mut cmd);
                cmd.args(args).stdin(Stdio::piped());
                if let Ok(mut child) = cmd.spawn() {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(text.as_bytes());
                    }
                    let _ = child.wait();
                    return Ok(());
                }
            }
        }
    }
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn user_config_round_trip_and_comments() {
        let raw = b"# personal settings\n\ncolor = always\npager = less -FRX\neditor = vim\nmergetool = vimdiff\nalias.co = restore\nalias.ll = log -n 10 --no-graph\n";
        let cfg = UserConfig::parse(raw).unwrap();
        assert_eq!(cfg.color, Some(ColorChoice::Always));
        assert_eq!(cfg.pager.as_deref(), Some("less -FRX"));
        assert_eq!(cfg.editor.as_deref(), Some("vim"));
        assert_eq!(cfg.mergetool.as_deref(), Some("vimdiff"));
        assert_eq!(cfg.aliases.get("co").map(String::as_str), Some("restore"));
        assert_eq!(
            cfg.aliases.get("ll").map(String::as_str),
            Some("log -n 10 --no-graph")
        );

        let rendered = cfg.render();
        let reparsed = UserConfig::parse(rendered.as_bytes()).unwrap();
        assert_eq!(cfg, reparsed);
    }

    #[test]
    fn user_config_rejects_malformed_and_builtin_shadowing() {
        assert!(UserConfig::parse(b"\xff\xfe").is_err());
        assert!(UserConfig::parse(b"color = rainbow\n").is_err());
        assert!(UserConfig::parse(b"unknown_key = 1\n").is_err());
        assert!(UserConfig::parse(b"color = auto\ncolor = never\n").is_err());
        assert!(UserConfig::parse(b"alias.status = log\n").is_err());
        assert!(UserConfig::parse(b"alias.st = log\n").is_err());
        assert!(UserConfig::parse(b"alias.lg = status\n").is_err());
        assert!(UserConfig::parse(b"alias.-bad = log\n").is_err());
        assert!(UserConfig::parse(b"alias.bad = \"unterminated\n").is_err());
    }

    #[test]
    fn path_resolution_honors_ord_config_and_platform_defaults() {
        let p = user_config_path_with(map_env(&[("ORD_CONFIG", "/custom/ord.cfg")])).unwrap();
        assert_eq!(p, PathBuf::from("/custom/ord.cfg"));

        #[cfg(not(windows))]
        {
            let xdg =
                user_config_path_with(map_env(&[("XDG_CONFIG_HOME", "/xdg"), ("HOME", "/h")]))
                    .unwrap();
            assert_eq!(xdg, PathBuf::from("/xdg/ord/config"));

            let home = user_config_path_with(map_env(&[("HOME", "/h")])).unwrap();
            assert_eq!(home, PathBuf::from("/h/.config/ord/config"));
        }

        #[cfg(windows)]
        {
            let appdata =
                user_config_path_with(map_env(&[("APPDATA", r"C:\Users\dev\AppData\Roaming")]))
                    .unwrap();
            assert_eq!(
                appdata,
                PathBuf::from(r"C:\Users\dev\AppData\Roaming\ord\config")
            );
        }
    }

    #[test]
    fn alias_expansion_supports_quotes_global_flags_chaining_and_cycle_detection() {
        let mut cfg = UserConfig::default();
        cfg.aliases.insert("co".to_owned(), "restore".to_owned());
        cfg.aliases
            .insert("ll".to_owned(), "log -n 5 --grep \"fix bug\"".to_owned());
        cfg.aliases.insert("c1".to_owned(), "c2 --ops".to_owned());
        cfg.aliases.insert("c2".to_owned(), "log".to_owned());
        cfg.aliases.insert("loop_a".to_owned(), "loop_b".to_owned());
        cfg.aliases.insert("loop_b".to_owned(), "loop_a".to_owned());

        let expanded = expand_aliases_with(
            vec![
                "ord".into(),
                "-C".into(),
                "/repo".into(),
                "co".into(),
                "a.txt".into(),
            ],
            &cfg,
        )
        .unwrap();
        assert_eq!(
            expanded,
            vec![
                OsString::from("ord"),
                OsString::from("-C"),
                OsString::from("/repo"),
                OsString::from("restore"),
                OsString::from("a.txt"),
            ]
        );

        let quoted = expand_aliases_with(vec!["ord".into(), "ll".into()], &cfg).unwrap();
        assert_eq!(
            quoted,
            vec![
                OsString::from("ord"),
                OsString::from("log"),
                OsString::from("-n"),
                OsString::from("5"),
                OsString::from("--grep"),
                OsString::from("fix bug"),
            ]
        );

        let chained = expand_aliases_with(vec!["ord".into(), "c1".into()], &cfg).unwrap();
        assert_eq!(
            chained,
            vec![
                OsString::from("ord"),
                OsString::from("log"),
                OsString::from("--ops"),
            ]
        );

        let err = expand_aliases_with(vec!["ord".into(), "loop_a".into()], &cfg).unwrap_err();
        assert!(
            err.to_string().contains("cyclic alias expansion"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn preference_precedence_and_json_or_non_tty_suppression() {
        let cfg = UserConfig {
            color: Some(ColorChoice::Always),
            pager: Some("less -FRX".to_owned()),
            editor: Some("nano".to_owned()),
            mergetool: Some("vimdiff".to_owned()),
            aliases: BTreeMap::new(),
        };

        // Color: disabled on --json or NO_COLOR, enabled on always otherwise.
        assert!(should_use_color_with(false, false, &cfg, map_env(&[])));
        assert!(!should_use_color_with(true, true, &cfg, map_env(&[])));
        assert!(!should_use_color_with(
            false,
            true,
            &cfg,
            map_env(&[("NO_COLOR", "1")])
        ));

        let auto_cfg = UserConfig {
            color: Some(ColorChoice::Auto),
            ..Default::default()
        };
        assert!(should_use_color_with(false, true, &auto_cfg, map_env(&[])));
        assert!(!should_use_color_with(
            false,
            false,
            &auto_cfg,
            map_env(&[])
        ));
        assert!(!should_use_color_with(
            false,
            true,
            &auto_cfg,
            map_env(&[("TERM", "dumb")])
        ));

        // Pager: disabled on --json or non-TTY; PAGER overrides user config.
        assert_eq!(
            resolve_pager_with(false, true, &cfg, map_env(&[])).as_deref(),
            Some("less -FRX")
        );
        assert_eq!(
            resolve_pager_with(false, true, &cfg, map_env(&[("PAGER", "more")])).as_deref(),
            Some("more")
        );
        assert_eq!(
            resolve_pager_with(false, true, &cfg, map_env(&[("PAGER", "")])),
            None
        );
        assert_eq!(resolve_pager_with(false, false, &cfg, map_env(&[])), None);
        assert_eq!(resolve_pager_with(true, true, &cfg, map_env(&[])), None);

        // Editor: VISUAL > EDITOR > user config.
        assert_eq!(
            resolve_editor_with(&cfg, map_env(&[])).as_deref(),
            Some("nano")
        );
        assert_eq!(
            resolve_editor_with(&cfg, map_env(&[("EDITOR", "vi")])).as_deref(),
            Some("vi")
        );
        assert_eq!(
            resolve_editor_with(
                &cfg,
                map_env(&[("EDITOR", "vi"), ("VISUAL", "code --wait")])
            )
            .as_deref(),
            Some("code --wait")
        );

        // Mergetool: ORD_MERGETOOL > user config.
        assert_eq!(
            resolve_mergetool_with(&cfg, map_env(&[])).as_deref(),
            Some("vimdiff")
        );
        assert_eq!(
            resolve_mergetool_with(&cfg, map_env(&[("ORD_MERGETOOL", "meld")])).as_deref(),
            Some("meld")
        );
    }
}

//! Declarative `[commands.<id>]` TOML configuration and safe template expansion for `ord-tui`.
//!
//! Template variables (`{{revision}}`, `{{change_id}}`, `{{file}}`, `{{path}}`,
//! `{{agent_run}}`, `{{run_id}}`, `{{workspace}}`, `{{prompt}}`, `{{input}}`,
//! `{{repo}}`) are expanded directly into individual structured `argv` elements
//! without invoking a shell, preventing shell injection from untrusted repository
//! metadata or filenames.

use std::collections::BTreeMap;

use crate::app::Tab;
use crate::keymap::KeyBinding;
use crate::toml_parse::{TomlDocument, TomlValue};

/// Supported template variable names in custom command argv templates.
pub const SUPPORTED_TEMPLATE_VARS: &[&str] = &[
    "revision",
    "change_id",
    "file",
    "path",
    "agent_run",
    "run_id",
    "workspace",
    "prompt",
    "input",
    "repo",
];

/// How a custom command's output is presented in `ord-tui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommandOutputMode {
    /// Suspend raw mode and alternate screen, run interactively in the foreground terminal.
    #[default]
    Terminal,
    /// Capture stdout/stderr and summarize in the footer banner.
    Banner,
    /// Capture stdout/stderr and display in a scrollable modal overlay.
    Modal,
}

impl CommandOutputMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "terminal" | "interactive" => Ok(Self::Terminal),
            "banner" | "status" => Ok(Self::Banner),
            "modal" | "popup" | "viewer" => Ok(Self::Modal),
            other => Err(format!(
                "invalid output mode `{other}` (expected `terminal`, `banner`, or `modal`)"
            )),
        }
    }
}

/// User-defined declarative command parsed from `[commands.<id>]` in TOML config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomCommand {
    pub id: String,
    pub title: String,
    /// Structured argv template (`argv[0]` is the executable, `argv[1..]` are arguments).
    pub argv: Vec<String>,
    /// Optional tab scope; empty means available on all tabs.
    pub tabs: Vec<Tab>,
    /// Optional interactive text prompt shown before running; binds `{{prompt}}` / `{{input}}`.
    pub prompt: Option<String>,
    /// Output presentation mode (`terminal`, `banner`, or `modal`).
    pub output: CommandOutputMode,
    /// Optional normal-mode keybinding for this custom command.
    pub key: Option<KeyBinding>,
}

impl CustomCommand {
    /// Returns `true` if this command is applicable on `tab`.
    pub fn applies_to_tab(&self, tab: Tab) -> bool {
        self.tabs.is_empty() || self.tabs.contains(&tab)
    }

    /// Formats the human-readable tab scope label for display in the command palette.
    pub fn scope_label(&self) -> String {
        if self.tabs.is_empty() {
            return "Global".to_owned();
        }
        self.tabs
            .iter()
            .map(|t| tab_short_name(*t))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Formats the optional keybinding for display in the command palette.
    pub fn key_label(&self) -> String {
        self.key
            .map(|k| k.to_string())
            .unwrap_or_else(|| "custom".to_owned())
    }
}

/// Contextual values available for template variable expansion when running a custom command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandContext {
    pub revision: Option<String>,
    pub change_id: Option<String>,
    pub file: Option<String>,
    pub agent_run: Option<String>,
    pub workspace: Option<String>,
    pub prompt: Option<String>,
    pub repo: String,
}

impl CommandContext {
    fn resolve(&self, var: &str) -> Result<&str, String> {
        match var {
            "revision" => self
                .revision
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "no active revision available for `{{revision}}`".to_owned()),
            "change_id" => self
                .change_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "no active change ID available for `{{change_id}}`".to_owned()),
            "file" | "path" => self
                .file
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("no active file selected for `{{{{{var}}}}}`")),
            "agent_run" | "run_id" => self
                .agent_run
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("no active agent run selected for `{{{{{var}}}}}`")),
            "workspace" => self
                .workspace
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "no active workspace selected for `{{workspace}}`".to_owned()),
            "prompt" | "input" => self
                .prompt
                .as_deref()
                .ok_or_else(|| format!("no prompt input provided for `{{{{{var}}}}}`")),
            "repo" => Ok(self.repo.as_str()),
            other => Err(format!("unknown template variable `{{{{{other}}}}}`")),
        }
    }
}

/// Parses a tab name (case-insensitive) into a [`Tab`].
pub fn parse_tab_name(raw: &str) -> Result<Tab, String> {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "status" => Ok(Tab::Status),
        "log" => Ok(Tab::Log),
        "diff" => Ok(Tab::Diff),
        "blame" => Ok(Tab::Blame),
        "evolog" => Ok(Tab::Evolog),
        "conflicts" | "conflict" => Ok(Tab::Conflicts),
        "agents" | "agent" => Ok(Tab::Agents),
        "proof" | "waves" | "proof_and_waves" | "proofandwaves" => Ok(Tab::ProofAndWaves),
        "prs" | "pr" | "pull_requests" | "pullrequests" => Ok(Tab::PullRequests),
        "workspaces" | "workspace" | "ws" => Ok(Tab::Workspaces),
        "oplog" | "ops" | "op_log" => Ok(Tab::Oplog),
        other => Err(format!("unknown tab scope `{other}`")),
    }
}

/// Returns a concise display name for `tab` without its numeric shortcut prefix.
pub fn tab_short_name(tab: Tab) -> &'static str {
    match tab {
        Tab::Status => "Status",
        Tab::Log => "Log",
        Tab::Diff => "Diff",
        Tab::Blame => "Blame",
        Tab::Evolog => "Evolog",
        Tab::Conflicts => "Conflicts",
        Tab::Agents => "Agents",
        Tab::ProofAndWaves => "Proof/Waves",
        Tab::PullRequests => "PRs",
        Tab::Workspaces => "Workspaces",
        Tab::Oplog => "Oplog",
    }
}

/// Parses all `[commands.<id>]` sections from `doc`, appending non-fatal warnings for any
/// malformed entries without aborting config load.
pub fn parse_custom_commands(doc: &TomlDocument, warnings: &mut Vec<String>) -> Vec<CustomCommand> {
    let mut commands = Vec::new();
    for (section, table) in &doc.tables {
        let Some(rest) = section.strip_prefix("commands.") else {
            continue;
        };
        if rest.is_empty() || rest.contains('.') {
            warnings.push(format!(
                "invalid custom command section `[{section}]` (expected `[commands.<id>]`)"
            ));
            continue;
        }
        if let Some(cmd) = parse_single_command(rest, table, warnings) {
            commands.push(cmd);
        }
    }
    commands
}

fn parse_single_command(
    id: &str,
    table: &BTreeMap<String, TomlValue>,
    warnings: &mut Vec<String>,
) -> Option<CustomCommand> {
    for key in table.keys() {
        if !matches!(
            key.as_str(),
            "title" | "command" | "tab" | "tabs" | "prompt" | "output" | "key"
        ) {
            warnings.push(format!(
                "unknown key `{key}` in `[commands.{id}]` (ignored)"
            ));
        }
    }

    let title = match table.get("title") {
        Some(TomlValue::String(s)) if !s.trim().is_empty() => s.trim().to_owned(),
        Some(_) => {
            warnings.push(format!(
                "`[commands.{id}]` `title` must be a non-empty string; skipping command"
            ));
            return None;
        }
        None => {
            warnings.push(format!(
                "`[commands.{id}]` is missing required `title`; skipping command"
            ));
            return None;
        }
    };

    let argv = match table.get("command") {
        Some(TomlValue::Array(items)) if !items.is_empty() => {
            if items[0].trim().is_empty() {
                warnings.push(format!(
                    "`[commands.{id}]` `command` executable must not be empty; skipping command"
                ));
                return None;
            }
            items.clone()
        }
        Some(TomlValue::String(raw)) => match split_command_template(raw) {
            Ok(tokens) if !tokens.is_empty() => tokens,
            Ok(_) => {
                warnings.push(format!(
                    "`[commands.{id}]` `command` must not be empty; skipping command"
                ));
                return None;
            }
            Err(err) => {
                warnings.push(format!(
                    "`[commands.{id}]` invalid `command` template: {err}; skipping command"
                ));
                return None;
            }
        },
        Some(_) => {
            warnings.push(format!(
                "`[commands.{id}]` `command` must be a non-empty string or array of strings; skipping command"
            ));
            return None;
        }
        None => {
            warnings.push(format!(
                "`[commands.{id}]` is missing required `command`; skipping command"
            ));
            return None;
        }
    };

    // Validate template placeholders statically so typos surface at startup.
    let mut bad_vars = Vec::new();
    for token in &argv {
        if let Err(err) = validate_template_str(token) {
            bad_vars.push(err);
        }
    }
    if !bad_vars.is_empty() {
        warnings.push(format!(
            "`[commands.{id}]` invalid template: {}; skipping command",
            bad_vars.join("; ")
        ));
        return None;
    }

    let mut tabs = Vec::new();
    if let Some(val) = table.get("tab") {
        match val {
            TomlValue::String(s) => match parse_tab_name(s) {
                Ok(t) => tabs.push(t),
                Err(err) => {
                    warnings.push(format!(
                        "`[commands.{id}]` invalid `tab`: {err}; skipping command"
                    ));
                    return None;
                }
            },
            _ => {
                warnings.push(format!(
                    "`[commands.{id}]` `tab` must be a string; skipping command"
                ));
                return None;
            }
        }
    }
    if let Some(val) = table.get("tabs") {
        match val {
            TomlValue::Array(arr) => {
                for raw_tab in arr {
                    match parse_tab_name(raw_tab) {
                        Ok(t) => {
                            if !tabs.contains(&t) {
                                tabs.push(t);
                            }
                        }
                        Err(err) => {
                            warnings.push(format!(
                                "`[commands.{id}]` invalid `tabs` entry: {err}; skipping command"
                            ));
                            return None;
                        }
                    }
                }
            }
            TomlValue::String(s) => match parse_tab_name(s) {
                Ok(t) => {
                    if !tabs.contains(&t) {
                        tabs.push(t);
                    }
                }
                Err(err) => {
                    warnings.push(format!(
                        "`[commands.{id}]` invalid `tabs`: {err}; skipping command"
                    ));
                    return None;
                }
            },
            TomlValue::Bool(_) => {
                warnings.push(format!(
                    "`[commands.{id}]` `tabs` must be a string or array of strings; skipping command"
                ));
                return None;
            }
        }
    }

    let prompt = match table.get("prompt") {
        None => None,
        Some(TomlValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Some(_) => {
            warnings.push(format!(
                "`[commands.{id}]` `prompt` must be a non-empty string; ignoring prompt"
            ));
            None
        }
    };

    let output = match table.get("output") {
        None => CommandOutputMode::Terminal,
        Some(TomlValue::String(s)) => match CommandOutputMode::parse(s) {
            Ok(mode) => mode,
            Err(err) => {
                warnings.push(format!("`[commands.{id}]` {err}; defaulting to `terminal`"));
                CommandOutputMode::Terminal
            }
        },
        Some(_) => {
            warnings.push(format!(
                "`[commands.{id}]` `output` must be a string; defaulting to `terminal`"
            ));
            CommandOutputMode::Terminal
        }
    };

    let key = match table.get("key") {
        None => None,
        Some(TomlValue::String(spec)) => match KeyBinding::parse(spec) {
            Ok(binding) if binding.is_emergency_exit() => {
                warnings.push(format!(
                    "`[commands.{id}]` cannot bind reserved Ctrl+c; ignoring key"
                ));
                None
            }
            Ok(binding) => Some(binding),
            Err(err) => {
                warnings.push(format!(
                    "`[commands.{id}]` invalid `key`: {err}; ignoring key"
                ));
                None
            }
        },
        Some(_) => {
            warnings.push(format!(
                "`[commands.{id}]` `key` must be a string; ignoring key"
            ));
            None
        }
    };

    Some(CustomCommand {
        id: id.to_owned(),
        title,
        argv,
        tabs,
        prompt,
        output,
        key,
    })
}

/// Splits a command string into structured argv tokens BEFORE template expansion so
/// expanded template values are never interpreted by a shell or re-split on whitespace.
pub fn split_command_template(raw: &str) -> Result<Vec<String>, String> {
    split_command_template_for_platform(raw, cfg!(windows))
}

/// Splits a command string into structured argv tokens with explicit platform path semantics.
///
/// When `windows_paths` is `true`, backslashes are preserved as literal path separators outside
/// quotes and inside double quotes unless immediately escaping a double quote (`\"`), so Windows
/// paths like `D:\a\ordinality\target\debug\ord.exe` are not mangled.
pub fn split_command_template_for_platform(
    raw: &str,
    windows_paths: bool,
) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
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
                '\\' if !windows_paths => escaped = true,
                '\\' if windows_paths && chars.peek() == Some(&'"') => {
                    let _ = chars.next();
                    current.push('"');
                }
                '"' => in_double = false,
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\\' if !windows_paths => {
                escaped = true;
                has_token = true;
            }
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }

    if escaped {
        return Err("trailing backslash in command template".to_owned());
    }
    if in_single || in_double {
        return Err("unterminated quote in command template".to_owned());
    }
    if has_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Validates all `{{var}}` placeholders in a single template token.
pub fn validate_template_str(token: &str) -> Result<(), String> {
    let mut rest = token;
    while let Some(start) = rest.find("{{") {
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err("unterminated template placeholder `{{`".to_owned());
        };
        let var = after_open[..end].trim();
        if !SUPPORTED_TEMPLATE_VARS.contains(&var) {
            return Err(format!("unknown template variable `{{{{{var}}}}}`"));
        }
        rest = &after_open[end + 2..];
    }
    Ok(())
}

/// Expands `{{var}}` placeholders inside each structured argv element without shell interpolation.
pub fn expand_argv(
    template: &[String],
    ctx: &CommandContext,
) -> Result<(String, Vec<String>), String> {
    if template.is_empty() {
        return Err("command template is empty".to_owned());
    }
    let mut expanded = Vec::with_capacity(template.len());
    for token in template {
        expanded.push(expand_token(token, ctx)?);
    }
    let program = expanded.remove(0);
    if program.trim().is_empty() {
        return Err("expanded command executable is empty".to_owned());
    }
    Ok((program, expanded))
}

fn expand_token(token: &str, ctx: &CommandContext) -> Result<String, String> {
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err("unterminated template placeholder `{{`".to_owned());
        };
        let var = after_open[..end].trim();
        let val = ctx.resolve(var)?;
        out.push_str(val);
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

//! One-command MCP client setup generator for Claude Code, Codex, Cursor, VS Code, Windsurf, and Claude Desktop.

use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::toolsets::Toolset;

/// Schema identifier for `ord-mcp` CLI JSON envelopes.
pub const MCP_CLI_SCHEMA: &str = "ordinality.mcp.v1";

/// Supported MCP client targets for `ord-mcp setup <client>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientTarget {
    ClaudeCode,
    Codex,
    Cursor,
    Vscode,
    Windsurf,
    ClaudeDesktop,
}

impl ClientTarget {
    /// Returns the canonical CLI kebab-case slug.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Vscode => "vscode",
            Self::Windsurf => "windsurf",
            Self::ClaudeDesktop => "claude-desktop",
        }
    }

    /// Returns the default configuration scope for this client.
    pub fn default_scope(self) -> ConfigScope {
        match self {
            Self::ClaudeCode | Self::Cursor | Self::Vscode => ConfigScope::Project,
            Self::Codex | Self::Windsurf | Self::ClaudeDesktop => ConfigScope::User,
        }
    }

    /// Returns `true` if the client supports `--scope project`.
    pub fn supports_project_scope(self) -> bool {
        matches!(
            self,
            Self::ClaudeCode | Self::Codex | Self::Cursor | Self::Vscode
        )
    }

    /// Returns the configuration file format (`"json"` or `"toml"`).
    pub fn format_name(self) -> &'static str {
        match self {
            Self::Codex => "toml",
            _ => "json",
        }
    }
}

impl fmt::Display for ClientTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target configuration scope for `ord-mcp setup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigScope {
    Project,
    User,
}

impl ConfigScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::User => "user",
        }
    }
}

impl fmt::Display for ConfigScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CLI arguments for `ord-mcp setup`.
#[derive(Debug, Clone, Args)]
pub struct SetupArgs {
    /// MCP client to configure.
    #[arg(value_enum)]
    pub client: ClientTarget,
    /// Configuration scope (`project` or `user`; defaults per client).
    #[arg(long = "scope", value_enum)]
    pub scope: Option<ConfigScope>,
    /// Preview the config diff without writing to disk.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Print the generated configuration snippet to stdout without writing to disk.
    #[arg(long = "print")]
    pub print: bool,
    /// Emit structured JSON output (`ordinality.mcp.v1`).
    #[arg(long = "json")]
    pub json: bool,
    /// MCP server entry name in client configuration.
    #[arg(long = "server-name", default_value = "ordinality")]
    pub server_name: String,
    /// Optional explicit `--repo` flag to embed in the client config (omit for MCP roots discovery).
    #[arg(short = 'C', long = "repo")]
    pub repo: Option<PathBuf>,
    /// Optional `--ord-bin` path to embed in the client config.
    #[arg(long = "ord-bin")]
    pub ord_bin: Option<PathBuf>,
    /// Optional `--lock-timeout` duration to embed in the client config.
    #[arg(long = "lock-timeout")]
    pub lock_timeout: Option<String>,
    /// Optional `ord-mcp` command path to embed in the client config (defaults to `ord-mcp`).
    #[arg(long = "command", default_value = "ord-mcp")]
    pub command: String,
    /// Embed `--read-only` in the client config.
    #[arg(long = "read-only")]
    pub read_only: bool,
    /// Embed `--local-only` in the client config.
    #[arg(long = "local-only")]
    pub local_only: bool,
    /// Embed `--toolset` profile(s) in the client config.
    #[arg(long = "toolset", value_enum, value_delimiter = ',')]
    pub toolsets: Vec<Toolset>,
    /// Override the target configuration file path.
    #[arg(long = "config-path")]
    pub config_path: Option<PathBuf>,
}

/// Structured result of planning or applying an `ord-mcp setup` operation.
#[derive(Debug, Clone, Serialize)]
pub struct SetupPlan {
    pub client: ClientTarget,
    pub scope: ConfigScope,
    pub server_name: String,
    pub config_path: String,
    pub format: &'static str,
    pub dry_run: bool,
    pub print_only: bool,
    pub wrote: bool,
    pub changed: bool,
    pub snippet: String,
    pub diff: String,
    pub after: String,
}

#[derive(Serialize)]
struct SetupEnvelope<'a> {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    data: &'a SetupPlan,
}

/// Executes `ord-mcp setup`, returning formatted stdout output or an error message.
pub fn run_setup(args: &SetupArgs) -> Result<String, String> {
    let mut plan = build_setup_plan(args)?;
    let should_write = !args.dry_run && !args.print;

    if should_write && plan.changed {
        let path = Path::new(&plan.config_path);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "failed to create parent directory `{}`: {err}",
                    parent.display()
                )
            })?;
        }
        fs::write(path, &plan.after)
            .map_err(|err| format!("failed to write `{}`: {err}", path.display()))?;
        plan.wrote = true;
    }

    if args.json {
        let envelope = SetupEnvelope {
            schema: MCP_CLI_SCHEMA,
            command: "setup",
            ok: true,
            data: &plan,
        };
        return serde_json::to_string(&envelope)
            .map_err(|err| format!("failed to serialize setup JSON envelope: {err}"));
    }

    if args.print {
        return Ok(plan.snippet);
    }

    if args.dry_run {
        let mut out = format!(
            "Dry run for {} ({} scope): {}\n",
            plan.client, plan.scope, plan.config_path
        );
        if plan.changed {
            out.push_str(&plan.diff);
        } else {
            out.push_str("No changes needed; configuration is already up to date.\n");
        }
        return Ok(out);
    }

    if plan.wrote {
        Ok(format!(
            "Configured {} ({} scope) in {}\n",
            plan.client, plan.scope, plan.config_path
        ))
    } else {
        Ok(format!(
            "{} ({} scope) is already configured in {}\n",
            plan.client, plan.scope, plan.config_path
        ))
    }
}

/// Computes the merged configuration and diff without touching the filesystem.
pub fn build_setup_plan(args: &SetupArgs) -> Result<SetupPlan, String> {
    if args.server_name.trim().is_empty()
        || !args
            .server_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!(
            "invalid `--server-name` `{}`: use ASCII letters, digits, `-`, or `_`",
            args.server_name
        ));
    }

    let scope = args.scope.unwrap_or_else(|| args.client.default_scope());
    if scope == ConfigScope::Project && !args.client.supports_project_scope() {
        return Err(format!(
            "`{}` only supports `--scope user` configuration",
            args.client
        ));
    }

    let config_path = match &args.config_path {
        Some(path) => path.clone(),
        None => resolve_config_path(args.client, scope)?,
    };

    let server_args = build_server_args(args);
    let before = match fs::read_to_string(&config_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => {
            return Err(format!(
                "failed to read existing config `{}`: {err}",
                config_path.display()
            ));
        }
    };

    let (snippet, after) = match args.client {
        ClientTarget::Codex => {
            let snippet = render_codex_snippet(&args.server_name, &args.command, &server_args);
            let after = merge_codex_toml(&before, &args.server_name, &snippet);
            (snippet, after)
        }
        ClientTarget::Vscode => {
            let entry = json!({
                "type": "stdio",
                "command": args.command,
                "args": server_args,
            });
            let snippet_obj = json!({
                "servers": {
                    &args.server_name: entry,
                }
            });
            let snippet = format_json_pretty(&snippet_obj)?;
            let after = merge_json_config(&before, "servers", &args.server_name, entry)?;
            (snippet, after)
        }
        ClientTarget::ClaudeCode
        | ClientTarget::Cursor
        | ClientTarget::Windsurf
        | ClientTarget::ClaudeDesktop => {
            let entry = json!({
                "command": args.command,
                "args": server_args,
            });
            let snippet_obj = json!({
                "mcpServers": {
                    &args.server_name: entry,
                }
            });
            let snippet = format_json_pretty(&snippet_obj)?;
            let after = merge_json_config(&before, "mcpServers", &args.server_name, entry)?;
            (snippet, after)
        }
    };

    let changed = before != after;
    let config_path_str = config_path.display().to_string();
    let diff = build_unified_diff(&config_path_str, &before, &after);

    Ok(SetupPlan {
        client: args.client,
        scope,
        server_name: args.server_name.clone(),
        config_path: config_path_str,
        format: args.client.format_name(),
        dry_run: args.dry_run,
        print_only: args.print,
        wrote: false,
        changed,
        snippet,
        diff,
        after,
    })
}

fn build_server_args(args: &SetupArgs) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(repo) = &args.repo {
        out.push("--repo".to_owned());
        out.push(repo.display().to_string());
    }
    if let Some(ord_bin) = &args.ord_bin {
        out.push("--ord-bin".to_owned());
        out.push(ord_bin.display().to_string());
    }
    if let Some(timeout) = &args.lock_timeout {
        out.push("--lock-timeout".to_owned());
        out.push(timeout.clone());
    }
    if args.read_only {
        out.push("--read-only".to_owned());
    }
    if args.local_only {
        out.push("--local-only".to_owned());
    }
    if !args.toolsets.is_empty() {
        let joined: Vec<&str> = args.toolsets.iter().map(|t| toolset_slug(*t)).collect();
        out.push("--toolset".to_owned());
        out.push(joined.join(","));
    }
    out
}

fn toolset_slug(t: Toolset) -> &'static str {
    match t {
        Toolset::Core => "core",
        Toolset::Inspect => "inspect",
        Toolset::Mutate => "mutate",
        Toolset::Agent => "agent",
        Toolset::Pr => "pr",
        Toolset::Full => "full",
    }
}

fn home_dir() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            "could not determine user home directory (`HOME` / `USERPROFILE` unset)".to_owned()
        })
}

/// Resolves the default configuration file path for `(client, scope)`.
pub fn resolve_config_path(client: ClientTarget, scope: ConfigScope) -> Result<PathBuf, String> {
    let cwd =
        env::current_dir().map_err(|err| format!("failed to read current directory: {err}"))?;
    match (client, scope) {
        (ClientTarget::ClaudeCode, ConfigScope::Project) => Ok(cwd.join(".mcp.json")),
        (ClientTarget::ClaudeCode, ConfigScope::User) => Ok(home_dir()?.join(".claude.json")),
        (ClientTarget::Codex, ConfigScope::Project) => Ok(cwd.join(".codex").join("config.toml")),
        (ClientTarget::Codex, ConfigScope::User) => {
            Ok(home_dir()?.join(".codex").join("config.toml"))
        }
        (ClientTarget::Cursor, ConfigScope::Project) => Ok(cwd.join(".cursor").join("mcp.json")),
        (ClientTarget::Cursor, ConfigScope::User) => {
            Ok(home_dir()?.join(".cursor").join("mcp.json"))
        }
        (ClientTarget::Vscode, ConfigScope::Project) => Ok(cwd.join(".vscode").join("mcp.json")),
        (ClientTarget::Vscode, ConfigScope::User) => {
            if cfg!(target_os = "macos") {
                Ok(home_dir()?
                    .join("Library")
                    .join("Application Support")
                    .join("Code")
                    .join("User")
                    .join("mcp.json"))
            } else if cfg!(windows) {
                let appdata = env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        home_dir()
                            .unwrap_or_default()
                            .join("AppData")
                            .join("Roaming")
                    });
                Ok(appdata.join("Code").join("User").join("mcp.json"))
            } else {
                let config_home = env::var_os("XDG_CONFIG_HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home_dir().unwrap_or_default().join(".config"));
                Ok(config_home.join("Code").join("User").join("mcp.json"))
            }
        }
        (ClientTarget::Windsurf, ConfigScope::User) => Ok(home_dir()?
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json")),
        (ClientTarget::ClaudeDesktop, ConfigScope::User) => {
            if cfg!(target_os = "macos") {
                Ok(home_dir()?
                    .join("Library")
                    .join("Application Support")
                    .join("Claude")
                    .join("claude_desktop_config.json"))
            } else if cfg!(windows) {
                let appdata = env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        home_dir()
                            .unwrap_or_default()
                            .join("AppData")
                            .join("Roaming")
                    });
                Ok(appdata.join("Claude").join("claude_desktop_config.json"))
            } else {
                let config_home = env::var_os("XDG_CONFIG_HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home_dir().unwrap_or_default().join(".config"));
                Ok(config_home
                    .join("Claude")
                    .join("claude_desktop_config.json"))
            }
        }
        (ClientTarget::Windsurf | ClientTarget::ClaudeDesktop, ConfigScope::Project) => Err(
            format!("`{client}` only supports `--scope user` configuration"),
        ),
    }
}

fn format_json_pretty(value: &Value) -> Result<String, String> {
    let mut rendered = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed to format JSON config: {err}"))?;
    rendered.push('\n');
    Ok(rendered)
}

fn merge_json_config(
    existing: &str,
    root_key: &str,
    server_name: &str,
    entry: Value,
) -> Result<String, String> {
    let mut root_obj = if existing.trim().is_empty() {
        Map::new()
    } else {
        match serde_json::from_str::<Value>(existing)
            .map_err(|err| format!("existing config is not valid JSON: {err}"))?
        {
            Value::Object(map) => map,
            _ => {
                return Err("existing JSON config root must be a JSON object".to_owned());
            }
        }
    };

    let servers_entry = root_obj
        .entry(root_key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(servers_map) = servers_entry.as_object_mut() else {
        return Err(format!(
            "existing JSON config field `{root_key}` is not an object"
        ));
    };
    servers_map.insert(server_name.to_owned(), entry);

    format_json_pretty(&Value::Object(root_obj))
}

fn escape_toml_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_codex_snippet(server_name: &str, command: &str, args: &[String]) -> String {
    let escaped_args: Vec<String> = args
        .iter()
        .map(|arg| escape_toml_basic_string(arg))
        .collect();
    format!(
        "[mcp_servers.{server_name}]\ncommand = {}\nargs = [{}]\n",
        escape_toml_basic_string(command),
        escaped_args.join(", ")
    )
}

fn merge_codex_toml(existing: &str, server_name: &str, snippet: &str) -> String {
    if existing.trim().is_empty() {
        return snippet.to_owned();
    }
    let target_header = format!("[mcp_servers.{server_name}]");
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_target = false;
    let mut replaced = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_target {
                in_target = false;
            }
            if trimmed == target_header {
                in_target = true;
                if !replaced {
                    for s_line in snippet.lines() {
                        out_lines.push(s_line.to_owned());
                    }
                    replaced = true;
                }
                continue;
            }
        }
        if !in_target {
            out_lines.push(line.to_owned());
        }
    }

    if !replaced {
        if let Some(last) = out_lines.last()
            && !last.trim().is_empty()
        {
            out_lines.push(String::new());
        }
        for s_line in snippet.lines() {
            out_lines.push(s_line.to_owned());
        }
    }

    let mut rendered = out_lines.join("\n");
    rendered.push('\n');
    rendered
}

/// Builds a readable unified diff between `before` and `after`.
pub fn build_unified_diff(path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let old_lines: Vec<&str> = if before.is_empty() {
        Vec::new()
    } else {
        before.lines().collect()
    };
    let new_lines: Vec<&str> = if after.is_empty() {
        Vec::new()
    } else {
        after.lines().collect()
    };

    // Trim matching prefix and suffix so hunks stay concise.
    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < (old_lines.len() - prefix)
        && suffix < (new_lines.len() - prefix)
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let ctx_start = prefix.saturating_sub(3);
    let old_end = old_lines.len() - suffix;
    let new_end = new_lines.len() - suffix;
    let ctx_end_old = (old_end + 3).min(old_lines.len());
    let ctx_end_new = (new_end + 3).min(new_lines.len());

    let old_count = ctx_end_old - ctx_start;
    let new_count = ctx_end_new - ctx_start;
    let old_start_num = if old_count == 0 { 0 } else { ctx_start + 1 };
    let new_start_num = if new_count == 0 { 0 } else { ctx_start + 1 };

    let mut diff = format!(
        "--- a/{path}\n+++ b/{path}\n@@ -{old_start_num},{old_count} +{new_start_num},{new_count} @@\n"
    );
    for line in &old_lines[ctx_start..prefix] {
        diff.push(' ');
        diff.push_str(line);
        diff.push('\n');
    }
    for line in &old_lines[prefix..old_end] {
        diff.push('-');
        diff.push_str(line);
        diff.push('\n');
    }
    for line in &new_lines[prefix..new_end] {
        diff.push('+');
        diff.push_str(line);
        diff.push('\n');
    }
    for line in &old_lines[old_end..ctx_end_old] {
        diff.push(' ');
        diff.push_str(line);
        diff.push('\n');
    }
    diff
}

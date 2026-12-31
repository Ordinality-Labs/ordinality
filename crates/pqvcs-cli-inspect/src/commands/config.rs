//! `ord config`: inspect and safely update `.ord/config` and layered user /
//! repository preferences.
//!
//! Repository storage configuration in `.ord/config` remains strict: only the
//! initialization and hook keys are accepted and only `max_new_file_size`,
//! `git_provenance_trailers`, `mergetool`, `pre_save_hook`,
//! `allow_tracked_pre_save_hook`, and `git_pre_commit_hook` are mutable. User
//! preferences (`core.editor`, `user.name`, `user.email`, `merge.tool`,
//! `merge.tool_cmd`, `log.default_revset`, `log.template`, `agent.default_name`,
//! `agent.default_hours`, `agent.default_scope`, `agent.deny_paths`,
//! `agent.profile.<name>.<name|hours|scope|deny_paths>`,
//! `alias.<name>`, `revset-alias.<name>`) live in separate user-global and
//! repository-local preference files written atomically.

use clap::{Args, Subcommand};

use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink};
use crate::prefs::{
    global_preferences_path, local_preferences_path, read_local_preferences_if_exists,
    read_preferences_if_exists, write_preferences, PrefKey, PrefScope, Preferences, ScopeCondition,
};
use crate::repo::{
    bad, parse_bool_setting, parse_hook_command, parse_size, Config, LockMode,
    DEFAULT_AUTO_PACK_LOOSE_BYTES, DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_MAX_NEW_FILE_SIZE,
};
use crate::term::Style;

mod prefs_cache;
mod storage;
mod validate;
use prefs_cache::{load_global_preferences, load_local_preferences};
pub use storage::storage_key_catalog;
use storage::{write_storage_entry, write_storage_fields, ConfigKey, ALL_STORAGE_KEYS};
use validate::validate_pref_value;

/// Subcommands of `ord config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// List configuration keys and values.
    List(ConfigListArgs),
    /// Read one configuration or preference key.
    Get(ConfigGetArgs),
    /// Update a mutable configuration or preference key.
    Set(ConfigSetArgs),
    /// Reset a mutable configuration key or remove a preference key.
    Unset(ConfigUnsetArgs),
    /// Print the path to the configuration or preferences file.
    Path(ConfigPathArgs),
}

/// Scope selection shared across `ord config` subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigScope {
    Auto,
    Global,
    Local,
    Conditional(ScopeCondition),
}

impl ConfigScope {
    fn from_flags(
        global: bool,
        local: bool,
        when_path: Option<&str>,
        when_remote: Option<&str>,
    ) -> Result<Self, CliError> {
        if let Some(prefix) = when_path {
            return Ok(Self::Conditional(ScopeCondition::path(prefix)?));
        }
        if let Some(pattern) = when_remote {
            return Ok(Self::Conditional(ScopeCondition::remote(pattern)?));
        }
        if global {
            Ok(Self::Global)
        } else if local {
            Ok(Self::Local)
        } else {
            Ok(Self::Auto)
        }
    }

    fn is_global_file(&self) -> bool {
        matches!(self, Self::Global | Self::Conditional(_))
    }
}

/// Arguments of `ord config list`.
#[derive(Debug, Args)]
pub struct ConfigListArgs {
    /// Operate on user-global preferences (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Operate on repository-local configuration and preferences.
    #[arg(long, conflicts_with_all = ["global", "when_path", "when_remote"])]
    pub local: bool,
    /// Operate on a `[when.path "<PREFIX>"]` conditional block in user-global preferences.
    #[arg(long = "when-path", value_name = "PREFIX", conflicts_with_all = ["local", "when_remote"])]
    pub when_path: Option<String>,
    /// Operate on a `[when.remote "<PATTERN>"]` conditional block in user-global preferences.
    #[arg(long = "when-remote", value_name = "PATTERN", conflicts_with_all = ["local", "when_path"])]
    pub when_remote: Option<String>,
}

/// Arguments of `ord config get`.
#[derive(Debug, Args)]
pub struct ConfigGetArgs {
    /// Configuration or preference key to read.
    pub key: String,
    /// Operate on user-global preferences (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Operate on repository-local configuration and preferences.
    #[arg(long, conflicts_with_all = ["global", "when_path", "when_remote"])]
    pub local: bool,
    /// Operate on a `[when.path "<PREFIX>"]` conditional block in user-global preferences.
    #[arg(long = "when-path", value_name = "PREFIX", conflicts_with_all = ["local", "when_remote"])]
    pub when_path: Option<String>,
    /// Operate on a `[when.remote "<PATTERN>"]` conditional block in user-global preferences.
    #[arg(long = "when-remote", value_name = "PATTERN", conflicts_with_all = ["local", "when_path"])]
    pub when_remote: Option<String>,
}

/// Arguments of `ord config set`.
#[derive(Debug, Args)]
pub struct ConfigSetArgs {
    /// Configuration or preference key to update.
    pub key: String,
    /// New value for the key.
    #[arg(allow_hyphen_values = true)]
    pub value: String,
    /// Write to user-global preferences (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Write to repository-local configuration or preferences.
    #[arg(long, conflicts_with_all = ["global", "when_path", "when_remote"])]
    pub local: bool,
    /// Write to a `[when.path "<PREFIX>"]` conditional block in user-global preferences.
    #[arg(long = "when-path", value_name = "PREFIX", conflicts_with_all = ["local", "when_remote"])]
    pub when_path: Option<String>,
    /// Write to a `[when.remote "<PATTERN>"]` conditional block in user-global preferences.
    #[arg(long = "when-remote", value_name = "PATTERN", conflicts_with_all = ["local", "when_path"])]
    pub when_remote: Option<String>,
}

/// Arguments of `ord config unset`.
#[derive(Debug, Args)]
pub struct ConfigUnsetArgs {
    /// Configuration key to reset or preference key to remove.
    pub key: String,
    /// Remove from user-global preferences (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Remove from repository-local configuration or preferences.
    #[arg(long, conflicts_with_all = ["global", "when_path", "when_remote"])]
    pub local: bool,
    /// Remove from a `[when.path "<PREFIX>"]` conditional block in user-global preferences.
    #[arg(long = "when-path", value_name = "PREFIX", conflicts_with_all = ["local", "when_remote"])]
    pub when_path: Option<String>,
    /// Remove from a `[when.remote "<PATTERN>"]` conditional block in user-global preferences.
    #[arg(long = "when-remote", value_name = "PATTERN", conflicts_with_all = ["local", "when_path"])]
    pub when_remote: Option<String>,
}

/// Arguments of `ord config path`.
#[derive(Debug, Args)]
pub struct ConfigPathArgs {
    /// Print the user-global preferences file path (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Print the repository-local preferences file path.
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
}

/// Dispatches `ord config`.
pub fn config(command: &ConfigCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        ConfigCommand::List(args) => list(args, ctx),
        ConfigCommand::Get(args) => get(args, ctx),
        ConfigCommand::Set(args) => set(args, ctx),
        ConfigCommand::Unset(args) => unset(args, ctx),
        ConfigCommand::Path(args) => path(args, ctx),
    }
}

fn write_scope_fields<S: JsonSink>(obj: &mut JsonObject<'_, S>, scope: &PrefScope) {
    obj.field_str("scope", scope.as_str());
    if let Some(cond) = scope.condition() {
        match cond {
            ScopeCondition::Path(prefix) => obj.field_str("when_path", prefix),
            ScopeCondition::Remote(pattern) => obj.field_str("when_remote", pattern),
        }
    }
}

fn write_text_entry<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    key: &str,
    value: &str,
    mutable: bool,
    scope: &PrefScope,
) {
    obj.field_str("key", key);
    obj.field_str("value", value);
    obj.field_bool("mutable", mutable);
    write_scope_fields(obj, scope);
}

fn append_config_entry(
    out: &mut String,
    key: &str,
    value: &str,
    scope: Option<&PrefScope>,
    style: Style,
) {
    if !style.is_enabled() {
        out.push_str(key);
        out.push_str(" = ");
        out.push_str(value);
        if let Some(src_scope) = scope
            && src_scope.condition().is_some()
        {
            out.push_str(" [");
            out.push_str(&src_scope.label());
            out.push(']');
        }
        out.push('\n');
        return;
    }
    let escaped_key = escape(key.as_bytes());
    let escaped_value = escape(value.as_bytes());
    out.push_str(&style.header(&escaped_key));
    out.push(' ');
    out.push_str(&style.dim("="));
    out.push(' ');
    out.push_str(&escaped_value);
    if let Some(src_scope) = scope {
        out.push(' ');
        out.push_str(&style.dim(&format!("[{}]", src_scope.label())));
    }
    out.push('\n');
}

fn append_rendered_storage_entries(
    out: &mut String,
    cfg: &Config,
    scope: Option<&PrefScope>,
    style: Style,
) {
    let rendered = cfg.render();
    if !style.is_enabled() {
        out.push_str(&rendered);
        return;
    }
    for line in rendered.lines() {
        if let Some((key, value)) = line.split_once(" = ") {
            append_config_entry(out, key, value, scope, style);
        } else {
            out.push_str(&escape(line.as_bytes()));
            out.push('\n');
        }
    }
}

fn list(args: &ConfigListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(
        args.global,
        args.local,
        args.when_path.as_deref(),
        args.when_remote.as_deref(),
    )?;
    let style = ctx.presentation().style();
    match scope {
        ConfigScope::Global => {
            let prefs = load_global_preferences(ctx)?;
            if ctx.is_json() {
                json::print_success_stream(ctx, "config list", |w| {
                    w.object(|obj| {
                        obj.field_array("entries", |arr| {
                            for (k, v) in prefs.iter() {
                                arr.object(|entry| {
                                    write_text_entry(
                                        entry,
                                        &k.as_key_string(),
                                        v,
                                        true,
                                        &PrefScope::Global,
                                    );
                                });
                            }
                            for block in prefs.conditionals() {
                                let cond_scope = PrefScope::Conditional(block.condition().clone());
                                for (k, v) in block.iter() {
                                    arr.object(|entry| {
                                        write_text_entry(
                                            entry,
                                            &k.as_key_string(),
                                            v,
                                            true,
                                            &cond_scope,
                                        );
                                    });
                                }
                            }
                        });
                        obj.field_str("scope", PrefScope::Global.as_str());
                    });
                })
            } else {
                let mut out = String::new();
                for (k, v) in prefs.iter() {
                    append_config_entry(&mut out, &k.as_key_string(), v, None, style);
                }
                for block in prefs.conditionals() {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    let header = block.condition().render_header();
                    if style.is_enabled() {
                        out.push_str(&style.dim(&escape(header.as_bytes())));
                    } else {
                        out.push_str(&header);
                    }
                    out.push('\n');
                    for (k, v) in block.iter() {
                        append_config_entry(&mut out, &k.as_key_string(), v, None, style);
                    }
                }
                ctx.print_paged(&out)
            }
        }
        ConfigScope::Conditional(cond) => {
            let prefs = load_global_preferences(ctx)?;
            let cond_scope = PrefScope::Conditional(cond.clone());
            let entries = prefs.conditional_entries(&cond);
            if ctx.is_json() {
                json::print_success_stream(ctx, "config list", |w| {
                    w.object(|obj| {
                        obj.field_array("entries", |arr| {
                            for (k, v) in &entries {
                                arr.object(|entry| {
                                    write_text_entry(
                                        entry,
                                        &k.as_key_string(),
                                        v,
                                        true,
                                        &cond_scope,
                                    );
                                });
                            }
                        });
                        write_scope_fields(obj, &cond_scope);
                    });
                })
            } else {
                let mut out = String::new();
                for (k, v) in entries {
                    append_config_entry(&mut out, &k.as_key_string(), v, None, style);
                }
                ctx.print_paged(&out)
            }
        }
        ConfigScope::Local => {
            let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
            let cfg = repo.config();
            let local_prefs = load_local_preferences(ctx, repo.dir())?;
            if ctx.is_json() {
                json::print_success_stream(ctx, "config list", |w| {
                    w.object(|obj| {
                        write_storage_fields(obj, cfg);
                        obj.field_array("entries", |arr| {
                            for key in ALL_STORAGE_KEYS {
                                arr.object(|entry| write_storage_entry(entry, key, cfg));
                            }
                            for (key, value) in local_prefs.iter() {
                                arr.object(|entry| {
                                    write_text_entry(
                                        entry,
                                        &key.as_key_string(),
                                        value,
                                        true,
                                        &PrefScope::Local,
                                    );
                                });
                            }
                        });
                        obj.field_str("scope", PrefScope::Local.as_str());
                    });
                })
            } else {
                let mut out = String::new();
                append_rendered_storage_entries(&mut out, cfg, None, style);
                for (key, value) in local_prefs.iter() {
                    append_config_entry(&mut out, &key.as_key_string(), value, None, style);
                }
                ctx.print_paged(&out)
            }
        }
        ConfigScope::Auto => {
            let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
            let cfg = repo.config();
            let layered = ctx.layered_preferences(Some(repo.dir()))?;
            let pref_entries = layered.effective_entries();
            if ctx.is_json() {
                json::print_success_stream(ctx, "config list", |w| {
                    w.object(|obj| {
                        write_storage_fields(obj, cfg);
                        obj.field_array("entries", |arr| {
                            for key in ALL_STORAGE_KEYS {
                                arr.object(|entry| write_storage_entry(entry, key, cfg));
                            }
                            for (key, value, src_scope) in &pref_entries {
                                arr.object(|entry| {
                                    write_text_entry(entry, key, value, true, src_scope);
                                });
                            }
                        });
                        obj.field_str("scope", "merged");
                    });
                })
            } else {
                let mut out = String::new();
                append_rendered_storage_entries(&mut out, cfg, Some(&PrefScope::Repo), style);
                for (key, value, src_scope) in pref_entries {
                    append_config_entry(&mut out, &key, &value, Some(&src_scope), style);
                }
                ctx.print_paged(&out)
            }
        }
    }
}

fn get(args: &ConfigGetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(
        args.global,
        args.local,
        args.when_path.as_deref(),
        args.when_remote.as_deref(),
    )?;
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope.is_global_file() {
            return Err(bad(
                key.as_str(),
                "repository storage config keys are not available in --global or conditional scope",
            ));
        }
        let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
        let cfg = repo.config();
        if ctx.is_json() {
            return json::print_success_stream(ctx, "config get", |w| {
                w.object(|obj| {
                    obj.field_str("key", key.as_str());
                    key.write_json_field(obj, "value", cfg);
                    obj.field_bool("mutable", key.is_mutable());
                    if scope == ConfigScope::Local {
                        obj.field_str("scope", PrefScope::Repo.as_str());
                    }
                });
            });
        }
        let line = format!("{}\n", key.format_value(cfg));
        return super::log::print(&line, ctx);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let (value, active_scope) = match scope {
        ConfigScope::Global => {
            let prefs = load_global_preferences(ctx)?;
            let value = prefs
                .get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
                .to_owned();
            (value, PrefScope::Global)
        }
        ConfigScope::Conditional(cond) => {
            let prefs = load_global_preferences(ctx)?;
            let value = prefs
                .get_conditional(&cond, &pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
                .to_owned();
            (value, PrefScope::Conditional(cond))
        }
        ConfigScope::Local => {
            let repo_dir = ctx.discover_repo_dir()?.ok_or(CliError::NoRepository)?;
            let prefs = load_local_preferences(ctx, &repo_dir)?;
            let value = prefs
                .get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
                .to_owned();
            (value, PrefScope::Local)
        }
        ConfigScope::Auto => {
            let repo_dir = ctx.discover_repo_dir()?;
            let layered = ctx.layered_preferences(repo_dir.as_deref())?;
            layered
                .effective_get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
        }
    };

    if ctx.is_json() {
        json::print_success_stream(ctx, "config get", |w| {
            w.object(|obj| {
                write_text_entry(obj, &pref_key.as_key_string(), &value, true, &active_scope);
            });
        })
    } else {
        let style = ctx.presentation().style();
        let line = if style.is_enabled() && active_scope.condition().is_some() {
            format!(
                "{} {}\n",
                escape(value.as_bytes()),
                style.dim(&format!("[{}]", active_scope.label()))
            )
        } else {
            format!("{value}\n")
        };
        super::log::print(&line, ctx)
    }
}

enum ParsedUpdate {
    MaxNewFileSize(u64),
    GitProvenanceTrailers(bool),
    Mergetool(String),
    PreSaveHook(String),
    CommitMsgHook(String),
    PostSaveHook(String),
    PrePushHook(String),
    AllowTrackedPreSaveHook(bool),
    AllowTrackedHooks(bool),
    GitPreCommitHook(bool),
    GitHooks(bool),
    GitPrePushHook(bool),
    HookTimeoutSeconds(u64),
    LockTimeoutMs(u64),
    AutoPackLooseObjects(u64),
    AutoPackLooseBytes(u64),
}

fn set(args: &ConfigSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(
        args.global,
        args.local,
        args.when_path.as_deref(),
        args.when_remote.as_deref(),
    )?;
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope.is_global_file() {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be set in --global or conditional scope",
            ));
        }
        if let Some(reason) = key.immutability_reason() {
            return Err(CliError::ConfigImmutable {
                key: key.as_str(),
                reason,
            });
        }
        let update = match key {
            ConfigKey::MaxNewFileSize => ParsedUpdate::MaxNewFileSize(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitProvenanceTrailers => ParsedUpdate::GitProvenanceTrailers(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::Mergetool => {
                if !super::mergetool::is_valid_tool_selector(&args.value) {
                    return Err(bad(key.as_str(), &args.value));
                }
                ParsedUpdate::Mergetool(args.value.clone())
            }
            ConfigKey::PreSaveHook => ParsedUpdate::PreSaveHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::CommitMsgHook => ParsedUpdate::CommitMsgHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::PostSaveHook => ParsedUpdate::PostSaveHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::PrePushHook => ParsedUpdate::PrePushHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::AllowTrackedPreSaveHook => ParsedUpdate::AllowTrackedPreSaveHook(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::AllowTrackedHooks => ParsedUpdate::AllowTrackedHooks(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitPreCommitHook => ParsedUpdate::GitPreCommitHook(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitHooks => ParsedUpdate::GitHooks(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitPrePushHook => ParsedUpdate::GitPrePushHook(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::HookTimeoutSeconds => ParsedUpdate::HookTimeoutSeconds(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::LockTimeoutMs => ParsedUpdate::LockTimeoutMs(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::AutoPackLooseObjects => ParsedUpdate::AutoPackLooseObjects(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::AutoPackLooseBytes => ParsedUpdate::AutoPackLooseBytes(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            _ => {
                return Err(CliError::ConfigImmutable {
                    key: key.as_str(),
                    reason: "this key cannot be changed after repository initialization",
                });
            }
        };

        let mut repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
        let mut updated = repo.config().clone();
        match update {
            ParsedUpdate::MaxNewFileSize(size) => updated.max_new_file_size = size,
            ParsedUpdate::GitProvenanceTrailers(enabled) => {
                updated.git_provenance_trailers = enabled
            }
            ParsedUpdate::Mergetool(tool) => updated.mergetool = Some(tool),
            ParsedUpdate::PreSaveHook(command) => updated.pre_save_hook = Some(command),
            ParsedUpdate::CommitMsgHook(command) => updated.commit_msg_hook = Some(command),
            ParsedUpdate::PostSaveHook(command) => updated.post_save_hook = Some(command),
            ParsedUpdate::PrePushHook(command) => updated.pre_push_hook = Some(command),
            ParsedUpdate::AllowTrackedPreSaveHook(enabled) => {
                updated.allow_tracked_pre_save_hook = enabled
            }
            ParsedUpdate::AllowTrackedHooks(enabled) => updated.allow_tracked_hooks = enabled,
            ParsedUpdate::GitPreCommitHook(enabled) => updated.git_pre_commit_hook = enabled,
            ParsedUpdate::GitHooks(enabled) => updated.git_hooks = enabled,
            ParsedUpdate::GitPrePushHook(enabled) => updated.git_pre_push_hook = enabled,
            ParsedUpdate::HookTimeoutSeconds(seconds) => updated.hook_timeout_seconds = seconds,
            ParsedUpdate::LockTimeoutMs(ms) => updated.lock_timeout_ms = Some(ms),
            ParsedUpdate::AutoPackLooseObjects(count) => updated.auto_pack_loose_objects = count,
            ParsedUpdate::AutoPackLooseBytes(bytes) => updated.auto_pack_loose_bytes = bytes,
        }
        repo.write_config(updated)?;

        if ctx.is_json() {
            return json::print_success_stream(ctx, "config set", |w| {
                w.object(|obj| {
                    obj.field_str("key", key.as_str());
                    key.write_json_field(obj, "value", repo.config());
                    obj.field_bool("mutable", true);
                    obj.field_str("scope", PrefScope::Repo.as_str());
                });
            });
        }
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        return super::log::print(&line, ctx);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let (target_scope, saved_value) = match scope {
        ConfigScope::Global => {
            let path = global_preferences_path()?;
            let mut prefs = read_preferences_if_exists(&path)?;
            let existing_cmd = match pref_key {
                PrefKey::MergeTool => prefs.get(&PrefKey::MergeToolCmd).map(str::to_owned),
                PrefKey::DiffTool => prefs.get(&PrefKey::DiffToolCmd).map(str::to_owned),
                _ => None,
            };
            validate_pref_value(&pref_key, &args.value, existing_cmd.as_deref())?;
            prefs.set(pref_key.clone(), args.value.clone())?;
            write_preferences(&path, &prefs)?;
            ctx.invalidate_preferences();
            (PrefScope::Global, args.value.clone())
        }
        ConfigScope::Conditional(cond) => {
            let path = global_preferences_path()?;
            let mut prefs = read_preferences_if_exists(&path)?;
            let cmd_key = match pref_key {
                PrefKey::MergeTool => Some(PrefKey::MergeToolCmd),
                PrefKey::DiffTool => Some(PrefKey::DiffToolCmd),
                _ => None,
            };
            let existing_cmd = cmd_key.as_ref().and_then(|key| {
                prefs
                    .get_conditional(&cond, key)
                    .or_else(|| prefs.get(key))
                    .map(str::to_owned)
            });
            validate_pref_value(&pref_key, &args.value, existing_cmd.as_deref())?;
            prefs.set_conditional(cond.clone(), pref_key.clone(), args.value.clone())?;
            write_preferences(&path, &prefs)?;
            ctx.invalidate_preferences();
            (PrefScope::Conditional(cond), args.value.clone())
        }
        ConfigScope::Local | ConfigScope::Auto => {
            let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
            let path = local_preferences_path(repo.dir());
            let mut prefs = read_local_preferences_if_exists(&path)?;
            let cmd_key = match pref_key {
                PrefKey::MergeTool => Some(PrefKey::MergeToolCmd),
                PrefKey::DiffTool => Some(PrefKey::DiffToolCmd),
                _ => None,
            };
            let existing_cmd = if let Some(ref key) = cmd_key {
                if let Some(cmd) = prefs.get(key) {
                    Some(cmd.to_owned())
                } else {
                    match global_preferences_path() {
                        Ok(global_path) => read_preferences_if_exists(&global_path)?
                            .get(key)
                            .map(str::to_owned),
                        Err(_) => None,
                    }
                }
            } else {
                None
            };
            validate_pref_value(&pref_key, &args.value, existing_cmd.as_deref())?;
            prefs.set(pref_key.clone(), args.value.clone())?;
            write_preferences(&path, &prefs)?;
            ctx.invalidate_preferences();
            (PrefScope::Local, args.value.clone())
        }
    };

    if ctx.is_json() {
        json::print_success_stream(ctx, "config set", |w| {
            w.object(|obj| {
                write_text_entry(
                    obj,
                    &pref_key.as_key_string(),
                    &saved_value,
                    true,
                    &target_scope,
                );
            });
        })
    } else {
        let line = format!("{} = {}\n", pref_key.as_key_string(), saved_value);
        super::log::print(&line, ctx)
    }
}

fn unset(args: &ConfigUnsetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(
        args.global,
        args.local,
        args.when_path.as_deref(),
        args.when_remote.as_deref(),
    )?;
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope.is_global_file() {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be unset in --global or conditional scope",
            ));
        }
        if let Some(reason) = key.immutability_reason() {
            return Err(CliError::ConfigImmutable {
                key: key.as_str(),
                reason,
            });
        }

        let mut repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
        let mut updated = repo.config().clone();
        match key {
            ConfigKey::MaxNewFileSize => updated.max_new_file_size = DEFAULT_MAX_NEW_FILE_SIZE,
            ConfigKey::GitProvenanceTrailers => {
                updated.git_provenance_trailers = DEFAULT_GIT_PROVENANCE_TRAILERS;
            }
            ConfigKey::Mergetool => updated.mergetool = None,
            ConfigKey::PreSaveHook => updated.pre_save_hook = None,
            ConfigKey::CommitMsgHook => updated.commit_msg_hook = None,
            ConfigKey::PostSaveHook => updated.post_save_hook = None,
            ConfigKey::PrePushHook => updated.pre_push_hook = None,
            ConfigKey::AllowTrackedPreSaveHook => updated.allow_tracked_pre_save_hook = false,
            ConfigKey::AllowTrackedHooks => updated.allow_tracked_hooks = false,
            ConfigKey::GitPreCommitHook => updated.git_pre_commit_hook = false,
            ConfigKey::GitHooks => updated.git_hooks = false,
            ConfigKey::GitPrePushHook => updated.git_pre_push_hook = false,
            ConfigKey::HookTimeoutSeconds => {
                updated.hook_timeout_seconds = DEFAULT_HOOK_TIMEOUT_SECONDS;
            }
            ConfigKey::LockTimeoutMs => updated.lock_timeout_ms = None,
            ConfigKey::AutoPackLooseObjects => {
                updated.auto_pack_loose_objects = DEFAULT_AUTO_PACK_LOOSE_OBJECTS;
            }
            ConfigKey::AutoPackLooseBytes => {
                updated.auto_pack_loose_bytes = DEFAULT_AUTO_PACK_LOOSE_BYTES;
            }
            _ => {}
        }
        repo.write_config(updated)?;

        if ctx.is_json() {
            return json::print_success_stream(ctx, "config unset", |w| {
                w.object(|obj| {
                    obj.field_str("key", key.as_str());
                    key.write_json_field(obj, "value", repo.config());
                    obj.field_bool("mutable", true);
                    obj.field_str("scope", PrefScope::Repo.as_str());
                });
            });
        }
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        return super::log::print(&line, ctx);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let target_scope = match scope {
        ConfigScope::Global => {
            let path = global_preferences_path()?;
            let mut prefs: Preferences = read_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_preferences(&path, &prefs)?;
                ctx.invalidate_preferences();
            }
            PrefScope::Global
        }
        ConfigScope::Conditional(cond) => {
            let path = global_preferences_path()?;
            let mut prefs: Preferences = read_preferences_if_exists(&path)?;
            if prefs.unset_conditional(&cond, &pref_key).is_some() {
                write_preferences(&path, &prefs)?;
                ctx.invalidate_preferences();
            }
            PrefScope::Conditional(cond)
        }
        ConfigScope::Local | ConfigScope::Auto => {
            let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
            let path = local_preferences_path(repo.dir());
            let mut prefs = read_local_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_preferences(&path, &prefs)?;
                ctx.invalidate_preferences();
            }
            PrefScope::Local
        }
    };

    if ctx.is_json() {
        json::print_success_stream(ctx, "config unset", |w| {
            w.object(|obj| {
                obj.field_str("key", &pref_key.as_key_string());
                obj.field_null("value");
                obj.field_bool("mutable", true);
                write_scope_fields(obj, &target_scope);
            });
        })
    } else {
        let line = format!("unset {}\n", pref_key.as_key_string());
        super::log::print(&line, ctx)
    }
}

fn path(args: &ConfigPathArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local, None, None)?;
    let (target_path, active_scope) = match scope {
        ConfigScope::Global | ConfigScope::Conditional(_) => {
            (global_preferences_path()?, PrefScope::Global)
        }
        ConfigScope::Local => {
            let repo_dir = ctx.discover_repo_dir()?.ok_or(CliError::NoRepository)?;
            (local_preferences_path(&repo_dir), PrefScope::Local)
        }
        ConfigScope::Auto => {
            let repo_dir = ctx.discover_repo_dir()?.ok_or(CliError::NoRepository)?;
            (repo_dir.join("config"), PrefScope::Repo)
        }
    };
    let display = target_path.display().to_string();
    if ctx.is_json() {
        json::print_success_stream(ctx, "config path", |w| {
            w.object(|obj| {
                obj.field_str("path", &display);
                obj.field_str("scope", active_scope.as_str());
            });
        })
    } else {
        let line = format!("{display}\n");
        super::log::print(&line, ctx)
    }
}

#[cfg(test)]
mod tests;

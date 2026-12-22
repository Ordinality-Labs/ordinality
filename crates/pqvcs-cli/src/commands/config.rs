//! `ord config`: inspect and safely update `.sor/config` and layered user /
//! repository preferences.
//!
//! Repository storage configuration in `.sor/config` remains strict: only the
//! initialization and hook keys are accepted and only `max_new_file_size`,
//! `pre_save_hook`, and `git_pre_commit_hook` are mutable. User preferences
//! (`merge.tool`, `merge.tool_cmd`, `log.default_revset`, `log.template`,
//! `alias.<name>`, `revset-alias.<name>`) live in separate user-global and
//! repository-local preference files written atomically.

use clap::{Args, Subcommand};
use pqvcs_kernel::crypto::keys::Profile;

use crate::commands::{mergetool, RunContext};
use crate::error::CliError;
use crate::json::{self, Json};
use crate::prefs::{
    global_preferences_path, local_preferences_path, read_preferences_if_exists,
    tokenize_alias_value, write_preferences, LayeredPreferences, LogTemplate, PrefKey, PrefScope,
    Preferences,
};
use crate::repo::{
    bad, parse_bool_setting, parse_hook_command, parse_size, Config, LockMode, Repo,
    DEFAULT_MAX_NEW_FILE_SIZE,
};
use crate::user_config::{user_config_path, ColorChoice, UserConfig, UserConfigKey};

/// Arguments of `ord config`.
#[derive(Debug, Args)]
pub struct ConfigArgs {
    /// Operate on the user-scoped config file instead of the repository config.
    #[arg(long, global = true)]
    pub user: bool,
    /// Config action to run.
    #[command(subcommand)]
    pub command: ConfigCommand,
}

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigScope {
    Auto,
    Global,
    Local,
}

impl ConfigScope {
    fn from_flags(global: bool, local: bool) -> Self {
        if global {
            Self::Global
        } else if local {
            Self::Local
        } else {
            Self::Auto
        }
    }
}

/// Arguments of `ord config list`.
#[derive(Debug, Args)]
pub struct ConfigListArgs {
    /// Operate on user-global preferences (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Operate on repository-local configuration and preferences.
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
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
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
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
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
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
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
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
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKey {
    Format,
    Repository,
    Hash,
    Profile,
    CaseInsensitive,
    Normalization,
    MaxNewFileSize,
    PreSaveHook,
    GitPreCommitHook,
}

const ALL_STORAGE_KEYS: [ConfigKey; 9] = [
    ConfigKey::Format,
    ConfigKey::Repository,
    ConfigKey::Hash,
    ConfigKey::Profile,
    ConfigKey::CaseInsensitive,
    ConfigKey::Normalization,
    ConfigKey::MaxNewFileSize,
    ConfigKey::PreSaveHook,
    ConfigKey::GitPreCommitHook,
];

impl ConfigKey {
    fn parse(key: &str) -> Option<Self> {
        match key {
            "format" => Some(Self::Format),
            "repository" => Some(Self::Repository),
            "hash" => Some(Self::Hash),
            "profile" => Some(Self::Profile),
            "case_insensitive" => Some(Self::CaseInsensitive),
            "normalization" => Some(Self::Normalization),
            "max_new_file_size" => Some(Self::MaxNewFileSize),
            "pre_save_hook" => Some(Self::PreSaveHook),
            "git_pre_commit_hook" => Some(Self::GitPreCommitHook),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Repository => "repository",
            Self::Hash => "hash",
            Self::Profile => "profile",
            Self::CaseInsensitive => "case_insensitive",
            Self::Normalization => "normalization",
            Self::MaxNewFileSize => "max_new_file_size",
            Self::PreSaveHook => "pre_save_hook",
            Self::GitPreCommitHook => "git_pre_commit_hook",
        }
    }

    fn is_mutable(self) -> bool {
        matches!(
            self,
            Self::MaxNewFileSize | Self::PreSaveHook | Self::GitPreCommitHook
        )
    }

    fn immutability_reason(self) -> Option<&'static str> {
        match self {
            Self::Format => Some("repository format version is fixed when the repository is created"),
            Self::Repository => {
                Some("repository identity is bound into signed operations and delegations")
            }
            Self::Hash => {
                Some("object IDs and the operation log depend on the repository hash algorithm")
            }
            Self::Profile => Some("signature profile is fixed for repository verification"),
            Self::CaseInsensitive => {
                Some("filesystem case folding is probed from the working copy disk at initialization")
            }
            Self::Normalization => Some(
                "filesystem Unicode normalization is probed from the working copy disk at initialization",
            ),
            Self::MaxNewFileSize | Self::PreSaveHook | Self::GitPreCommitHook => None,
        }
    }

    fn format_value(self, config: &Config) -> String {
        match self {
            Self::Format => config.format.to_string(),
            Self::Repository => hex::encode(config.repository),
            Self::Hash => config.hash.name().to_owned(),
            Self::Profile => profile_name(config.profile).to_owned(),
            Self::CaseInsensitive => config.case_insensitive.to_string(),
            Self::Normalization => config.normalization.as_str().to_owned(),
            Self::MaxNewFileSize => config.max_new_file_size.to_string(),
            Self::PreSaveHook => config.pre_save_hook.clone().unwrap_or_default(),
            Self::GitPreCommitHook => config.git_pre_commit_hook.to_string(),
        }
    }

    fn json_value(self, config: &Config) -> Json {
        match self {
            Self::Format => Json::Number(config.format),
            Self::Repository => Json::text(hex::encode(config.repository)),
            Self::Hash => Json::text(config.hash.name()),
            Self::Profile => Json::text(profile_name(config.profile)),
            Self::CaseInsensitive => Json::Bool(config.case_insensitive),
            Self::Normalization => Json::text(config.normalization.as_str()),
            Self::MaxNewFileSize => Json::Number(config.max_new_file_size),
            Self::PreSaveHook => Json::opt_text(config.pre_save_hook.as_deref()),
            Self::GitPreCommitHook => Json::Bool(config.git_pre_commit_hook),
        }
    }
}

fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

/// Dispatches `ord config`.
pub fn config(args: &ConfigArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.user {
        return user_config(&args.command);
    }
    match &args.command {
        ConfigCommand::List(args) => list(args, ctx),
        ConfigCommand::Get(args) => get(args, ctx),
        ConfigCommand::Set(args) => set(args, ctx),
        ConfigCommand::Unset(args) => unset(args, ctx),
        ConfigCommand::Path(args) => path(args, ctx),
    }
}

fn user_config(command: &ConfigCommand) -> Result<(), CliError> {
    match command {
        ConfigCommand::List(args) => user_list(args),
        ConfigCommand::Get(args) => user_get(args),
        ConfigCommand::Set(args) => user_set(args),
        ConfigCommand::Unset(args) => user_unset(args),
        ConfigCommand::Path(args) => user_path(args),
    }
}

fn user_list(args: &ConfigListArgs) -> Result<(), CliError> {
    let cfg = UserConfig::load()?;
    if args.json {
        let aliases = cfg
            .aliases
            .iter()
            .map(|(name, value)| {
                Json::Object(vec![
                    ("name", Json::text(name.as_str())),
                    ("value", Json::text(value.as_str())),
                ])
            })
            .collect();
        let data = Json::Object(vec![
            ("scope", Json::text("user")),
            ("color", Json::opt_text(cfg.color.map(ColorChoice::as_str))),
            ("pager", Json::opt_text(cfg.pager.as_deref())),
            ("editor", Json::opt_text(cfg.editor.as_deref())),
            ("mergetool", Json::opt_text(cfg.mergetool.as_deref())),
            ("aliases", Json::Array(aliases)),
        ]);
        super::log::print(&json::success("config list", data))
    } else {
        super::log::print(&cfg.render())
    }
}

fn user_get(args: &ConfigGetArgs) -> Result<(), CliError> {
    let key = UserConfigKey::parse(&args.key)?;
    let cfg = UserConfig::load()?;
    let value = cfg
        .get(&key)
        .ok_or_else(|| CliError::ConfigUnsetKey(key.to_key_string()))?;
    if args.json {
        let data = Json::Object(vec![
            ("scope", Json::text("user")),
            ("key", Json::text(key.to_key_string())),
            ("value", Json::text(value)),
            ("mutable", Json::Bool(true)),
        ]);
        super::log::print(&json::success("config get", data))
    } else {
        let line = format!("{value}\n");
        super::log::print(&line)
    }
}

fn user_set(args: &ConfigSetArgs) -> Result<(), CliError> {
    let key = UserConfigKey::parse(&args.key)?;
    let path = user_config_path()?;
    let mut cfg = UserConfig::load_from(&path)?;
    let stored = cfg.set(&key, &args.value)?;
    cfg.save_to(&path)?;
    let key_name = key.to_key_string();
    if args.json {
        let data = Json::Object(vec![
            ("scope", Json::text("user")),
            ("key", Json::text(key_name)),
            ("value", Json::text(stored)),
        ]);
        super::log::print(&json::success("config set", data))
    } else {
        let line = format!("{key_name} = {stored}\n");
        super::log::print(&line)
    }
}

fn user_unset(args: &ConfigUnsetArgs) -> Result<(), CliError> {
    let key = UserConfigKey::parse(&args.key)?;
    let path = user_config_path()?;
    let mut cfg = UserConfig::load_from(&path)?;
    let removed = cfg.unset(&key);
    if removed || path.exists() {
        cfg.save_to(&path)?;
    }
    let key_name = key.to_key_string();
    if args.json {
        let data = Json::Object(vec![
            ("scope", Json::text("user")),
            ("key", Json::text(key_name)),
            ("value", Json::Null),
            ("unset", Json::Bool(removed)),
        ]);
        super::log::print(&json::success("config unset", data))
    } else {
        let line = format!("unset {key_name}\n");
        super::log::print(&line)
    }
}

fn user_path(args: &ConfigPathArgs) -> Result<(), CliError> {
    let config_path = user_config_path()?;
    let display = config_path.display().to_string();
    if args.json {
        let data = Json::Object(vec![
            ("scope", Json::text("user")),
            ("path", Json::text(display)),
        ]);
        super::log::print(&json::success("config path", data))
    } else {
        let line = format!("{display}\n");
        super::log::print(&line)
    }
}

fn entry_json(key: String, value: Json, mutable: bool, scope: PrefScope) -> Json {
    Json::Object(vec![
        ("key", Json::text(key)),
        ("value", value),
        ("mutable", Json::Bool(mutable)),
        ("scope", Json::text(scope.as_str())),
    ])
}

fn list(args: &ConfigListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    match scope {
        ConfigScope::Global => {
            let global_path = global_preferences_path()?;
            let prefs = read_preferences_if_exists(&global_path)?;
            if args.json {
                let entries: Vec<Json> = prefs
                    .iter()
                    .map(|(k, v)| {
                        entry_json(k.as_key_string(), Json::text(v), true, PrefScope::Global)
                    })
                    .collect();
                let data = Json::Object(vec![
                    ("entries", Json::Array(entries)),
                    ("scope", Json::text(PrefScope::Global.as_str())),
                ]);
                super::log::print(&json::success("config list", data))
            } else {
                super::log::print(&prefs.render())
            }
        }
        ConfigScope::Local => {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
            let cfg = repo.config();
            let local_prefs = read_preferences_if_exists(&local_preferences_path(repo.dir()))?;
            if args.json {
                let mut entries = Vec::new();
                for key in ALL_STORAGE_KEYS {
                    entries.push(entry_json(
                        key.as_str().to_owned(),
                        key.json_value(cfg),
                        key.is_mutable(),
                        PrefScope::Repo,
                    ));
                }
                for (key, value) in local_prefs.iter() {
                    entries.push(entry_json(
                        key.as_key_string(),
                        Json::text(value),
                        true,
                        PrefScope::Local,
                    ));
                }
                let data = Json::Object(vec![
                    ("format", ConfigKey::Format.json_value(cfg)),
                    ("repository", ConfigKey::Repository.json_value(cfg)),
                    ("hash", ConfigKey::Hash.json_value(cfg)),
                    ("profile", ConfigKey::Profile.json_value(cfg)),
                    (
                        "case_insensitive",
                        ConfigKey::CaseInsensitive.json_value(cfg),
                    ),
                    ("normalization", ConfigKey::Normalization.json_value(cfg)),
                    (
                        "max_new_file_size",
                        ConfigKey::MaxNewFileSize.json_value(cfg),
                    ),
                    ("pre_save_hook", ConfigKey::PreSaveHook.json_value(cfg)),
                    (
                        "git_pre_commit_hook",
                        ConfigKey::GitPreCommitHook.json_value(cfg),
                    ),
                    ("entries", Json::Array(entries)),
                    ("scope", Json::text(PrefScope::Local.as_str())),
                ]);
                super::log::print(&json::success("config list", data))
            } else {
                let mut out = cfg.render();
                out.push_str(&local_prefs.render());
                super::log::print(&out)
            }
        }
        ConfigScope::Auto => {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
            let cfg = repo.config();
            let layered = LayeredPreferences::load(Some(repo.dir()))?;
            let pref_entries = layered.effective_entries();
            if args.json {
                let mut entries = Vec::new();
                for key in ALL_STORAGE_KEYS {
                    entries.push(entry_json(
                        key.as_str().to_owned(),
                        key.json_value(cfg),
                        key.is_mutable(),
                        PrefScope::Repo,
                    ));
                }
                for (key, value, src_scope) in &pref_entries {
                    entries.push(entry_json(
                        key.clone(),
                        Json::text(value.clone()),
                        true,
                        *src_scope,
                    ));
                }
                let data = Json::Object(vec![
                    ("format", ConfigKey::Format.json_value(cfg)),
                    ("repository", ConfigKey::Repository.json_value(cfg)),
                    ("hash", ConfigKey::Hash.json_value(cfg)),
                    ("profile", ConfigKey::Profile.json_value(cfg)),
                    (
                        "case_insensitive",
                        ConfigKey::CaseInsensitive.json_value(cfg),
                    ),
                    ("normalization", ConfigKey::Normalization.json_value(cfg)),
                    (
                        "max_new_file_size",
                        ConfigKey::MaxNewFileSize.json_value(cfg),
                    ),
                    ("pre_save_hook", ConfigKey::PreSaveHook.json_value(cfg)),
                    (
                        "git_pre_commit_hook",
                        ConfigKey::GitPreCommitHook.json_value(cfg),
                    ),
                    ("entries", Json::Array(entries)),
                    ("scope", Json::text("merged")),
                ]);
                super::log::print(&json::success("config list", data))
            } else {
                let mut out = cfg.render();
                for (key, value, _) in pref_entries {
                    out.push_str(&key);
                    out.push_str(" = ");
                    out.push_str(&value);
                    out.push('\n');
                }
                super::log::print(&out)
            }
        }
    }
}

fn get(args: &ConfigGetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys are not available in --global scope",
            ));
        }
        let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
        let cfg = repo.config();
        if args.json {
            let data = if scope == ConfigScope::Local {
                Json::Object(vec![
                    ("key", Json::text(key.as_str())),
                    ("value", key.json_value(cfg)),
                    ("mutable", Json::Bool(key.is_mutable())),
                    ("scope", Json::text(PrefScope::Repo.as_str())),
                ])
            } else {
                Json::Object(vec![
                    ("key", Json::text(key.as_str())),
                    ("value", key.json_value(cfg)),
                    ("mutable", Json::Bool(key.is_mutable())),
                ])
            };
            return super::log::print(&json::success("config get", data));
        }
        let line = format!("{}\n", key.format_value(cfg));
        return super::log::print(&line);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let (value, active_scope) = match scope {
        ConfigScope::Global => {
            let global_path = global_preferences_path()?;
            let prefs = read_preferences_if_exists(&global_path)?;
            let value = prefs
                .get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
                .to_owned();
            (value, PrefScope::Global)
        }
        ConfigScope::Local => {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
            let prefs = read_preferences_if_exists(&local_preferences_path(repo.dir()))?;
            let value = prefs
                .get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
                .to_owned();
            (value, PrefScope::Local)
        }
        ConfigScope::Auto => {
            let repo_dir = Repo::discover_dir(ctx.repo_dir())?;
            let layered = LayeredPreferences::load(repo_dir.as_deref())?;
            layered
                .effective_get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
        }
    };

    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(pref_key.as_key_string())),
            ("value", Json::text(value)),
            ("mutable", Json::Bool(true)),
            ("scope", Json::text(active_scope.as_str())),
        ]);
        super::log::print(&json::success("config get", data))
    } else {
        let line = format!("{value}\n");
        super::log::print(&line)
    }
}

enum ParsedUpdate {
    MaxNewFileSize(u64),
    PreSaveHook(String),
    GitPreCommitHook(bool),
}

fn validate_pref_value(
    key: &PrefKey,
    value: &str,
    existing_tool_cmd: Option<&str>,
) -> Result<(), CliError> {
    let key_str = key.as_key_string();
    crate::prefs::validate_raw_value(&key_str, value)?;
    match key {
        PrefKey::MergeTool => mergetool::validate_tool(value, existing_tool_cmd),
        PrefKey::MergeToolCmd => mergetool::validate_tool_cmd(value),
        PrefKey::LogDefaultRevset => {
            if value.trim().is_empty() {
                return Err(bad("log.default_revset", "revset cannot be empty"));
            }
            Ok(())
        }
        PrefKey::LogTemplate => {
            let _ = LogTemplate::parse(value)?;
            Ok(())
        }
        PrefKey::Alias(_) => {
            let _ = tokenize_alias_value(value)?;
            Ok(())
        }
        PrefKey::RevsetAlias(_) => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "revset alias target cannot be empty"));
            }
            Ok(())
        }
    }
}

fn set(args: &ConfigSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be set in --global scope",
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
            ConfigKey::PreSaveHook => ParsedUpdate::PreSaveHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitPreCommitHook => ParsedUpdate::GitPreCommitHook(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            _ => {
                return Err(CliError::ConfigImmutable {
                    key: key.as_str(),
                    reason: "this key cannot be changed after repository initialization",
                });
            }
        };

        let mut repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
        let mut updated = repo.config().clone();
        match update {
            ParsedUpdate::MaxNewFileSize(size) => updated.max_new_file_size = size,
            ParsedUpdate::PreSaveHook(command) => updated.pre_save_hook = Some(command),
            ParsedUpdate::GitPreCommitHook(enabled) => updated.git_pre_commit_hook = enabled,
        }
        repo.write_config(updated)?;

        if args.json {
            let data = Json::Object(vec![
                ("key", Json::text(key.as_str())),
                ("value", key.json_value(repo.config())),
                ("mutable", Json::Bool(true)),
                ("scope", Json::text(PrefScope::Repo.as_str())),
            ]);
            return super::log::print(&json::success("config set", data));
        }
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        return super::log::print(&line);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let (target_scope, saved_value) = match scope {
        ConfigScope::Global => {
            let path = global_preferences_path()?;
            let mut prefs = read_preferences_if_exists(&path)?;
            let existing_cmd = prefs.get(&PrefKey::MergeToolCmd).map(str::to_owned);
            validate_pref_value(&pref_key, &args.value, existing_cmd.as_deref())?;
            prefs.set(pref_key.clone(), args.value.clone())?;
            write_preferences(&path, &prefs)?;
            (PrefScope::Global, args.value.clone())
        }
        ConfigScope::Local | ConfigScope::Auto => {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
            let path = local_preferences_path(repo.dir());
            let mut prefs = read_preferences_if_exists(&path)?;
            let layered = LayeredPreferences::load(Some(repo.dir()))?;
            let existing_cmd = layered
                .configured_get(&PrefKey::MergeToolCmd)
                .map(|(v, _)| v.to_owned());
            validate_pref_value(&pref_key, &args.value, existing_cmd.as_deref())?;
            prefs.set(pref_key.clone(), args.value.clone())?;
            write_preferences(&path, &prefs)?;
            (PrefScope::Local, args.value.clone())
        }
    };

    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(pref_key.as_key_string())),
            ("value", Json::text(saved_value)),
            ("mutable", Json::Bool(true)),
            ("scope", Json::text(target_scope.as_str())),
        ]);
        super::log::print(&json::success("config set", data))
    } else {
        let line = format!("{} = {}\n", pref_key.as_key_string(), saved_value);
        super::log::print(&line)
    }
}

fn unset(args: &ConfigUnsetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be unset in --global scope",
            ));
        }
        if let Some(reason) = key.immutability_reason() {
            return Err(CliError::ConfigImmutable {
                key: key.as_str(),
                reason,
            });
        }

        let mut repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
        let mut updated = repo.config().clone();
        match key {
            ConfigKey::MaxNewFileSize => updated.max_new_file_size = DEFAULT_MAX_NEW_FILE_SIZE,
            ConfigKey::PreSaveHook => updated.pre_save_hook = None,
            ConfigKey::GitPreCommitHook => updated.git_pre_commit_hook = false,
            _ => {}
        }
        repo.write_config(updated)?;

        if args.json {
            let data = Json::Object(vec![
                ("key", Json::text(key.as_str())),
                ("value", key.json_value(repo.config())),
                ("mutable", Json::Bool(true)),
                ("scope", Json::text(PrefScope::Repo.as_str())),
            ]);
            return super::log::print(&json::success("config unset", data));
        }
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        return super::log::print(&line);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let target_scope = match scope {
        ConfigScope::Global => {
            let path = global_preferences_path()?;
            let mut prefs: Preferences = read_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_preferences(&path, &prefs)?;
            }
            PrefScope::Global
        }
        ConfigScope::Local | ConfigScope::Auto => {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
            let path = local_preferences_path(repo.dir());
            let mut prefs = read_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_preferences(&path, &prefs)?;
            }
            PrefScope::Local
        }
    };

    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(pref_key.as_key_string())),
            ("value", Json::Null),
            ("mutable", Json::Bool(true)),
            ("scope", Json::text(target_scope.as_str())),
        ]);
        super::log::print(&json::success("config unset", data))
    } else {
        let line = format!("unset {}\n", pref_key.as_key_string());
        super::log::print(&line)
    }
}

fn path(args: &ConfigPathArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    let (target_path, active_scope) = match scope {
        ConfigScope::Global => (global_preferences_path()?, PrefScope::Global),
        ConfigScope::Local => {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
            (local_preferences_path(repo.dir()), PrefScope::Local)
        }
        ConfigScope::Auto => {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
            (repo.dir().join("config"), PrefScope::Repo)
        }
    };
    let display = target_path.display().to_string();
    if args.json {
        let data = Json::Object(vec![
            ("path", Json::text(display)),
            ("scope", Json::text(active_scope.as_str())),
        ]);
        super::log::print(&json::success("config path", data))
    } else {
        let line = format!("{display}\n");
        super::log::print(&line)
    }
}

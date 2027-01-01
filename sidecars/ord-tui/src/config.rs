//! TOML configuration loader for `ord-tui` themes and keybindings.
//!
//! Configuration path resolution order:
//! 1. `--config <PATH>` CLI flag
//! 2. `ORD_TUI_CONFIG` environment variable
//! 3. `$XDG_CONFIG_HOME/ord-tui/config.toml` (or `$HOME/.config/ord-tui/config.toml`)
//!
//! Any syntax error, unknown action/color key, invalid color value, or attempt
//! to rebind `Ctrl+c` produces a non-fatal warning and falls back to defaults.

use std::path::{Path, PathBuf};

use crate::custom_commands::{parse_custom_commands, CustomCommand};
use crate::keymap::{Action, Keymap};
use crate::theme::{Theme, ThemePreset};
use crate::toml_parse::{parse_toml, TomlDocument, TomlValue};

/// Result of loading `ord-tui` configuration from disk or text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigLoadResult {
    pub theme: Theme,
    pub keymap: Keymap,
    pub custom_commands: Vec<CustomCommand>,
    pub source_path: Option<PathBuf>,
    pub warnings: Vec<String>,
}

/// Resolves the config file path from CLI flag, `ORD_TUI_CONFIG`, or XDG defaults.
/// Returns `(path, is_explicit)` where `is_explicit` is `true` when the user
/// requested a specific path via `--config` or `ORD_TUI_CONFIG`.
pub fn resolve_config_path(cli_config: Option<&Path>) -> Option<(PathBuf, bool)> {
    if let Some(path) = cli_config {
        return Some((path.to_path_buf(), true));
    }
    if let Some(env_path) = std::env::var_os("ORD_TUI_CONFIG")
        && !env_path.is_empty()
    {
        return Some((PathBuf::from(env_path), true));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some((
            PathBuf::from(xdg).join("ord-tui").join("config.toml"),
            false,
        ));
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some((
            PathBuf::from(home)
                .join(".config")
                .join("ord-tui")
                .join("config.toml"),
            false,
        ));
    }
    None
}

/// Loads configuration using CLI `--config`, `ORD_TUI_CONFIG`, or XDG default path.
pub fn load_config(cli_config: Option<&Path>) -> ConfigLoadResult {
    let Some((path, is_explicit)) = resolve_config_path(cli_config) else {
        return ConfigLoadResult::default();
    };
    load_config_from_path(&path, is_explicit)
}

/// Loads configuration from a specific path. If `is_explicit` is `false` and the
/// file does not exist, returns defaults with no warnings.
pub fn load_config_from_path(path: &Path, is_explicit: bool) -> ConfigLoadResult {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let mut result = parse_config_str(&content);
            result.source_path = Some(path.to_path_buf());
            result
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && !is_explicit => {
            ConfigLoadResult::default()
        }
        Err(err) => ConfigLoadResult {
            source_path: Some(path.to_path_buf()),
            warnings: vec![format!("failed to read config `{}`: {err}", path.display())],
            ..ConfigLoadResult::default()
        },
    }
}

/// Parses TOML configuration text into a [`ConfigLoadResult`], falling back to
/// defaults and collecting non-fatal warnings for any invalid entries.
pub fn parse_config_str(input: &str) -> ConfigLoadResult {
    let doc = match parse_toml(input) {
        Ok(doc) => doc,
        Err(err) => {
            return ConfigLoadResult {
                warnings: vec![format!("invalid TOML config ({err}); using defaults")],
                ..ConfigLoadResult::default()
            };
        }
    };

    let mut result = ConfigLoadResult::default();
    apply_theme_config(&doc, &mut result);
    apply_keymap_config(&doc, &mut result);
    result.custom_commands = parse_custom_commands(&doc, &mut result.warnings);
    warn_unknown_sections(&doc, &mut result.warnings);
    result
}

fn apply_theme_config(doc: &TomlDocument, result: &mut ConfigLoadResult) {
    // Support top-level shorthand: `theme = "light"`
    if let Some(root) = doc.tables.get("") {
        for (key, val) in root {
            if key == "theme" {
                apply_preset_value(val, &mut result.theme, &mut result.warnings);
            } else {
                result
                    .warnings
                    .push(format!("unknown top-level config key `{key}`"));
            }
        }
    }

    // Apply `[theme]` preset first so color overrides layer on top of the chosen preset.
    if let Some(theme_sec) = doc.tables.get("theme") {
        if let Some(preset_val) = theme_sec.get("preset") {
            apply_preset_value(preset_val, &mut result.theme, &mut result.warnings);
        }
        for (key, val) in theme_sec {
            if key == "preset" {
                continue;
            }
            apply_color_override(key, val, &mut result.theme, &mut result.warnings);
        }
    }

    for section_name in ["theme.colors", "colors"] {
        if let Some(colors_sec) = doc.tables.get(section_name) {
            for (key, val) in colors_sec {
                apply_color_override(key, val, &mut result.theme, &mut result.warnings);
            }
        }
    }
}

fn apply_preset_value(val: &TomlValue, theme: &mut Theme, warnings: &mut Vec<String>) {
    let TomlValue::String(name) = val else {
        warnings
            .push("theme preset must be a string (`dark`, `light`, or `high-contrast`)".to_owned());
        return;
    };
    match ThemePreset::parse(name) {
        Ok(preset) => *theme = Theme::from_preset(preset),
        Err(err) => warnings.push(format!("{err}; using default")),
    }
}

fn apply_color_override(key: &str, val: &TomlValue, theme: &mut Theme, warnings: &mut Vec<String>) {
    let TomlValue::String(spec) = val else {
        warnings.push(format!("color override `{key}` must be a string"));
        return;
    };
    if let Err(err) = theme.apply_override(key, spec) {
        warnings.push(err);
    }
}

fn apply_keymap_config(doc: &TomlDocument, result: &mut ConfigLoadResult) {
    for section_name in ["keys", "keymap"] {
        let Some(keys_sec) = doc.tables.get(section_name) else {
            continue;
        };
        for (key, val) in keys_sec {
            let Some(action) = Action::from_name(key) else {
                result
                    .warnings
                    .push(format!("unknown keymap action `{key}` in [{section_name}]"));
                continue;
            };
            let specs: Vec<String> = match val {
                TomlValue::String(s) => vec![s.clone()],
                TomlValue::Array(arr) => arr.clone(),
                TomlValue::Bool(_) => {
                    result.warnings.push(format!(
                        "key binding for `{key}` must be a string or array of strings"
                    ));
                    continue;
                }
            };
            if let Err(err) = result.keymap.set_action_bindings(action, &specs) {
                result
                    .warnings
                    .push(format!("invalid binding for `{key}`: {err}"));
            }
        }
    }
}

fn warn_unknown_sections(doc: &TomlDocument, warnings: &mut Vec<String>) {
    for section in doc.tables.keys() {
        if section.starts_with("commands.") {
            continue;
        }
        if !matches!(
            section.as_str(),
            "" | "theme" | "theme.colors" | "colors" | "keys" | "keymap"
        ) {
            warnings.push(format!("unknown config section `[{section}]`"));
        }
    }
}

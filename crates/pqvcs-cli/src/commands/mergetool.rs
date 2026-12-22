//! External 3-way merge tool launcher for `ord resolve --tool <TOOL>`.
//!
//! Extracts `current`, `after` (base), `before` (other), and a pre-populated
//! `output` file into a private temporary directory, launches a built-in preset
//! (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`) or a custom
//! command template from `$ORD_MERGETOOL`, validates exit status and absence of
//! unresolved conflict markers, and cleans up the temporary directory on drop.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::display::escape;
use crate::error::CliError;
use crate::wc::merge;

/// Environment variable holding a custom merge tool command template.
pub const MERGETOOL_ENV: &str = "ORD_MERGETOOL";

/// Supported built-in merge tool preset names.
pub const PRESET_NAMES: &[&str] = &["vimdiff", "meld", "kdiff3", "code", "smerge", "opendiff"];

/// Temporary file paths passed to an external 3-way merge tool.
#[derive(Debug, Clone)]
pub(crate) struct MergePaths {
    /// The merge base (`after` agent run).
    pub base: PathBuf,
    /// The local / working-copy side (`current`).
    pub current: PathBuf,
    /// The other side (`before` agent run).
    pub other: PathBuf,
    /// The output file pre-populated with conflict markers.
    pub output: PathBuf,
}

/// Resolved command and arguments to spawn for a merge tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchSpec {
    pub program: OsString,
    pub args: Vec<OsString>,
}

/// Private temporary directory that cleans itself up on drop.
#[derive(Debug)]
struct TempMergeDir {
    path: PathBuf,
}

impl TempMergeDir {
    fn create() -> Result<Self, CliError> {
        let base_tmp = std::env::temp_dir();
        for _ in 0..16u8 {
            let mut nonce_bytes = [0u8; 16];
            getrandom::fill(&mut nonce_bytes).map_err(|err| {
                CliError::Resolve(format!(
                    "could not generate random bytes for merge tool directory: {err}"
                ))
            })?;
            let nonce = hex::encode(nonce_bytes);
            let dir_name = format!("ord-merge-{}-{nonce}", std::process::id());
            let candidate = base_tmp.join(dir_name);
            match create_private_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(CliError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }
        Err(CliError::Resolve(
            "could not create a unique temporary directory for merge tool".to_owned(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempMergeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Extracts a safe ASCII alphanumeric file extension (up to 16 bytes) from a
/// repository-relative path so editors can apply syntax highlighting.
fn safe_extension(repo_path: &[u8]) -> Option<&str> {
    let leaf = repo_path.rsplit(|&b| b == b'/').next()?;
    let dot = leaf.iter().rposition(|&b| b == b'.')?;
    let ext = leaf.get(dot.checked_add(1)?..)?;
    if ext.is_empty()
        || ext.len() > 16
        || !ext.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return None;
    }
    std::str::from_utf8(ext).ok()
}

/// Extracts a sanitized ASCII filename stem (up to 48 bytes) from a
/// repository-relative path so temporary merge files preserve file context in
/// editor tab titles without introducing unsafe path characters.
fn safe_stem(repo_path: &[u8]) -> Option<String> {
    let leaf = repo_path.rsplit(|&b| b == b'/').next()?;
    let raw_stem = match safe_extension(repo_path) {
        Some(_) => {
            let dot = leaf.iter().rposition(|&b| b == b'.')?;
            leaf.get(..dot)?
        }
        None => leaf,
    };

    let mut out = String::new();
    let mut prev_underscore = false;
    for &b in raw_stem {
        if out.len() >= 48 {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            let is_underscore = b == b'_';
            if is_underscore && (out.is_empty() || prev_underscore) {
                continue;
            }
            out.push(char::from(b));
            prev_underscore = is_underscore;
        } else if !out.is_empty() && !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() || is_windows_reserved_stem(&out) {
        return None;
    }
    Some(out)
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn temp_file_name(stem: Option<&str>, role: &str, ext: Option<&str>) -> String {
    match (stem, ext) {
        (Some(stem), Some(ext)) => format!("{stem}.{role}.{ext}"),
        (Some(stem), None) => format!("{stem}.{role}"),
        (None, Some(ext)) => format!("{role}.{ext}"),
        (None, None) => role.to_owned(),
    }
}

/// Returns `true` when `name` is a supported preset name or `custom`/`env`.
pub(crate) fn is_valid_tool_selector(name: &str) -> bool {
    PRESET_NAMES.contains(&name) || matches!(name, "custom" | "env")
}

/// Resolves the effective merge tool selector in priority order:
/// 1. Explicit `--tool <TOOL>` argument
/// 2. Repository `mergetool` configuration key
/// 3. `$ORD_MERGETOOL` environment variable (resolved as `"env"`)
/// 4. First installed preset found in `PATH` from [`PRESET_NAMES`]
pub(crate) fn resolve_tool_name(
    explicit: Option<&str>,
    config_mergetool: Option<&str>,
    env_template: Option<&str>,
) -> Result<String, CliError> {
    if let Some(name) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(name.to_owned());
    }
    if let Some(name) = config_mergetool.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(name.to_owned());
    }
    if env_template.map(str::trim).is_some_and(|s| !s.is_empty()) {
        return Ok("env".to_owned());
    }
    if let Some(preset) = detect_installed_preset() {
        return Ok(preset.to_owned());
    }
    Err(CliError::Resolve(format!(
        "no merge tool configured or found in PATH; pass --tool <TOOL>, run 'ord config set mergetool <preset>', or set ${MERGETOOL_ENV} (supported presets: {})",
        PRESET_NAMES.join(", ")
    )))
}

/// Searches `PATH` in order for the first installed preset from [`PRESET_NAMES`].
pub(crate) fn detect_installed_preset() -> Option<&'static str> {
    let path_var = crate::env::var_os("PATH")?;
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
    PRESET_NAMES
        .iter()
        .copied()
        .find(|&preset| dirs.iter().any(|dir| is_executable_in_dir(dir, preset)))
}

#[cfg(unix)]
fn is_executable_in_dir(dir: &Path, program: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let candidate = dir.join(program);
    fs::metadata(&candidate)
        .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
}

#[cfg(windows)]
fn is_executable_in_dir(dir: &Path, program: &str) -> bool {
    let direct = dir.join(program);
    if fs::metadata(&direct).is_ok_and(|meta| meta.is_file()) {
        return true;
    }
    let pathext = crate::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
    for ext in pathext.split(';').filter(|e| !e.is_empty()) {
        let candidate = dir.join(format!("{program}{ext}"));
        if fs::metadata(&candidate).is_ok_and(|meta| meta.is_file()) {
            return true;
        }
    }
    false
}

#[cfg(not(any(unix, windows)))]
fn is_executable_in_dir(dir: &Path, program: &str) -> bool {
    let candidate = dir.join(program);
    fs::metadata(&candidate).is_ok_and(|meta| meta.is_file())
}

/// Validates `--tool <tool>` and `$ORD_MERGETOOL` (or optional configured
/// `merge.tool_cmd`) up front without creating temporary files or mutating
/// repository state.
pub(crate) fn validate_tool(tool: &str, configured_cmd: Option<&str>) -> Result<(), CliError> {
    let env_template = crate::env::var(MERGETOOL_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let effective_template = env_template.as_deref().or(configured_cmd);
    let dummy = MergePaths {
        base: PathBuf::from("base"),
        current: PathBuf::from("current"),
        other: PathBuf::from("other"),
        output: PathBuf::from("output"),
    };
    let _ = build_launch_spec(tool, effective_template, &dummy)?;
    Ok(())
}

/// Validates a custom merge tool command template (`merge.tool_cmd`) without
/// requiring `$ORD_MERGETOOL` to be set.
pub(crate) fn validate_tool_cmd(cmd: &str) -> Result<(), CliError> {
    let dummy = MergePaths {
        base: PathBuf::from("base"),
        current: PathBuf::from("current"),
        other: PathBuf::from("other"),
        output: PathBuf::from("output"),
    };
    let _ = build_launch_spec("custom", Some(cmd), &dummy)?;
    Ok(())
}

/// Resolves `--tool <tool>` and optional `$ORD_MERGETOOL` into a concrete
/// command and argument vector for `paths`.
pub(crate) fn build_launch_spec(
    tool: &str,
    env_template: Option<&str>,
    paths: &MergePaths,
) -> Result<LaunchSpec, CliError> {
    let trimmed = tool.trim();
    if trimmed.is_empty() {
        return Err(CliError::Resolve(format!(
            "merge tool name cannot be empty; supported presets: {}, or use 'custom'/'env' with ${MERGETOOL_ENV}",
            PRESET_NAMES.join(", ")
        )));
    }

    if let Some(spec) = build_preset_spec(trimmed, paths) {
        return Ok(spec);
    }

    if matches!(trimmed, "custom" | "env") {
        if let Some(template) = env_template.map(str::trim).filter(|s| !s.is_empty()) {
            return parse_template_spec(template, paths);
        }
        return Err(CliError::Resolve(format!(
            "--tool {trimmed} requires ${MERGETOOL_ENV} to be set (for example: ORD_MERGETOOL='mytool $BASE $LOCAL $REMOTE $MERGED')"
        )));
    }

    Err(CliError::Resolve(format!(
        "unknown merge tool '{}'; supported presets: {}, or use 'custom'/'env' with ${MERGETOOL_ENV}",
        escape(trimmed.as_bytes()),
        PRESET_NAMES.join(", ")
    )))
}

fn build_preset_spec(tool: &str, paths: &MergePaths) -> Option<LaunchSpec> {
    let base = paths.base.as_os_str().to_os_string();
    let current = paths.current.as_os_str().to_os_string();
    let other = paths.other.as_os_str().to_os_string();
    let output = paths.output.as_os_str().to_os_string();

    let (program, args): (&str, Vec<OsString>) = match tool {
        "vimdiff" => (
            "vimdiff",
            vec![
                OsString::from("-f"),
                OsString::from("-d"),
                current,
                base,
                other,
                output,
            ],
        ),
        "meld" => (
            "meld",
            vec![
                OsString::from("--auto-merge"),
                current,
                base,
                other,
                OsString::from("--output"),
                output,
            ],
        ),
        "kdiff3" => (
            "kdiff3",
            vec![base, current, other, OsString::from("-o"), output],
        ),
        "code" => (
            "code",
            vec![
                OsString::from("--wait"),
                OsString::from("--merge"),
                other,
                current,
                base,
                output,
            ],
        ),
        "smerge" => (
            "smerge",
            vec![
                OsString::from("mergetool"),
                base,
                current,
                other,
                OsString::from("-o"),
                output,
            ],
        ),
        "opendiff" => (
            "opendiff",
            vec![
                current,
                other,
                OsString::from("-ancestor"),
                base,
                OsString::from("-merge"),
                output,
            ],
        ),
        _ => return None,
    };

    Some(LaunchSpec {
        program: OsString::from(program),
        args,
    })
}

fn parse_template_spec(template: &str, paths: &MergePaths) -> Result<LaunchSpec, CliError> {
    let tokens = tokenize_template(template)?;
    let (program_tok, arg_toks) = tokens
        .split_first()
        .ok_or_else(|| CliError::Resolve(format!("${MERGETOOL_ENV} command template is empty")))?;

    let (program, prog_substituted) = substitute_placeholders(program_tok, paths);
    let mut any_substituted = prog_substituted;
    let mut args = Vec::with_capacity(arg_toks.len());
    for tok in arg_toks {
        let (arg, used) = substitute_placeholders(tok, paths);
        any_substituted |= used;
        args.push(arg);
    }

    if !any_substituted {
        args.push(paths.base.as_os_str().to_os_string());
        args.push(paths.current.as_os_str().to_os_string());
        args.push(paths.other.as_os_str().to_os_string());
        args.push(paths.output.as_os_str().to_os_string());
    }

    Ok(LaunchSpec { program, args })
}

/// Splits a command template into tokens without invoking a shell.
/// Supports single quotes, double quotes, and backslash escapes before quotes,
/// spaces, or backslashes (preserving Windows path separators like `C:\foo`).
fn tokenize_template(input: &str) -> Result<Vec<String>, CliError> {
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
        return Err(CliError::Resolve(format!(
            "unterminated quote in ${MERGETOOL_ENV}"
        )));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn substitute_placeholders(token: &str, paths: &MergePaths) -> (OsString, bool) {
    let replacements: &[(&str, &OsStr)] = &[
        ("${BASE}", paths.base.as_os_str()),
        ("$BASE", paths.base.as_os_str()),
        ("{base}", paths.base.as_os_str()),
        ("${LOCAL}", paths.current.as_os_str()),
        ("$LOCAL", paths.current.as_os_str()),
        ("${CURRENT}", paths.current.as_os_str()),
        ("$CURRENT", paths.current.as_os_str()),
        ("{local}", paths.current.as_os_str()),
        ("{current}", paths.current.as_os_str()),
        ("${REMOTE}", paths.other.as_os_str()),
        ("$REMOTE", paths.other.as_os_str()),
        ("${OTHER}", paths.other.as_os_str()),
        ("$OTHER", paths.other.as_os_str()),
        ("{remote}", paths.other.as_os_str()),
        ("{other}", paths.other.as_os_str()),
        ("${MERGED}", paths.output.as_os_str()),
        ("$MERGED", paths.output.as_os_str()),
        ("${OUTPUT}", paths.output.as_os_str()),
        ("$OUTPUT", paths.output.as_os_str()),
        ("{merged}", paths.output.as_os_str()),
        ("{output}", paths.output.as_os_str()),
    ];

    let mut out = OsString::new();
    let mut rest = token;
    let mut substituted = false;

    while !rest.is_empty() {
        let mut matched = false;
        for &(placeholder, value) in replacements {
            if let Some(after) = rest.strip_prefix(placeholder) {
                out.push(value);
                rest = after;
                substituted = true;
                matched = true;
                break;
            }
        }
        if !matched {
            if let Some(ch) = rest.chars().next() {
                let mut buf = [0u8; 4];
                out.push(ch.encode_utf8(&mut buf));
                rest = rest.get(ch.len_utf8()..).unwrap_or("");
            } else {
                break;
            }
        }
    }

    (out, substituted)
}

/// Extracts the three text sides and an initial conflict-marked output file
/// into a private temporary directory, runs the selected merge tool, validates
/// its exit status and output, and returns the resolved bytes.
///
/// The temporary directory is always removed before this function returns.
pub(crate) fn run_merge_tool(
    tool: &str,
    configured_cmd: Option<&str>,
    repo_path: &[u8],
    base_bytes: &[u8],
    current_bytes: &[u8],
    other_bytes: &[u8],
    initial_output: &[u8],
) -> Result<Vec<u8>, CliError> {
    let env_template = crate::env::var(MERGETOOL_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let effective_template = env_template.as_deref().or(configured_cmd);
    let tmp = TempMergeDir::create()?;
    let ext = safe_extension(repo_path);
    let stem = safe_stem(repo_path);
    let stem = stem.as_deref();
    let paths = MergePaths {
        base: tmp.path().join(temp_file_name(stem, "base", ext)),
        current: tmp.path().join(temp_file_name(stem, "current", ext)),
        other: tmp.path().join(temp_file_name(stem, "other", ext)),
        output: tmp.path().join(temp_file_name(stem, "output", ext)),
    };

    // Validate the tool specification before writing temp files or spawning.
    let spec = build_launch_spec(tool, effective_template, &paths)?;

    write_private_file(&paths.base, base_bytes)?;
    write_private_file(&paths.current, current_bytes)?;
    write_private_file(&paths.other, other_bytes)?;
    write_private_file(&paths.output, initial_output)?;

    let resolved_program = crate::executable::resolve_executable(&spec.program, None)
        .unwrap_or_else(|| PathBuf::from(&spec.program));
    let mut cmd = Command::new(&resolved_program);
    crate::env::apply_to_command(&mut cmd);
    cmd.args(&spec.args)
        .env("BASE", &paths.base)
        .env("LOCAL", &paths.current)
        .env("REMOTE", &paths.other)
        .env("MERGED", &paths.output)
        .env("ORD_MERGE_BASE", &paths.base)
        .env("ORD_MERGE_CURRENT", &paths.current)
        .env("ORD_MERGE_OTHER", &paths.other)
        .env("ORD_MERGE_OUTPUT", &paths.output);

    let status = cmd.status().map_err(|source| {
        CliError::Resolve(format!(
            "failed to launch merge tool '{}': {source}",
            escape(spec.program.as_encoded_bytes())
        ))
    })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::Resolve(format!(
            "merge tool '{}' failed for {} ({detail}); conflict left unresolved",
            escape(tool.as_bytes()),
            escape(repo_path)
        )));
    }

    let resolved = fs::read(&paths.output).map_err(|source| CliError::Io {
        path: paths.output.clone(),
        source,
    })?;

    if merge::contains_conflict_markers(&resolved) {
        return Err(CliError::Resolve(format!(
            "merge tool '{}' left unresolved conflict markers in {}; conflict left unresolved",
            escape(tool.as_bytes()),
            escape(repo_path)
        )));
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_paths() -> MergePaths {
        MergePaths {
            base: PathBuf::from("/tmp/t/base.rs"),
            current: PathBuf::from("/tmp/t/current.rs"),
            other: PathBuf::from("/tmp/t/other.rs"),
            output: PathBuf::from("/tmp/t/output.rs"),
        }
    }

    #[test]
    fn all_builtin_presets_build_expected_arguments() {
        let p = sample_paths();
        for name in PRESET_NAMES {
            let spec = build_launch_spec(name, None, &p).unwrap();
            assert_eq!(spec.program, OsString::from(name));
            assert!(spec.args.contains(&p.base.as_os_str().to_os_string()));
            assert!(spec.args.contains(&p.current.as_os_str().to_os_string()));
            assert!(spec.args.contains(&p.other.as_os_str().to_os_string()));
            assert!(spec.args.contains(&p.output.as_os_str().to_os_string()));
        }
    }

    #[test]
    fn env_template_substitutes_placeholders_and_preserves_quotes() {
        let p = sample_paths();
        let spec = build_launch_spec(
            "custom",
            Some(r#""/my tools/merge" --out=$MERGED $BASE $LOCAL $REMOTE"#),
            &p,
        )
        .unwrap();
        assert_eq!(spec.program, OsString::from("/my tools/merge"));
        assert_eq!(
            spec.args,
            vec![
                OsString::from("--out=/tmp/t/output.rs"),
                OsString::from("/tmp/t/base.rs"),
                OsString::from("/tmp/t/current.rs"),
                OsString::from("/tmp/t/other.rs"),
            ]
        );
    }

    #[test]
    fn env_template_without_placeholders_appends_positional_paths() {
        let p = sample_paths();
        let spec = build_launch_spec("env", Some("/usr/local/bin/mymerge"), &p).unwrap();
        assert_eq!(spec.program, OsString::from("/usr/local/bin/mymerge"));
        assert_eq!(
            spec.args,
            vec![
                OsString::from("/tmp/t/base.rs"),
                OsString::from("/tmp/t/current.rs"),
                OsString::from("/tmp/t/other.rs"),
                OsString::from("/tmp/t/output.rs"),
            ]
        );
    }

    #[test]
    fn unknown_tool_without_env_returns_actionable_error() {
        let p = sample_paths();
        let err = build_launch_spec("no-such-tool", None, &p).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("vimdiff"), "{msg}");
        assert!(msg.contains("ORD_MERGETOOL"), "{msg}");
        assert!(msg.contains("custom"), "{msg}");
    }

    #[test]
    fn unknown_tool_with_env_set_still_fails_fast() {
        let p = sample_paths();
        let err = build_launch_spec("vimdif", Some("/usr/local/bin/mymerge"), &p).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown merge tool 'vimdif'"), "{msg}");
        assert!(msg.contains("custom"), "{msg}");
        assert!(msg.contains("ORD_MERGETOOL"), "{msg}");
    }

    #[test]
    fn custom_and_env_without_env_var_fail_actionably() {
        let p = sample_paths();
        for selector in ["custom", "env"] {
            let err = build_launch_spec(selector, None, &p).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains(selector), "{msg}");
            assert!(msg.contains("ORD_MERGETOOL"), "{msg}");
        }
    }

    #[test]
    fn safe_extension_filters_unsafe_names() {
        assert_eq!(safe_extension(b"src/main.rs"), Some("rs"));
        assert_eq!(safe_extension(b"Makefile"), None);
        assert_eq!(safe_extension(b"foo.tar.gz"), Some("gz"));
        assert_eq!(safe_extension(b"weird.a/b"), None);
        assert_eq!(safe_extension(b"bad.ex!"), None);
    }

    #[test]
    fn safe_stem_and_temp_file_name_include_sanitized_repo_context() {
        assert_eq!(safe_stem(b"src/main.rs").as_deref(), Some("main"));
        assert_eq!(safe_stem(b"Makefile").as_deref(), Some("Makefile"));
        assert_eq!(safe_stem(b"foo.tar.gz").as_deref(), Some("foo_tar"));
        assert_eq!(safe_stem(b"dir/my file!.txt").as_deref(), Some("my_file"));
        assert_eq!(safe_stem(b".gitignore"), None);
        assert_eq!(safe_stem(b"CON.txt"), None);
        assert_eq!(
            temp_file_name(safe_stem(b"src/main.rs").as_deref(), "output", Some("rs")),
            "main.output.rs"
        );
        assert_eq!(
            temp_file_name(safe_stem(b"Makefile").as_deref(), "base", None),
            "Makefile.base"
        );
        assert_eq!(temp_file_name(None, "base", Some("rs")), "base.rs");
    }

    #[test]
    fn valid_tool_selector_matches_presets_custom_and_env() {
        for preset in PRESET_NAMES {
            assert!(is_valid_tool_selector(preset));
        }
        assert!(is_valid_tool_selector("custom"));
        assert!(is_valid_tool_selector("env"));
        assert!(!is_valid_tool_selector(""));
        assert!(!is_valid_tool_selector("unknown"));
    }

    #[test]
    fn resolve_tool_name_respects_priority_and_path_detection() {
        let mut env = crate::test_env::EnvGuard::new();
        let tmp = TempMergeDir::create().unwrap();
        let fake_meld = tmp.path().join("meld");
        write_private_file(&fake_meld, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_meld, fs::Permissions::from_mode(0o755)).unwrap();
        }
        env.set("PATH", tmp.path());

        // 1. Explicit wins over config, env, and PATH.
        assert_eq!(
            resolve_tool_name(Some("kdiff3"), Some("vimdiff"), Some("mytool")).unwrap(),
            "kdiff3"
        );
        // 2. Config wins over env and PATH.
        assert_eq!(
            resolve_tool_name(None, Some("vimdiff"), Some("mytool")).unwrap(),
            "vimdiff"
        );
        // 3. $ORD_MERGETOOL wins over PATH.
        assert_eq!(
            resolve_tool_name(None, None, Some("mytool $BASE $LOCAL $REMOTE $MERGED")).unwrap(),
            "env"
        );
        // 4. PATH auto-detection finds installed preset.
        assert_eq!(resolve_tool_name(None, None, None).unwrap(), "meld");

        // 5. Empty PATH with no config/env fails actionably.
        let empty = TempMergeDir::create().unwrap();
        env.set("PATH", empty.path());
        let err = resolve_tool_name(None, None, None).unwrap_err();
        assert!(err.to_string().contains("no merge tool"), "{err}");
    }

    #[test]
    fn temp_merge_dir_creates_distinct_directories_in_system_temp_and_cleans_up() {
        let first = TempMergeDir::create().unwrap();
        let second = TempMergeDir::create().unwrap();
        assert_ne!(first.path(), second.path());
        assert!(first.path().is_dir());
        assert!(second.path().is_dir());
        assert_eq!(first.path().parent(), Some(std::env::temp_dir().as_path()));
        let first_path = first.path().to_path_buf();
        let second_path = second.path().to_path_buf();
        let prefix = format!("ord-merge-{}-", std::process::id());
        let name = first_path.file_name().unwrap().to_str().unwrap();
        let hex_part = name.strip_prefix(&prefix).unwrap();
        assert_eq!(hex_part.len(), 32);
        assert!(hex_part.bytes().all(|b| b.is_ascii_hexdigit()));
        drop(first);
        drop(second);
        assert!(!first_path.exists());
        assert!(!second_path.exists());
    }
}

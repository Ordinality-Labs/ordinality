//! Interactive editor prompt helper for `ord save` and `ord merge`.
//!
//! Creates a private temporary directory (`0o700` on Unix) and message file
//! (`0o600` on Unix), resolves the editor from `$VISUAL`, `$EDITOR`, layered
//! `core.editor` preferences, colocated Git `core.editor`, and OS `PATH`
//! fallbacks (`notepad.exe`/`notepad` on Windows; `nano`/`vi` on Unix),
//! spawns the editor without a shell, strips `#` comment lines and trims
//! whitespace, and removes the temporary directory on drop.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::private_fs;
use pqvcs_cli_runtime::RunContext;
use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::history::ChangeId;

use crate::display::escape;
use crate::error::CliError;
use crate::prefs::{LayeredPreferences, PrefKey};
use crate::repo::{bad, Repo};

const NO_EDITOR_ERROR: &str = "no editor configured and no default editor found on PATH: \
    run `ord config set --global core.editor <EDITOR>`, set $VISUAL or $EDITOR, or pass -m <MESSAGE>";

/// Scissor line separating the user-editable message from ignored diff context.
pub const SCISSOR_LINE: &str = "# ------------------------ >8 ------------------------";

/// File name inside `.ord/` used to persist an interactive save draft on failure.
pub const LAST_EDITMSG_FILE: &str = "LAST_EDITMSG";

#[cfg(windows)]
const FALLBACK_EDITORS: &[&str] = &["notepad.exe", "notepad"];
#[cfg(not(windows))]
const FALLBACK_EDITORS: &[&str] = &["nano", "vi"];

/// Private temporary directory that cleans itself up on drop.
#[derive(Debug)]
struct TempEditorDir {
    path: PathBuf,
}

impl TempEditorDir {
    fn create() -> Result<Self, CliError> {
        let base_tmp = std::env::temp_dir();
        for _ in 0..16u8 {
            let nonce = ChangeId::random()?.render();
            let dir_name = format!("ord-edit-{}-{nonce}", std::process::id());
            let candidate = base_tmp.join(dir_name);
            match private_fs::create_private_dir(&candidate) {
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
        Err(CliError::Editor(
            "could not create a unique temporary directory for editor".to_owned(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempEditorDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    private_fs::write_private_file(path, bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Writes `message` to `<repo_dir>/LAST_EDITMSG` with private `0o600` permissions
/// on Unix, atomically replacing any existing draft file.
pub fn write_draft_message(repo_dir: &Path, message: &str) -> Result<PathBuf, CliError> {
    let dest = repo_dir.join(LAST_EDITMSG_FILE);
    for _ in 0..16u8 {
        let nonce = ChangeId::random()?.render();
        let tmp = repo_dir.join(format!(
            ".{LAST_EDITMSG_FILE}.tmp-{}-{nonce}",
            std::process::id()
        ));
        match write_private_file(&tmp, message.as_bytes()) {
            Ok(()) => {
                if let Err(source) = rename_with_retry(&tmp, &dest) {
                    let _ = fs::remove_file(&tmp);
                    return Err(CliError::Io { path: dest, source });
                }
                return Ok(dest);
            }
            Err(CliError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(CliError::Editor(
        "could not create a unique temporary file for LAST_EDITMSG".to_owned(),
    ))
}

/// Removes a persisted draft message file, ignoring `NotFound`.
pub fn remove_draft_message(path: &Path) -> Result<(), CliError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Resolved command and arguments to spawn for the user's editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorCommand {
    /// Executable program name or path.
    pub program: OsString,
    /// Arguments passed before the target file path.
    pub args: Vec<OsString>,
}

/// Guard-validated editor handle produced only by [`resolve_interactive_editor_for_repo`].
///
/// The inner [`EditorCommand`] is private so callers cannot construct an
/// `InteractiveEditor` without passing [`RunContext::require_interactive_editor`]
/// guards (`--json`, `--non-interactive`, `ORD_NON_INTERACTIVE`, active agent
/// runs, and terminal / explicit editor checks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveEditor {
    command: EditorCommand,
}

impl InteractiveEditor {
    /// Returns the underlying resolved [`EditorCommand`].
    pub fn command(&self) -> &EditorCommand {
        &self.command
    }
}

/// Resolves the interactive editor for `repo` using the precedence chain:
/// 1. `$VISUAL`
/// 2. `$EDITOR`
/// 3. Repository-local `core.editor` in `<repo_dir>/preferences`
/// 4. User-global `core.editor` in user preferences
/// 5. Colocated Git `core.editor` (read-only, without writing `config-cache`)
/// 6. OS `PATH` fallbacks (`notepad.exe`/`notepad` on Windows; `nano`/`vi` on Unix)
fn resolve_editor_for_repo(repo: &Repo) -> Result<EditorCommand, CliError> {
    let visual = crate::env::var("VISUAL").ok();
    if let Some(raw) = non_empty_trimmed(visual.as_deref()) {
        return parse_editor_command(raw, "$VISUAL");
    }
    let editor = crate::env::var("EDITOR").ok();
    if let Some(raw) = non_empty_trimmed(editor.as_deref()) {
        return parse_editor_command(raw, "$EDITOR");
    }

    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    if let Some(raw) = non_empty_trimmed(prefs.configured_get(&PrefKey::CoreEditor).map(|(v, _)| v))
    {
        return parse_editor_command(raw, "core.editor");
    }

    let git_editor = read_colocated_git_editor(repo);
    resolve_editor_from_layers(
        None,
        None,
        None,
        None,
        git_editor.as_deref(),
        find_fallback_editor,
    )
}

/// Returns whether an explicit editor is configured via `$VISUAL`, `$EDITOR`,
/// repository/global `core.editor`, or colocated Git `core.editor`.
fn has_explicit_editor(repo: &Repo) -> Result<bool, CliError> {
    let has_env = |var: &str| {
        crate::env::var(var)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    };
    if has_env("VISUAL") || has_env("EDITOR") {
        return Ok(true);
    }
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    if non_empty_trimmed(prefs.configured_get(&PrefKey::CoreEditor).map(|(v, _)| v)).is_some() {
        return Ok(true);
    }
    Ok(non_empty_trimmed(read_colocated_git_editor(repo).as_deref()).is_some())
}

/// Resolves a guard-validated interactive editor for `repo` while enforcing
/// [`RunContext::require_interactive_editor`] guards.
///
/// Always fails fast with [`CliError::InteractiveRequired`] whenever `--json`,
/// `--non-interactive`, `ORD_NON_INTERACTIVE`, or an active agent run is set,
/// even if `$VISUAL`, `$EDITOR`, or `core.editor` is configured.
///
/// When non-interactive mode and `--json` are not enforced and
/// `stdin_is_terminal` is `false`, an explicitly configured editor (`$VISUAL`,
/// `$EDITOR`, `core.editor`, or colocated Git `core.editor`) is still permitted
/// so scripted workflows continue to work; otherwise returns
/// [`CliError::InteractiveRequired`].
pub fn resolve_interactive_editor_for_repo(
    repo: &Repo,
    ctx: &RunContext,
    stdin_is_terminal: bool,
    command: &str,
    hint: &str,
) -> Result<InteractiveEditor, CliError> {
    let explicit = if ctx.is_json() || ctx.is_non_interactive_enforced() || stdin_is_terminal {
        false
    } else {
        has_explicit_editor(repo)?
    };
    if let Err(err) = ctx.require_interactive_editor(stdin_is_terminal, explicit, command) {
        return Err(CliError::interactive_required(err.to_string(), hint));
    }
    let command = resolve_editor_for_repo(repo)?;
    Ok(InteractiveEditor { command })
}

/// Resolves a guard-validated editor for workflows that support scripted
/// `$VISUAL`/`$EDITOR`/`core.editor` automation under `--json` (such as
/// `ord rebase -i --json`), enforcing
/// [`RunContext::require_scripted_or_interactive_editor`].
pub fn resolve_scripted_or_interactive_editor_for_repo(
    repo: &Repo,
    ctx: &RunContext,
    stdin_is_terminal: bool,
    command: &str,
    hint: &str,
) -> Result<InteractiveEditor, CliError> {
    let explicit = if ctx.is_non_interactive_enforced() || (!ctx.is_json() && stdin_is_terminal) {
        false
    } else {
        has_explicit_editor(repo)?
    };
    if let Err(err) =
        ctx.require_scripted_or_interactive_editor(stdin_is_terminal, explicit, command)
    {
        return Err(CliError::interactive_required(err.to_string(), hint));
    }
    let command = resolve_editor_for_repo(repo)?;
    Ok(InteractiveEditor { command })
}

/// Resolves the interactive editor without a repository context (`$VISUAL`,
/// `$EDITOR`, global `core.editor`, then OS `PATH` fallbacks).
#[cfg(test)]
fn resolve_editor_command() -> Result<EditorCommand, CliError> {
    let visual = crate::env::var("VISUAL").ok();
    let editor = crate::env::var("EDITOR").ok();
    let prefs = LayeredPreferences::load(None)?;
    let global_pref = prefs.global().get(&PrefKey::CoreEditor);
    resolve_editor_from_layers(
        visual.as_deref(),
        editor.as_deref(),
        None,
        global_pref,
        None,
        find_fallback_editor,
    )
}

/// Validates a `core.editor` preference value using the non-shell tokenizer.
pub fn validate_editor_value(value: &str) -> Result<(), CliError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(bad("core.editor", "editor command cannot be empty"));
    }
    let tokens = tokenize_command(trimmed, "core.editor")
        .map_err(|err| bad("core.editor", &err.to_string()))?;
    let Some((program, _)) = tokens.split_first() else {
        return Err(bad("core.editor", "editor command cannot be empty"));
    };
    if program.is_empty() {
        return Err(bad("core.editor", "editor program cannot be empty"));
    }
    Ok(())
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn read_colocated_git_editor(repo: &Repo) -> Option<String> {
    pqvcs_cli_bridge_api::read_colocated_git_editor(repo)
}

fn find_fallback_editor() -> Option<PathBuf> {
    FALLBACK_EDITORS
        .iter()
        .find_map(|name| crate::executable::find_on_path(OsStr::new(name)))
}

fn resolve_editor_from_layers(
    visual: Option<&str>,
    editor: Option<&str>,
    local_pref: Option<&str>,
    global_pref: Option<&str>,
    git_editor: Option<&str>,
    probe_fallback: impl FnOnce() -> Option<PathBuf>,
) -> Result<EditorCommand, CliError> {
    let chosen = non_empty_trimmed(visual)
        .map(|value| ("$VISUAL", value))
        .or_else(|| non_empty_trimmed(editor).map(|value| ("$EDITOR", value)))
        .or_else(|| non_empty_trimmed(local_pref).map(|value| ("core.editor", value)))
        .or_else(|| non_empty_trimmed(global_pref).map(|value| ("core.editor", value)))
        .or_else(|| non_empty_trimmed(git_editor).map(|value| ("git core.editor", value)));

    if let Some((source_label, raw)) = chosen {
        return parse_editor_command(raw, source_label);
    }

    if let Some(path) = probe_fallback() {
        return Ok(EditorCommand {
            program: path.into_os_string(),
            args: Vec::new(),
        });
    }

    Err(CliError::Editor(NO_EDITOR_ERROR.to_owned()))
}

fn parse_editor_command(raw: &str, source_label: &str) -> Result<EditorCommand, CliError> {
    let tokens = tokenize_command(raw, source_label)?;
    let (program, rest) = tokens
        .split_first()
        .filter(|(program, _)| !program.is_empty())
        .ok_or_else(|| CliError::Editor(NO_EDITOR_ERROR.to_owned()))?;

    Ok(EditorCommand {
        program: OsString::from(program),
        args: rest.iter().map(OsString::from).collect(),
    })
}

/// Splits an editor command string into tokens without invoking a shell,
/// delegating to the platform-aware shared tokenizer in `pqvcs-cli-core`.
fn tokenize_command(input: &str, var_name: &str) -> Result<Vec<String>, CliError> {
    pqvcs_cli_core::command_tokens::tokenize_command(input).map_err(|err| match err {
        pqvcs_cli_core::command_tokens::CommandTokenizeError::UnterminatedSingleQuote
        | pqvcs_cli_core::command_tokens::CommandTokenizeError::UnterminatedDoubleQuote => {
            CliError::Editor(format!("unterminated quote in {var_name}"))
        }
    })
}

/// Truncates at [`SCISSOR_LINE`], strips `#` comment lines, and trims
/// leading/trailing whitespace. Returns an error if the resulting description
/// is empty.
pub fn parse_edited_message(raw: &str) -> Result<String, CliError> {
    let mut kept = Vec::new();
    for line in raw.lines() {
        if line == SCISSOR_LINE {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        kept.push(line);
    }
    let cleaned = kept.join("\n");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err(CliError::Editor(
            "aborting due to empty description".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Writes `initial_template` to a private temporary file named `filename`,
/// launches `spec`, and returns the raw edited file contents.
///
/// The caller must obtain `spec` from [`resolve_interactive_editor_for_repo`]
/// and release any repository lock before calling this function.
pub fn prompt_raw_with(
    spec: &InteractiveEditor,
    filename: &str,
    initial_template: &str,
) -> Result<String, CliError> {
    let command = spec.command();
    let tmp = TempEditorDir::create()?;
    let file_path = tmp.path().join(filename);
    write_private_file(&file_path, initial_template.as_bytes())?;

    let mut cmd =
        crate::executable::command_for_script(&command.program, None).map_err(|source| {
            CliError::Editor(format!(
                "failed to launch editor '{}': {source}",
                escape(command.program.as_encoded_bytes())
            ))
        })?;
    cmd.args(&command.args).arg(&file_path);

    let status = cmd.status().map_err(|source| {
        CliError::Editor(format!(
            "failed to launch editor '{}': {source}",
            escape(command.program.as_encoded_bytes())
        ))
    })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::Editor(format!(
            "editor '{}' failed ({detail}); aborting",
            escape(command.program.as_encoded_bytes())
        )));
    }

    fs::read_to_string(&file_path).map_err(|source| CliError::Io {
        path: file_path,
        source,
    })
}

/// Writes `initial_template` to a private temporary file, launches `spec`,
/// and returns the cleaned description.
///
/// The caller must obtain `spec` from [`resolve_interactive_editor_for_repo`]
/// and release any repository lock before calling this function.
pub fn prompt_message_with(
    spec: &InteractiveEditor,
    initial_template: &str,
) -> Result<String, CliError> {
    let raw = prompt_raw_with(spec, "ORD_EDITMSG", initial_template)?;
    parse_edited_message(&raw)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod guard_tests;

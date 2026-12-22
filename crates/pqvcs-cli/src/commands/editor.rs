//! Interactive editor prompt helper for `ord save` and `ord merge`.
//!
//! Creates a private temporary directory (`0o700` on Unix) and message file
//! (`0o600` on Unix), resolves `$VISUAL` then `$EDITOR` through
//! [`crate::env::var`], spawns the editor with [`crate::env::apply_to_command`],
//! strips `#` comment lines and trims whitespace, and removes the temporary
//! directory on drop.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_kernel::history::ChangeId;

use crate::display::escape;
use crate::error::CliError;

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

/// Resolved command and arguments to spawn for the user's editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EditorCommand {
    pub(crate) program: OsString,
    pub(crate) args: Vec<OsString>,
}

/// Resolves `$VISUAL` first, then `$EDITOR`, into a program and argument list.
pub(crate) fn resolve_editor_command() -> Result<EditorCommand, CliError> {
    let visual = crate::env::var("VISUAL").ok();
    let editor = crate::env::var("EDITOR").ok();
    resolve_editor_from(visual.as_deref(), editor.as_deref())
}

fn resolve_editor_from(
    visual: Option<&str>,
    editor: Option<&str>,
) -> Result<EditorCommand, CliError> {
    let chosen = visual
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|value| ("VISUAL", value))
        .or_else(|| {
            editor
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|value| ("EDITOR", value))
        });

    let Some((var_name, raw)) = chosen else {
        return Err(CliError::Editor(
            "no editor configured: set $VISUAL or $EDITOR, or pass -m <MESSAGE>".to_owned(),
        ));
    };

    let tokens = tokenize_command(raw, var_name)?;
    let (program, rest) = tokens.split_first().ok_or_else(|| {
        CliError::Editor(
            "no editor configured: set $VISUAL or $EDITOR, or pass -m <MESSAGE>".to_owned(),
        )
    })?;

    Ok(EditorCommand {
        program: OsString::from(program),
        args: rest.iter().map(OsString::from).collect(),
    })
}

/// Splits an editor command string into tokens without invoking a shell.
/// Supports single quotes, double quotes, and backslash escapes before quotes,
/// spaces, or backslashes (preserving Windows path separators like `C:\foo`).
fn tokenize_command(input: &str, var_name: &str) -> Result<Vec<String>, CliError> {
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
        return Err(CliError::Editor(format!(
            "unterminated quote in ${var_name}"
        )));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Strips `#` comment lines and trims leading/trailing whitespace.
/// Returns an error if the resulting description is empty.
pub(crate) fn parse_edited_message(raw: &str) -> Result<String, CliError> {
    let mut kept = Vec::new();
    for line in raw.lines() {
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

/// Writes `initial_template` to a private temporary file, launches `$VISUAL`
/// or `$EDITOR`, and returns the cleaned description.
///
/// The caller must release any repository write lock before calling this
/// function.
pub(crate) fn prompt_message(initial_template: &str) -> Result<String, CliError> {
    let spec = resolve_editor_command()?;
    let tmp = TempEditorDir::create()?;
    let msg_path = tmp.path().join("ORD_EDITMSG");
    write_private_file(&msg_path, initial_template.as_bytes())?;

    let mut cmd = Command::new(&spec.program);
    crate::env::apply_to_command(&mut cmd);
    cmd.args(&spec.args).arg(&msg_path);

    let status = cmd.status().map_err(|source| {
        CliError::Editor(format!(
            "failed to launch editor '{}': {source}",
            escape(spec.program.as_encoded_bytes())
        ))
    })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::Editor(format!(
            "editor '{}' failed ({detail}); aborting",
            escape(spec.program.as_encoded_bytes())
        )));
    }

    let raw = fs::read_to_string(&msg_path).map_err(|source| CliError::Io {
        path: msg_path,
        source,
    })?;
    parse_edited_message(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvGuard;

    #[test]
    fn parse_edited_message_strips_comments_and_trims_whitespace() {
        let raw =
            "\n  Add interactive prompts  \n\n# Comment line\nDetails here.\n# Another comment\n\n";
        assert_eq!(
            parse_edited_message(raw).unwrap(),
            "Add interactive prompts  \n\nDetails here."
        );
    }

    #[test]
    fn parse_edited_message_rejects_empty_or_comment_only_input() {
        assert!(matches!(
            parse_edited_message(""),
            Err(CliError::Editor(msg)) if msg.contains("empty description")
        ));
        assert!(matches!(
            parse_edited_message("   \n# comment\n\t\n# another\n"),
            Err(CliError::Editor(msg)) if msg.contains("empty description")
        ));
    }

    #[test]
    fn resolve_editor_prefers_visual_then_editor_and_errors_when_unset() {
        let spec = resolve_editor_from(Some("code --wait"), Some("vi")).unwrap();
        assert_eq!(spec.program, OsString::from("code"));
        assert_eq!(spec.args, vec![OsString::from("--wait")]);

        let spec = resolve_editor_from(Some("   "), Some("nano -w")).unwrap();
        assert_eq!(spec.program, OsString::from("nano"));
        assert_eq!(spec.args, vec![OsString::from("-w")]);

        let spec = resolve_editor_from(None, Some("\"my editor\" --flag 'a b'")).unwrap();
        assert_eq!(spec.program, OsString::from("my editor"));
        assert_eq!(
            spec.args,
            vec![OsString::from("--flag"), OsString::from("a b")]
        );

        let err = resolve_editor_from(None, None).unwrap_err();
        assert!(err.to_string().contains("$EDITOR"), "{err}");
        assert!(err.to_string().contains("-m"), "{err}");

        let err = resolve_editor_from(Some("   "), Some("")).unwrap_err();
        assert!(err.to_string().contains("$VISUAL"), "{err}");

        let err = resolve_editor_from(Some("vim 'unterminated"), None).unwrap_err();
        assert!(err.to_string().contains("unterminated quote"), "{err}");
    }

    #[test]
    fn resolve_editor_command_reads_thread_local_env_overrides() {
        let mut guard = EnvGuard::new();
        guard.remove("VISUAL");
        guard.set("EDITOR", "ed -s");
        let spec = resolve_editor_command().unwrap();
        assert_eq!(spec.program, OsString::from("ed"));
        assert_eq!(spec.args, vec![OsString::from("-s")]);

        guard.set("VISUAL", "hx");
        let spec = resolve_editor_command().unwrap();
        assert_eq!(spec.program, OsString::from("hx"));
        assert!(spec.args.is_empty());

        guard.remove("VISUAL");
        guard.remove("EDITOR");
        assert!(resolve_editor_command().is_err());
    }

    #[test]
    fn temp_editor_dir_removes_itself_on_drop() {
        let dir_path;
        let file_path;
        {
            let tmp = TempEditorDir::create().unwrap();
            dir_path = tmp.path().to_path_buf();
            file_path = dir_path.join("ORD_EDITMSG");
            write_private_file(&file_path, b"# hello\n").unwrap();
            assert!(dir_path.is_dir());
            assert!(file_path.is_file());
        }
        assert!(!dir_path.exists());
        assert!(!file_path.exists());
    }
}

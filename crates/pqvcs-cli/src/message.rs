//! Shared description resolution and interactive editor support for
//! `ord save` and `ord describe`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::wc::tree::{flatten, EmptyDirs};

/// Maximum attempts to create a unique private temporary file.
const TEMP_FILE_TRIES: u32 = 16;

/// Whether both standard input and standard output are connected to a terminal.
pub fn is_interactive() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

/// Resolves an explicit description from `-m` or `-F` (with `-F -` reading
/// standard input). Returns `Ok(None)` when neither flag was supplied.
pub fn read_explicit(
    message: Option<&str>,
    file: Option<&Path>,
    allow_empty_message: bool,
) -> Result<Option<Vec<u8>>, CliError> {
    let raw = if let Some(text) = message {
        text.as_bytes().to_vec()
    } else if let Some(path) = file {
        read_message_file(path)?
    } else {
        return Ok(None);
    };
    Ok(Some(validate_message(raw, allow_empty_message)?))
}

/// Opens the configured interactive editor (`$VISUAL`, `$EDITOR`, or platform
/// fallback) on a private temporary file pre-populated with `initial` and
/// `#`-prefixed status hints, then cleans and validates the result.
///
/// Callers must NOT hold the repository write lock while calling this function.
pub fn edit_message(
    initial: &[u8],
    change_id: &ChangeId,
    changed_paths: &[String],
    allow_empty_message: bool,
) -> Result<Vec<u8>, CliError> {
    if !is_interactive() {
        return Err(CliError::EmptyMessage);
    }
    let editor = resolve_editor();
    let template = render_template(initial, change_id, changed_paths);
    let raw = run_editor_on_temp_file(&editor, &template)?;
    let cleaned = clean_editor_message(&raw);
    validate_message(cleaned, allow_empty_message)
}

/// Computes `#`-comment status hint lines listing paths added, modified, or
/// deleted between `parent_tree_id` (or an empty tree) and `current_tree_id`.
pub fn changed_path_hints(
    store: &dyn ObjectStore,
    parent_tree_id: Option<&ObjectId>,
    current_tree_id: &ObjectId,
) -> Result<Vec<String>, CliError> {
    let parent_tree = match parent_tree_id {
        Some(id) => Tree::decode(&store.get(id)?).map_err(KernelError::from)?,
        None => Tree::empty(),
    };
    let current_tree = Tree::decode(&store.get(current_tree_id)?).map_err(KernelError::from)?;
    let mut parent_entries = BTreeMap::new();
    flatten(
        store,
        &parent_tree,
        &mut parent_entries,
        None,
        EmptyDirs::Omit,
    )?;
    let mut current_entries = BTreeMap::new();
    flatten(
        store,
        &current_tree,
        &mut current_entries,
        None,
        EmptyDirs::Omit,
    )?;

    let paths: BTreeSet<Vec<u8>> = parent_entries
        .keys()
        .chain(current_entries.keys())
        .cloned()
        .collect();
    let mut hints = Vec::new();
    for path in paths {
        let before = parent_entries.get(&path);
        let after = current_entries.get(&path);
        let escaped = escape(&path);
        match (before, after) {
            (None, Some(_)) => hints.push(format!("added {escaped}")),
            (Some(_), None) => hints.push(format!("deleted {escaped}")),
            (Some(old), Some(new)) if old.kind != new.kind || old.target != new.target => {
                hints.push(format!("modified {escaped}"));
            }
            _ => {}
        }
    }
    Ok(hints)
}

/// Strips `#`-prefixed comment lines and trims trailing blank lines from an
/// editor buffer while preserving internal blank lines and multi-line text.
pub fn clean_editor_message(raw: &[u8]) -> Vec<u8> {
    let mut lines: Vec<&[u8]> = raw
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| line.first() != Some(&b'#'))
        .collect();
    while lines
        .last()
        .is_some_and(|line| line.iter().all(u8::is_ascii_whitespace))
    {
        lines.pop();
    }
    let mut out = Vec::new();
    for (idx, line) in lines.into_iter().enumerate() {
        if idx > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(line);
    }
    out
}

/// Resolves the editor command from `$VISUAL`, then `$EDITOR`, then the
/// platform fallback (`vi` on Unix, `notepad` on Windows).
pub fn resolve_editor() -> OsString {
    for var in ["VISUAL", "EDITOR"] {
        if let Some(val) = crate::env::var_os(var) {
            if !val.is_empty() {
                return val;
            }
        }
    }
    default_editor()
}

#[cfg(unix)]
fn default_editor() -> OsString {
    OsString::from("vi")
}

#[cfg(windows)]
fn default_editor() -> OsString {
    OsString::from("notepad")
}

fn validate_message(bytes: Vec<u8>, allow_empty_message: bool) -> Result<Vec<u8>, CliError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        if allow_empty_message {
            Ok(Vec::new())
        } else {
            Err(CliError::EmptyMessage)
        }
    } else {
        Ok(bytes)
    }
}

fn read_message_file(path: &Path) -> Result<Vec<u8>, CliError> {
    if path == Path::new("-") {
        let mut buf = Vec::new();
        io::stdin()
            .lock()
            .read_to_end(&mut buf)
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard input>"),
                source,
            })?;
        return Ok(buf);
    }
    fs::read(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_template(initial: &[u8], change_id: &ChangeId, changed_paths: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    if !initial.is_empty() {
        out.extend_from_slice(initial);
        if initial.last() != Some(&b'\n') {
            out.push(b'\n');
        }
        out.push(b'\n');
    } else {
        out.push(b'\n');
    }
    out.extend_from_slice(
        b"# Please enter the description for your change. Lines starting\n\
          # with '#' will be ignored, and an empty message aborts the command.\n\
          #\n",
    );
    out.extend_from_slice(format!("# Change: {}\n", change_id.render()).as_bytes());
    if !changed_paths.is_empty() {
        out.extend_from_slice(b"#\n# Changes:\n");
        for line in changed_paths {
            out.extend_from_slice(format!("#   {line}\n").as_bytes());
        }
    }
    out
}

/// Removes the temporary editor file when dropped.
struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_private_temp_file(contents: &[u8]) -> Result<TempFileGuard, CliError> {
    let dir = std::env::temp_dir();
    for _ in 0..TEMP_FILE_TRIES {
        let suffix = ChangeId::random()?.render();
        let path = dir.join(format!("ord-msg-{suffix}.txt"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut file) => {
                let guard = TempFileGuard(path.clone());
                file.write_all(contents)
                    .and_then(|()| file.flush())
                    .map_err(|source| CliError::Io { path, source })?;
                return Ok(guard);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(CliError::Io { path, source }),
        }
    }
    Err(CliError::Io {
        path: dir,
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a unique temporary message file",
        ),
    })
}

fn run_editor_on_temp_file(editor: &OsString, template: &[u8]) -> Result<Vec<u8>, CliError> {
    let guard = create_private_temp_file(template)?;
    let status = spawn_editor(editor, &guard.0)?;
    if !status.success() {
        return Err(CliError::Editor(format!("exited with {status}")));
    }
    fs::read(&guard.0).map_err(|source| CliError::Io {
        path: guard.0.clone(),
        source,
    })
}

#[cfg(unix)]
fn spawn_editor(editor: &OsString, path: &Path) -> Result<std::process::ExitStatus, CliError> {
    let mut cmd = match editor.to_str() {
        Some(editor_str) => {
            let mut sh = Command::new("sh");
            sh.arg("-c")
                .arg(format!("{editor_str} \"$1\""))
                .arg("ord-editor")
                .arg(path);
            sh
        }
        None => {
            let mut direct = Command::new(editor);
            direct.arg(path);
            direct
        }
    };
    crate::env::apply_to_command(&mut cmd);
    cmd.status()
        .map_err(|e| CliError::Editor(format!("could not start editor: {e}")))
}

#[cfg(windows)]
fn spawn_editor(editor: &OsString, path: &Path) -> Result<std::process::ExitStatus, CliError> {
    let mut cmd = match editor.to_str() {
        Some(editor_str) if editor_str.contains(char::is_whitespace) => {
            let mut shell = Command::new("cmd");
            shell.arg("/C").arg(editor_str).arg(path);
            shell
        }
        _ => {
            let mut direct = Command::new(editor);
            direct.arg(path);
            direct
        }
    };
    crate::env::apply_to_command(&mut cmd);
    cmd.status()
        .map_err(|e| CliError::Editor(format!("could not start editor: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvGuard;

    #[test]
    fn clean_editor_message_strips_comments_and_trailing_blank_lines() {
        let raw =
            b"Title line\n\nBody paragraph 1.\nBody line 2.\n\n# comment\n#   added a.txt\n\n";
        assert_eq!(
            clean_editor_message(raw),
            b"Title line\n\nBody paragraph 1.\nBody line 2."
        );
    }

    #[test]
    fn clean_editor_message_handles_crlf_and_comment_only() {
        assert_eq!(
            clean_editor_message(b"Subject\r\n\r\nBody\r\n# hint\r\n\r\n"),
            b"Subject\n\nBody"
        );
        assert_eq!(
            clean_editor_message(b"\n# only comments\n   \n# more\n"),
            b""
        );
    }

    #[test]
    fn resolve_editor_prefers_visual_then_editor_then_fallback() {
        let mut guard = EnvGuard::new();
        guard.remove("VISUAL");
        guard.remove("EDITOR");
        assert_eq!(resolve_editor(), default_editor());

        guard.set("EDITOR", "nano -w");
        assert_eq!(resolve_editor(), OsString::from("nano -w"));

        guard.set("VISUAL", "code --wait");
        assert_eq!(resolve_editor(), OsString::from("code --wait"));

        guard.set("VISUAL", "");
        assert_eq!(resolve_editor(), OsString::from("nano -w"));
    }

    #[test]
    fn read_explicit_validates_empty_messages() {
        assert_eq!(read_explicit(None, None, false).unwrap(), None);
        assert_eq!(
            read_explicit(Some("hello\nworld"), None, false).unwrap(),
            Some(b"hello\nworld".to_vec())
        );
        assert!(matches!(
            read_explicit(Some(""), None, false),
            Err(CliError::EmptyMessage)
        ));
        assert!(matches!(
            read_explicit(Some("  \n\t "), None, false),
            Err(CliError::EmptyMessage)
        ));
        assert_eq!(
            read_explicit(Some(""), None, true).unwrap(),
            Some(Vec::new())
        );
    }

    #[test]
    fn render_template_includes_initial_and_escaped_hints() {
        let id = ChangeId::random().unwrap();
        let rendered = render_template(b"Old title", &id, &["added foo.txt".to_owned()]);
        let text = String::from_utf8(rendered).unwrap();
        assert!(text.starts_with("Old title\n\n# Please enter"));
        assert!(text.contains(&format!("# Change: {}\n", id.render())));
        assert!(text.contains("#   added foo.txt\n"));
    }
}

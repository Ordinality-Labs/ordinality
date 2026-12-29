//! In-process dynamic shell completion support without mutating process-global
//! environment variables or working directory.

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap_complete::env::Shells;

use super::{build_completion_command, classify_completion_scope};

thread_local! {
    static COMPLETION_CWD: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

struct CompletionCwdGuard(Option<PathBuf>);

impl CompletionCwdGuard {
    fn enter(cwd: &Path) -> Self {
        let prev = COMPLETION_CWD.with(|slot| slot.replace(Some(cwd.to_path_buf())));
        Self(prev)
    }
}

impl Drop for CompletionCwdGuard {
    fn drop(&mut self) {
        let prev = self.0.take();
        COMPLETION_CWD.with(|slot| {
            slot.replace(prev);
        });
    }
}

pub(super) fn completion_cwd() -> Option<PathBuf> {
    COMPLETION_CWD
        .with(|slot| slot.borrow().clone())
        .or_else(|| std::env::current_dir().ok())
}

/// In-process counterpart to [`super::try_handle_env_completion`] that reads
/// `COMPLETE`, `_CLAP_COMPLETE_INDEX`, and `_CLAP_IFS` from thread-local test
/// env overrides and resolves repositories against `cwd` without mutating
/// process-global environment variables or working directory.
pub(in crate::cli) fn try_handle_env_completion_in_process(
    raw_args: &[OsString],
    cwd: &Path,
    stdout: &mut Vec<u8>,
) -> bool {
    let Some(val) = pqvcs_cli_core::env::var_os("COMPLETE") else {
        return false;
    };
    if val.is_empty() || val == OsStr::new("0") {
        return false;
    }
    let complete_index = pqvcs_cli_core::env::var_os("_CLAP_COMPLETE_INDEX");
    let scope = classify_completion_scope(raw_args, &val, complete_index.as_deref());
    let _cwd_guard = CompletionCwdGuard::enter(cwd);
    let mut cmd = build_completion_command(scope);
    cmd.build();

    let mut args: Vec<OsString> = raw_args.to_vec();
    let completer = if args.is_empty() {
        OsString::from("ord")
    } else {
        args.remove(0)
    };
    let escape_index = args
        .iter()
        .position(|a| *a == "--")
        .map(|i| i.saturating_add(1))
        .unwrap_or(args.len());
    args.drain(0..escape_index);

    let shells = Shells::builtins();
    let shell_key = Path::new(&val)
        .file_stem()
        .and_then(|s| s.to_str())
        .or_else(|| val.to_str())
        .unwrap_or_default();
    let Some(shell) = shells.completer(shell_key) else {
        return true;
    };
    if args.is_empty() {
        let completer_str = completer.to_string_lossy();
        let _ = shell.write_registration("COMPLETE", "ord", "ord", &completer_str, stdout);
        return true;
    }

    let ifs = pqvcs_cli_core::env::var("_CLAP_IFS").ok();
    let shell_name = shell.name();
    let index: usize = if matches!(shell_name, "fish" | "powershell") {
        args.len().saturating_sub(1)
    } else {
        complete_index
            .as_deref()
            .and_then(|v| v.to_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or_default()
    };
    if shell_name == "zsh" && args.len() == index {
        args.push(OsString::new());
    }
    let Ok(completions) = clap_complete::engine::complete(&mut cmd, args, index, Some(cwd)) else {
        return true;
    };
    match shell_name {
        "bash" | "elvish" => {
            for (i, candidate) in completions.iter().enumerate() {
                if i != 0 {
                    let _ = write!(stdout, "{}", ifs.as_deref().unwrap_or("\n"));
                }
                let _ = write!(stdout, "{}", candidate.get_value().to_string_lossy());
            }
        }
        "fish" | "powershell" => {
            for candidate in &completions {
                let _ = write!(stdout, "{}", candidate.get_value().to_string_lossy());
                if let Some(help) = candidate.get_help() {
                    let _ = write!(
                        stdout,
                        "\t{}",
                        help.to_string().lines().next().unwrap_or_default()
                    );
                }
                let _ = writeln!(stdout);
            }
        }
        "zsh" => {
            for (i, candidate) in completions.iter().enumerate() {
                if i != 0 {
                    let _ = write!(stdout, "{}", ifs.as_deref().unwrap_or("\n"));
                }
                let val = candidate
                    .get_value()
                    .to_string_lossy()
                    .replace('\\', "\\\\")
                    .replace(':', "\\:");
                let _ = write!(stdout, "{val}");
                if let Some(help) = candidate.get_help() {
                    let help_line = help
                        .to_string()
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .replace('\\', "\\\\");
                    let _ = write!(stdout, ":{help_line}");
                }
            }
        }
        _ => {}
    }
    true
}

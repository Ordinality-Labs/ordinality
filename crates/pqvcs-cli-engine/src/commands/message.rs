//! Shared message composer for `-m`/`--message`, `-F`/`--file`, `commit.template`,
//! `--trailer`, and `-s`/`--signoff` across `ord save`, `ord describe`,
//! `ord squash`, and `ord merge`.

use std::fs::{self, File};
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

pub use pqvcs_cli_runtime::message::MessageArgs;
use pqvcs_cli_runtime::RunContext;

use crate::error::CliError;
use crate::prefs::{LayeredPreferences, PrefKey};
use crate::repo::Repo;

/// Maximum byte size accepted when reading `-F`/`--file`, stdin (`-F -`), or
/// `commit.template` files (1 MiB).
const MAX_MESSAGE_FILE_BYTES: u64 = 1024 * 1024;

/// Reads the explicit message source from `args` (`-m`/`--message`, `-F <PATH>`,
/// or `-F -` from `input`), returning `Ok(None)` if neither `-m` nor `-F` was
/// supplied.
pub fn read_message_source(
    args: &MessageArgs,
    ctx: &RunContext,
    input: &mut dyn BufRead,
) -> Result<Option<String>, CliError> {
    args.validate(false, "")?;
    if let Some(msg) = &args.message {
        return Ok(Some(msg.clone()));
    }
    let Some(path) = &args.file else {
        return Ok(None);
    };
    let raw = if path == Path::new("-") {
        read_bounded_utf8_stream(input, "message from stdin (-F -)")?
    } else {
        let resolved = if path.is_absolute() {
            path.clone()
        } else {
            ctx.external_dir().join(path)
        };
        read_bounded_utf8_file(&resolved, "message file")?
    };
    Ok(Some(raw.trim_end_matches(['\r', '\n']).to_owned()))
}

/// Validates `--trailer` arguments and resolves `-s`/`--signoff` from layered
/// `user.name`/`user.email` preferences or read-only colocated Git config.
pub fn resolve_trailers(args: &MessageArgs, repo: &Repo) -> Result<Vec<String>, CliError> {
    let mut trailers =
        Vec::with_capacity(args.trailer.len().saturating_add(usize::from(args.signoff)));
    for raw in &args.trailer {
        trailers.push(pqvcs_cli_core::trailers::parse_trailer(raw)?);
    }
    if args.signoff {
        let (name, email) = resolve_signoff_identity(repo)?;
        trailers.push(format!("Signed-off-by: {name} <{email}>"));
    }
    Ok(trailers)
}

/// Composes `base` with formatted `trailers` using standard Git trailer
/// paragraph spacing and deduplication.
pub fn compose_message(base: &str, trailers: &[String]) -> String {
    pqvcs_cli_core::trailers::append_trailers_str(base, trailers)
}

/// Resolves and reads the configured `commit.template` file for `repo` using
/// precedence: local `commit.template` > global `commit.template` > read-only
/// colocated Git `commit.template`.
pub fn resolve_commit_template_for_repo(repo: &Repo) -> Result<Option<String>, CliError> {
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    let pref_path = non_empty_trimmed(prefs.local().get(&PrefKey::CommitTemplate))
        .or_else(|| non_empty_trimmed(prefs.global().get(&PrefKey::CommitTemplate)))
        .map(expand_tilde_pref_path);

    let raw_path = match pref_path {
        Some(path) => path,
        None => match pqvcs_cli_bridge_api::read_colocated_git_commit_template(repo) {
            Some(path) => path,
            None => return Ok(None),
        },
    };

    let resolved = if raw_path.is_absolute() {
        raw_path
    } else {
        repo.root().join(raw_path)
    };
    let text = read_bounded_utf8_file(&resolved, "commit template")?;
    Ok(Some(text))
}

fn resolve_signoff_identity(repo: &Repo) -> Result<(String, String), CliError> {
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    let mut name = non_empty_trimmed(prefs.local().get(&PrefKey::UserName))
        .or_else(|| non_empty_trimmed(prefs.global().get(&PrefKey::UserName)))
        .map(str::to_owned);
    let mut email = non_empty_trimmed(prefs.local().get(&PrefKey::UserEmail))
        .or_else(|| non_empty_trimmed(prefs.global().get(&PrefKey::UserEmail)))
        .map(str::to_owned);

    if (name.is_none() || email.is_none())
        && let Some((git_name, git_email)) = pqvcs_cli_bridge_api::read_colocated_git_identity(repo)
    {
        if name.is_none() {
            name = non_empty_trimmed(git_name.as_deref()).map(str::to_owned);
        }
        if email.is_none() {
            email = non_empty_trimmed(git_email.as_deref()).map(str::to_owned);
        }
    }

    let (Some(name), Some(email)) = (name, email) else {
        return Err(CliError::Editor(
            "cannot add Signed-off-by trailer: user.name and user.email must be configured \
             (run `ord config set --global user.name <NAME>` and `ord config set --global user.email <EMAIL>`)"
                .to_owned(),
        ));
    };
    if name.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0'))
        || email.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0'))
    {
        return Err(CliError::Editor(
            "cannot add Signed-off-by trailer: user.name and user.email cannot contain newlines or NUL bytes"
                .to_owned(),
        ));
    }
    Ok((name, email))
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn expand_tilde_pref_path(raw: &str) -> PathBuf {
    let home = crate::env::var_os("HOME").or_else(|| crate::env::var_os("USERPROFILE"));
    if raw == "~"
        && let Some(home) = home
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = home
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

fn read_bounded_utf8_file(path: &Path, label: &str) -> Result<String, CliError> {
    let meta = fs::metadata(path).map_err(|source| {
        CliError::Editor(format!(
            "failed to read {label} '{}': {source}",
            path.display()
        ))
    })?;
    if meta.is_dir() {
        return Err(CliError::Editor(format!(
            "failed to read {label} '{}': path is a directory",
            path.display()
        )));
    }
    let mut file = File::open(path).map_err(|source| {
        CliError::Editor(format!(
            "failed to read {label} '{}': {source}",
            path.display()
        ))
    })?;
    read_bounded_utf8_stream(&mut file, &format!("{label} '{}'", path.display()))
}

fn read_bounded_utf8_stream(reader: &mut dyn Read, label: &str) -> Result<String, CliError> {
    let limit = MAX_MESSAGE_FILE_BYTES.saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Editor(format!("failed to read {label}: {source}")))?;
    if bytes.len() as u64 > MAX_MESSAGE_FILE_BYTES {
        return Err(CliError::Editor(format!(
            "{label} exceeds maximum supported size ({MAX_MESSAGE_FILE_BYTES} bytes)"
        )));
    }
    String::from_utf8(bytes).map_err(|_| CliError::Editor(format!("{label} is not valid UTF-8")))
}

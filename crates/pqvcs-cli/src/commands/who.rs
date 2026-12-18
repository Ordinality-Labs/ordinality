//! `ord who [[-r REV] [-n N] <path>]` (Requirements 15.4, 15.5).
//!
//! Takes the repository's shared lock and takes no Snapshot.
//!
//! - Without a path: this computer's Device_Key: its full Key_ID, the
//!   Repository's Profile, the key's algorithm ID and the Key_Store location,
//!   and the Run_ID when run inside an Agent_Run. It never creates a key.
//! - With a path: the Revisions along first parents from `-r` (default `@`)
//!   where that path's Tree_Entry changed, newest first, each with its signer
//!   and description. The path is read relative to the current directory, `..`
//!   is resolved by name without looking at the disk, and the path itself need
//!   not exist.
//!
//! Names and descriptions are untrusted bytes and are shown through
//! [`escape`] (Requirement 18.3).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::crypto::Profile;
use pqvcs_keystore::KeyStore;

use super::log::{
    device_algorithm, device_key, io_err, open_index, print, warn_unreadable_key, Listing,
};
use super::tree_path::{self, TreeEntry};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::keys::AGENT_RUN_VAR;
use crate::repo::{LockMode, Repo};
use crate::revset;

/// Arguments of `ord who`.
#[derive(Debug, Args)]
pub struct WhoArgs {
    /// Start searching from this revision instead of `@` (requires `<PATH>`).
    #[arg(short = 'r', long = "revision", value_name = "REV", requires = "path")]
    pub revision: Option<String>,
    /// Show at most this many matching revisions (requires `<PATH>`).
    #[arg(short = 'n', requires = "path")]
    pub count: Option<u64>,
    /// Show who changed this path, instead of this computer's key.
    pub path: Option<PathBuf>,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Shows the device key, or who changed a path (Requirements 15.4, 15.5).
pub fn who(args: &WhoArgs) -> Result<(), CliError> {
    let cwd = std::env::current_dir().map_err(|e| io_err(PathBuf::from("."), e))?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let text = if args.json {
        match &args.path {
            None => key_report_json(&repo)?,
            Some(path) => path_report_json(&repo, &cwd, path, args.revision.as_deref(), limit)?,
        }
    } else {
        match &args.path {
            None => key_report(&repo)?,
            Some(path) => path_report(&repo, &cwd, path, args.revision.as_deref(), limit)?,
        }
    };
    print(&text)
}

/// The Device_Key, one `name: value` line each.
fn key_report(repo: &Repo) -> Result<String, CliError> {
    let store = KeyStore::device_default()?;
    let config = repo.config();
    let (key_id, alg) = match device_key(repo, &store)? {
        Some((id, alg)) => (hex::encode(id.as_bytes()), alg),
        None => (
            "none yet (ord creates it when it first records a change)".to_owned(),
            device_algorithm(config.profile),
        ),
    };
    let profile = match config.profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    };
    let mut out = String::new();
    let _ = writeln!(out, "Key_ID:    {key_id}");
    let _ = writeln!(out, "Profile:   {profile}");
    let _ = writeln!(out, "Algorithm: {}", escape(alg.id()));
    let _ = writeln!(out, "Key store: {}", store.describe());
    if let Some(run) = agent_run() {
        let _ = writeln!(out, "Run_ID:    {run}");
    }
    Ok(out)
}

fn key_report_json(repo: &Repo) -> Result<String, CliError> {
    let store = KeyStore::device_default()?;
    let config = repo.config();
    let (key_id, alg) = match device_key(repo, &store)? {
        Some((id, alg)) => (Some(hex::encode(id.as_bytes())), alg),
        None => (None, device_algorithm(config.profile)),
    };
    let profile = match config.profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    };
    Ok(json::success(
        "who",
        Json::Object(vec![
            ("mode", Json::text("key")),
            ("key_id", Json::optional_text(key_id)),
            ("profile", Json::text(profile)),
            ("algorithm", Json::text(escape(alg.id()))),
            ("key_store", Json::text(store.describe())),
            ("run_id", Json::optional_text(agent_run())),
        ]),
    ))
}

/// The Run_ID of the Agent_Run this process runs in: the 32 hex digits of
/// `ORD_AGENT_RUN`, lowercase. A value that isn't one is not shown.
fn agent_run() -> Option<String> {
    let value = std::env::var_os(AGENT_RUN_VAR)?;
    let text = value.to_str()?;
    let valid = text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| text.to_ascii_lowercase())
}

/// How a Revision changed the path against its first parent.
fn change_name(here: &TreeEntry, before: &TreeEntry) -> &'static str {
    match (here, before) {
        (Some(_), None) => "added",
        (None, _) => "deleted",
        (Some(_), Some(_)) => "changed",
    }
}

/// Revisions where `path` changed, newest first.
fn path_report(
    repo: &Repo,
    cwd: &Path,
    path: &Path,
    revision: Option<&str>,
    limit: usize,
) -> Result<String, CliError> {
    let names = tree_path::repo_names(repo.root(), cwd, path)?;
    let idx = open_index(repo)?;
    let mut listing = Listing::open(repo, &idx, warn_unreadable_key)?;
    let mut out = String::new();
    let mut id = match revision {
        Some(expr) => revset::resolve(repo, &idx, expr)?,
        None => match listing.view()? {
            Some(view) => view.working_copy,
            None => return Ok(out),
        },
    };
    if limit == 0 {
        return Ok(out);
    }

    let mut change = listing.change(&id)?;
    let mut here = tree_path::lookup(repo, &change.tree, &names)?;
    let mut matched = 0usize;
    loop {
        let parent = match change.parents.first() {
            Some(parent_id) => {
                let parent = listing.change(parent_id)?;
                let entry = tree_path::lookup(repo, &parent.tree, &names)?;
                Some((parent_id.clone(), parent, entry))
            }
            None => None,
        };
        let before = parent.as_ref().and_then(|(_, _, entry)| entry.clone());
        if here != before {
            let row = listing.revision_row(&id, &change);
            let _ = writeln!(out, "{} {row}", change_name(&here, &before));
            matched = matched.saturating_add(1);
            if matched >= limit {
                break;
            }
        }
        match parent {
            Some((parent_id, parent_change, entry)) => {
                id = parent_id;
                change = parent_change;
                here = entry;
            }
            None => break,
        }
    }
    if out.is_empty() {
        let shown = names
            .iter()
            .map(|n| escape(n))
            .collect::<Vec<_>>()
            .join("/");
        let _ = writeln!(out, "no revision changed {shown}");
    }
    Ok(out)
}
fn path_report_json(
    repo: &Repo,
    cwd: &Path,
    path: &Path,
    revision: Option<&str>,
    limit: usize,
) -> Result<String, CliError> {
    let names = tree_path::repo_names(repo.root(), cwd, path)?;
    let shown = names
        .iter()
        .map(|n| escape(n))
        .collect::<Vec<_>>()
        .join("/");
    let idx = open_index(repo)?;
    let mut listing = Listing::open(repo, &idx, warn_unreadable_key)?;
    let mut entries = Vec::new();
    let view = listing.view()?;
    let mut id = match revision {
        Some(expr) => revset::resolve(repo, &idx, expr)?,
        None => match &view {
            Some(view) => view.working_copy.clone(),
            None => {
                return Ok(json::success(
                    "who",
                    Json::Object(vec![
                        ("mode", Json::text("path")),
                        ("path", Json::text(shown)),
                        ("entries", Json::Array(entries)),
                    ]),
                ));
            }
        },
    };
    if limit == 0 {
        return Ok(json::success(
            "who",
            Json::Object(vec![
                ("mode", Json::text("path")),
                ("path", Json::text(shown)),
                ("entries", Json::Array(entries)),
            ]),
        ));
    }

    let working_copy = view.map(|v| v.working_copy);
    let mut change = listing.change(&id)?;
    let mut here = tree_path::lookup(repo, &change.tree, &names)?;
    loop {
        let parent = match change.parents.first() {
            Some(parent_id) => {
                let parent = listing.change(parent_id)?;
                let entry = tree_path::lookup(repo, &parent.tree, &names)?;
                Some((parent_id.clone(), parent, entry))
            }
            None => None,
        };
        let before = parent.as_ref().and_then(|(_, _, entry)| entry.clone());
        if here != before {
            let is_wc = working_copy.as_ref() == Some(&id);
            let revision = listing.revision_json(&id, &change, is_wc);
            entries.push(Json::Object(vec![
                ("action", Json::text(change_name(&here, &before))),
                ("revision", revision),
            ]));
            if entries.len() >= limit {
                break;
            }
        }
        match parent {
            Some((parent_id, parent_change, entry)) => {
                id = parent_id;
                change = parent_change;
                here = entry;
            }
            None => break,
        }
    }
    Ok(json::success(
        "who",
        Json::Object(vec![
            ("mode", Json::text("path")),
            ("path", Json::text(shown)),
            ("entries", Json::Array(entries)),
        ]),
    ))
}

//! `ord who [<path>]` (Requirements 15.4, 15.5).
//!
//! Takes the repository's shared lock and takes no Snapshot.
//!
//! - Without a path: this computer's Device_Key: its full Key_ID, the
//!   Repository's Profile, the key's algorithm ID and the Key_Store location,
//!   and the Run_ID when run inside an Agent_Run. It never creates a key.
//! - With a path: the Revisions along first parents of the
//!   Working_Copy_Change where that path's Tree_Entry changed, newest first,
//!   each with its signer and description. The path is read relative to the
//!   current directory, `..` is resolved by name without looking at the disk,
//!   and the path itself need not exist.
//!
//! Names and descriptions are untrusted bytes and are shown through
//! [`escape`] (Requirement 18.3).

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io;
use std::path::{Component, Path, PathBuf};

use clap::Args;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::log::{
    device_algorithm, device_key, io_err, open_index, print, warn_unreadable_key, Listing,
};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::keys::AGENT_RUN_VAR;
use crate::repo::{LockMode, Repo};

/// Arguments of `ord who`.
#[derive(Debug, Args)]
pub struct WhoArgs {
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
    let text = if args.json {
        match &args.path {
            None => key_report_json(&repo)?,
            Some(path) => path_report_json(&repo, &cwd, path)?,
        }
    } else {
        match &args.path {
            None => key_report(&repo)?,
            Some(path) => path_report(&repo, &cwd, path)?,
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

/// What a Tree holds at a path: its kind and target. `None` when nothing is
/// there.
type Entry = Option<(EntryKind, ObjectId)>;

/// How a Revision changed the path against its first parent.
fn change_name(here: &Entry, before: &Entry) -> &'static str {
    match (here, before) {
        (Some(_), None) => "added",
        (None, _) => "deleted",
        (Some(_), Some(_)) => "changed",
    }
}

/// Revisions where `path` changed, newest first.
fn path_report(repo: &Repo, cwd: &Path, path: &Path) -> Result<String, CliError> {
    let names = repo_names(repo.root(), cwd, path)?;
    let idx = open_index(repo)?;
    let mut listing = Listing::open(repo, &idx, warn_unreadable_key)?;
    let mut out = String::new();
    let Some(view) = listing.view()? else {
        return Ok(out);
    };

    let mut id = view.working_copy;
    let mut change = listing.change(&id)?;
    let mut here = lookup(repo, &change.tree, &names)?;
    loop {
        let parent = match change.parents.first() {
            Some(parent_id) => {
                let parent = listing.change(parent_id)?;
                let entry = lookup(repo, &parent.tree, &names)?;
                Some((parent_id.clone(), parent, entry))
            }
            None => None,
        };
        let before = parent.as_ref().and_then(|(_, _, entry)| entry.clone());
        if here != before {
            let row = listing.revision_row(&id, &change);
            let _ = writeln!(out, "{} {row}", change_name(&here, &before));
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

fn path_report_json(repo: &Repo, cwd: &Path, path: &Path) -> Result<String, CliError> {
    let names = repo_names(repo.root(), cwd, path)?;
    let shown = names
        .iter()
        .map(|n| escape(n))
        .collect::<Vec<_>>()
        .join("/");
    let idx = open_index(repo)?;
    let mut listing = Listing::open(repo, &idx, warn_unreadable_key)?;
    let mut entries = Vec::new();
    let Some(view) = listing.view()? else {
        return Ok(json::success(
            "who",
            Json::Object(vec![
                ("mode", Json::text("path")),
                ("path", Json::text(shown)),
                ("entries", Json::Array(entries)),
            ]),
        ));
    };

    let mut id = view.working_copy;
    let mut change = listing.change(&id)?;
    let mut here = lookup(repo, &change.tree, &names)?;
    let mut is_working_copy = true;
    loop {
        let parent = match change.parents.first() {
            Some(parent_id) => {
                let parent = listing.change(parent_id)?;
                let entry = lookup(repo, &parent.tree, &names)?;
                Some((parent_id.clone(), parent, entry))
            }
            None => None,
        };
        let before = parent.as_ref().and_then(|(_, _, entry)| entry.clone());
        if here != before {
            let revision = listing.revision_json(&id, &change, is_working_copy);
            entries.push(Json::Object(vec![
                ("action", Json::text(change_name(&here, &before))),
                ("revision", revision),
            ]));
        }
        is_working_copy = false;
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

/// The entry at `names` below the Tree `root`. An empty `names` is the root
/// itself, as a directory. A name that isn't there, or that sits below
/// something that isn't a directory, is `None`.
fn lookup(repo: &Repo, root: &ObjectId, names: &[Vec<u8>]) -> Result<Entry, CliError> {
    let mut tree_id = root.clone();
    let mut names = names.iter();
    let mut is_root = true;
    loop {
        let Some(name) = names.next() else {
            return Ok(Some((EntryKind::Directory, tree_id)));
        };
        let bytes = repo.store().get(&tree_id)?;
        let tree = match Tree::decode(&bytes) {
            Ok(tree) => tree,
            // A directory entry whose target is another kind of object is a
            // kind mismatch, which reads as nothing there (Requirement 3.6).
            Err(_) if !is_root && !has_tree_tag(&bytes) => return Ok(None),
            // Anything tagged as a Tree that doesn't decode is a damaged
            // object, not a deleted path (Requirement 18.2).
            Err(e) => return Err(KernelError::from(e).into()),
        };
        is_root = false;
        let Some(entry) = tree.get(name) else {
            return Ok(None);
        };
        if names.len() == 0 {
            return Ok(Some((entry.kind, entry.target.clone())));
        }
        if entry.kind != EntryKind::Directory {
            return Ok(None);
        }
        tree_id = entry.target.clone();
    }
}

/// Whether `bytes` start with the Tree domain tag.
fn has_tree_tag(bytes: &[u8]) -> bool {
    bytes
        .strip_prefix(Tree::TAG.name().as_bytes())
        .is_some_and(|rest| rest.first() == Some(&0))
}

/// The path's components below the Working_Copy root, as the names a Tree
/// uses. `..` and `.` are resolved by name; a path that leaves the root, or
/// holds a name that isn't valid UTF-8 on Windows, is an error.
fn repo_names(root: &Path, cwd: &Path, path: &Path) -> Result<Vec<Vec<u8>>, CliError> {
    let outside = || {
        io_err(
            path.to_path_buf(),
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is outside the repository",
            ),
        )
    };
    let joined = std::path::absolute(cwd.join(path)).map_err(|e| io_err(path.to_path_buf(), e))?;
    let target = normalize(&joined).ok_or_else(outside)?;
    let root = normalize(root).ok_or_else(outside)?;
    let relative = target.strip_prefix(&root).map_err(|_| outside())?;
    relative
        .components()
        .map(|c| match c {
            Component::Normal(name) => name_bytes(name).ok_or_else(|| {
                io_err(
                    path.to_path_buf(),
                    io::Error::new(io::ErrorKind::InvalidInput, "name is not valid UTF-8"),
                )
            }),
            _ => Err(outside()),
        })
        .collect()
}

/// `path` with `.` removed and each `..` cancelling the name before it, or
/// `None` if a `..` would go above the root.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    Some(out)
}

/// A file name as the bytes a Tree stores: the OS bytes on Unix, UTF-8 on
/// Windows (Requirement 10.6).
#[cfg(unix)]
fn name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(name.as_bytes().to_vec())
}

/// See the Unix version.
#[cfg(not(unix))]
fn name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    name.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(root: &str, cwd: &str, path: &str) -> Result<Vec<String>, CliError> {
        repo_names(Path::new(root), Path::new(cwd), Path::new(path)).map(|v| {
            v.into_iter()
                .map(|n| String::from_utf8(n).unwrap())
                .collect()
        })
    }

    #[test]
    fn paths_are_read_from_the_current_directory() {
        let root = std::env::temp_dir().join("sor-who-root");
        let sub = root.join("sub");
        let (root, sub) = (root.to_str().unwrap(), sub.to_str().unwrap());
        assert_eq!(names(root, sub, "a/b").unwrap(), ["sub", "a", "b"]);
        assert_eq!(names(root, sub, "../a").unwrap(), ["a"]);
        assert_eq!(names(root, sub, "./a/../b").unwrap(), ["sub", "b"]);
        assert_eq!(names(root, root, ".").unwrap(), Vec::<String>::new());
        assert_eq!(names(root, sub, "..").unwrap(), Vec::<String>::new());
        assert_eq!(names(root, root, "x/").unwrap(), ["x"]);
    }

    #[test]
    fn paths_outside_the_root_are_errors() {
        let root = std::env::temp_dir().join("sor-who-root");
        let sub = root.join("sub");
        let (root, sub) = (root.to_str().unwrap(), sub.to_str().unwrap());
        assert!(names(root, sub, "../..").is_err());
        assert!(names(root, root, "../x").is_err());
        let sibling = format!("{root}-other");
        assert!(names(root, root, &sibling).is_err());
    }
}

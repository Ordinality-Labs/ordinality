//! `ord rescue list` and `ord rescue dismiss`, plus local dismissal state
//! stored in `.sor/dismissed-rescues`.
//!
//! Dismissal only hides acknowledged rescues from `ord status`. It never
//! modifies the signed `Operation_Log`, so dismissed rescues remain visible
//! in `ord rescue list`, `ord log --ops`, and `ord restore --from`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::{change_prefix, escape, format_rescue_summary};
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{flush_dir, LockMode, Repo};
use crate::revset::MIN_CHANGE_PREFIX;
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs};

/// The local dismissal state file name in `.sor`.
pub const DISMISSED_FILE_NAME: &str = "dismissed-rescues";

/// Most candidates listed when a rescue `Change_ID` prefix is ambiguous.
const MAX_CANDIDATES: usize = 5;

/// Commands for inspecting or dismissing rescue revisions.
#[derive(Debug, Subcommand)]
pub enum RescueCommand {
    /// List all historical rescue revisions.
    List,
    /// Dismiss one or all rescues from `ord status`.
    Dismiss(DismissArgs),
}

/// Arguments of `ord rescue dismiss`.
#[derive(Debug, Args)]
pub struct DismissArgs {
    /// Rescue `Change_ID` prefix to dismiss.
    #[arg(
        value_name = "CHANGE_ID",
        required_unless_present = "all",
        conflicts_with = "all"
    )]
    pub change: Option<String>,
    /// Dismiss all rescues from `ord status`.
    #[arg(long)]
    pub all: bool,
}

/// A historical rescue entry reconstructed from the signed `Operation_Log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescueEntry {
    /// The rescue revision's `Change_ID`.
    pub change_id: ChangeId,
    /// Number of entries changed between the pre-rescue tree and the rescue tree.
    pub file_count: usize,
}

/// Local set of rescue `Change_ID`s dismissed from `ord status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DismissedRescues {
    ids: BTreeSet<ChangeId>,
}

impl DismissedRescues {
    /// The path to `.sor/dismissed-rescues` in `repo`.
    pub fn path(repo: &Repo) -> PathBuf {
        repo.dir().join(DISMISSED_FILE_NAME)
    }

    /// Loads `.sor/dismissed-rescues`. A missing file is an empty set; a
    /// malformed file is an error.
    pub fn load(repo: &Repo) -> Result<Self, CliError> {
        Self::load_from(&Self::path(repo))
    }

    /// [`load`](Self::load) from an explicit file path.
    pub fn load_from(file: &Path) -> Result<Self, CliError> {
        let bytes = match fs::read(file) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => return Err(io_err(file, source)),
        };
        let text = std::str::from_utf8(&bytes).map_err(|source| {
            io_err(
                file,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("corrupt {DISMISSED_FILE_NAME}: {source}"),
                ),
            )
        })?;
        let mut ids = BTreeSet::new();
        for line in text.lines() {
            let id = parse_change_id(line).ok_or_else(|| {
                io_err(
                    file,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("corrupt {DISMISSED_FILE_NAME}: invalid Change_ID entry"),
                    ),
                )
            })?;
            ids.insert(id);
        }
        Ok(Self { ids })
    }

    /// Writes `.sor/dismissed-rescues` atomically via temp file + `sync_all` +
    /// `rename` + directory flush. Callers must hold `LockMode::Write`.
    pub fn save(&self, repo: &Repo) -> Result<(), CliError> {
        self.save_to(repo.dir())
    }

    /// [`save`](Self::save) into the directory `dir`.
    pub fn save_to(&self, dir: &Path) -> Result<(), CliError> {
        let mut encoded = String::new();
        for id in &self.ids {
            encoded.push_str(&id.render());
            encoded.push('\n');
        }
        let random = hex::encode(ChangeId::random()?.0);
        let temp = dir.join(format!(
            "{DISMISSED_FILE_NAME}.tmp-{}-{random}",
            std::process::id()
        ));
        let target = dir.join(DISMISSED_FILE_NAME);
        let written = File::create_new(&temp)
            .and_then(|mut f| {
                f.write_all(encoded.as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| fs::rename(&temp, &target));
        if let Err(source) = written {
            let _ = fs::remove_file(&temp);
            return Err(io_err(&target, source));
        }
        flush_dir(dir)
    }

    /// Returns whether `id` has been dismissed from `ord status`.
    pub fn contains(&self, id: &ChangeId) -> bool {
        self.ids.contains(id)
    }

    /// Marks `id` as dismissed. Returns `true` if it was newly inserted.
    pub fn insert(&mut self, id: ChangeId) -> bool {
        self.ids.insert(id)
    }
}

/// Runs an `ord rescue` subcommand.
pub fn rescue(command: &RescueCommand) -> Result<(), CliError> {
    match command {
        RescueCommand::List => list(),
        RescueCommand::Dismiss(args) => dismiss(args),
    }
}

fn list() -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;
    let dismissed = DismissedRescues::load(&repo)?;
    let entries = collect_rescues(&repo, &idx)?;
    if entries.is_empty() {
        return super::save::write_stdout("no rescues\n");
    }
    let mut out = String::new();
    for entry in &entries {
        out.push_str(&format_rescue_summary(entry.file_count, &entry.change_id));
        if dismissed.contains(&entry.change_id) {
            out.push_str(" [dismissed]");
        }
        out.push('\n');
    }
    super::save::write_stdout(&out)
}

fn dismiss(args: &DismissArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    let (idx, _) = OpIndex::open(&repo)?;
    let entries = collect_rescues(&repo, &idx)?;
    let mut dismissed = DismissedRescues::load(&repo)?;

    if args.all {
        let mut newly_dismissed = 0usize;
        for entry in &entries {
            if dismissed.insert(entry.change_id) {
                newly_dismissed = newly_dismissed.saturating_add(1);
            }
        }
        dismissed.save(&repo)?;
        let line = if newly_dismissed == 0 {
            "no active rescues to dismiss\n".to_owned()
        } else {
            let noun = if newly_dismissed == 1 {
                "rescue"
            } else {
                "rescues"
            };
            format!("dismissed {newly_dismissed} {noun}\n")
        };
        return super::save::write_stdout(&line);
    }

    let prefix = args.change.as_deref().unwrap_or("");
    let matched = resolve_rescue_prefix(&entries, prefix)?;
    let newly_dismissed = dismissed.insert(matched);
    dismissed.save(&repo)?;
    let short = change_prefix(&matched);
    let line = if newly_dismissed {
        format!("dismissed rescue {short}\n")
    } else {
        format!("rescue {short} is already dismissed\n")
    };
    super::save::write_stdout(&line)
}

/// Collects all historical rescues recorded in `idx`, in operation log order.
pub(crate) fn collect_rescues(repo: &Repo, idx: &OpIndex) -> Result<Vec<RescueEntry>, CliError> {
    let mut out = Vec::new();
    for op in idx.ops().iter().filter(|op| op.op_type == op_type::RESCUE) {
        for revision in &op.created {
            let change = load_change(repo, revision)?;
            let file_count = match &op.input_view {
                Some(input_view) => {
                    let before_view = load_view(repo, input_view)?;
                    rescued_file_count(repo, &before_view, &change)?
                }
                None => 0,
            };
            out.push(RescueEntry {
                change_id: change.id,
                file_count,
            });
        }
    }
    Ok(out)
}

/// Counts entries that differ between `before_view`'s working-copy tree and
/// `rescue_change`'s tree.
pub(crate) fn rescued_file_count(
    repo: &Repo,
    before_view: &View,
    rescue_change: &Change,
) -> Result<usize, CliError> {
    let before_change = load_change(repo, &before_view.working_copy)?;
    let before_tree = load_tree(repo, &before_change.tree)?;
    let rescue_tree = load_tree(repo, &rescue_change.tree)?;
    let mut before = BTreeMap::new();
    flatten(
        repo.store(),
        &before_tree,
        &mut before,
        None,
        EmptyDirs::Omit,
    )?;
    let mut after = BTreeMap::new();
    flatten(
        repo.store(),
        &rescue_tree,
        &mut after,
        None,
        EmptyDirs::Omit,
    )?;
    Ok(changed_entry_count(&before, &after))
}

fn changed_entry_count(
    before: &BTreeMap<Vec<u8>, Entry>,
    after: &BTreeMap<Vec<u8>, Entry>,
) -> usize {
    let paths: BTreeSet<Vec<u8>> = before.keys().chain(after.keys()).cloned().collect();
    paths
        .iter()
        .filter(|path| before.get(path.as_slice()) != after.get(path.as_slice()))
        .count()
}

fn resolve_rescue_prefix(entries: &[RescueEntry], prefix: &str) -> Result<ChangeId, CliError> {
    let escaped = escape(prefix.as_bytes());
    let Some(nibbles) = ChangeId::parse_prefix(prefix) else {
        return Err(CliError::UnknownRevision(escaped));
    };
    if nibbles.len() < MIN_CHANGE_PREFIX {
        return Err(CliError::UnknownRevision(escaped));
    }
    let mut matches: Vec<ChangeId> = Vec::new();
    for entry in entries {
        let digits = entry.change_id.0.iter().flat_map(|b| [b >> 4, b & 0x0f]);
        if digits.zip(&nibbles).all(|(a, b)| a == *b) && !matches.contains(&entry.change_id) {
            matches.push(entry.change_id);
        }
    }
    match matches.as_slice() {
        [one] => Ok(*one),
        [] => Err(CliError::UnknownRevision(escaped)),
        many => Err(CliError::AmbiguousRevision {
            prefix: escaped,
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(ChangeId::render)
                .collect(),
        }),
    }
}

fn parse_change_id(line: &str) -> Option<ChangeId> {
    let nibbles = ChangeId::parse_prefix(line)?;
    if nibbles.len() != ChangeId::LEN.saturating_mul(2) {
        return None;
    }
    let mut bytes = [0u8; ChangeId::LEN];
    let (chunks, _) = nibbles.as_chunks::<2>();
    for (slot, &[hi, lo]) in bytes.iter_mut().zip(chunks) {
        *slot = (hi << 4) | lo;
    }
    Some(ChangeId(bytes))
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_tree(repo: &Repo, id: &ObjectId) -> Result<Tree, CliError> {
    Ok(Tree::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dismissed_rescues_round_trip_and_fail_closed_on_corrupt_file() {
        let unique = hex::encode(ChangeId::random().unwrap().0);
        let dir = env::temp_dir().join(format!(
            "ord-dismissed-rescues-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(DISMISSED_FILE_NAME);
        assert_eq!(
            DismissedRescues::load_from(&file).unwrap(),
            DismissedRescues::default()
        );

        let first = ChangeId([0x12; 16]);
        let second = ChangeId([0xab; 16]);
        let mut state = DismissedRescues::default();
        assert!(state.insert(first));
        assert!(!state.insert(first));
        assert!(state.insert(second));
        state.save_to(&dir).unwrap();

        let loaded = DismissedRescues::load_from(&file).unwrap();
        assert!(loaded.contains(&first));
        assert!(loaded.contains(&second));
        assert!(!loaded.contains(&ChangeId([0x00; 16])));

        fs::write(&file, b"not-a-change-id\n").unwrap();
        assert!(DismissedRescues::load_from(&file).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_rescue_prefix_matches_unique_and_rejects_unknown_or_ambiguous() {
        let a = ChangeId([0x11; 16]);
        let mut b_bytes = [0x11; 16];
        b_bytes[15] = 0x22;
        let b = ChangeId(b_bytes);
        let entries = vec![
            RescueEntry {
                change_id: a,
                file_count: 1,
            },
            RescueEntry {
                change_id: b,
                file_count: 2,
            },
        ];

        assert_eq!(resolve_rescue_prefix(&entries, &a.render()).unwrap(), a);
        assert!(matches!(
            resolve_rescue_prefix(&entries, &a.render()[..8]),
            Err(CliError::AmbiguousRevision { .. })
        ));
        assert!(matches!(
            resolve_rescue_prefix(&entries, "zzz"),
            Err(CliError::UnknownRevision(_))
        ));
        assert!(matches!(
            resolve_rescue_prefix(&entries, "zzzzzzzz"),
            Err(CliError::UnknownRevision(_))
        ));
    }
}

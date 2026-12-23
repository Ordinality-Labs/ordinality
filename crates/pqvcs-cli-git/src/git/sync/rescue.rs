//! Staged Git tree rescue into an Ordinality Change during index updates.

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::git::{GitId, GitLink, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::attributes::Attributes;
use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::convert::{self, AttributeScratch, Smudged};
use super::super::objects::{parse_tree, CatFile, GitTreeEntry};
use super::{
    current_view, fault, print_warning, store_in, write_marker, Marker, MarkerRescue,
    RESCUE_DESCRIPTION,
};
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::is_hfs_repository_alias;
use pqvcs_cli_core::wc::tree::TreeBudget;
use pqvcs_cli_core::CliError;

fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

fn join_path(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

struct RescueFrame {
    parent_name: Option<Vec<u8>>,
    prefix: Vec<u8>,
    depth: usize,
    entries: std::vec::IntoIter<GitTreeEntry>,
    converted: Vec<TreeEntry>,
}

pub(super) struct RescueTreeImporter<'a> {
    pub(super) repo: &'a Repo,
    pub(super) store: &'a dyn ObjectStore,
    pub(super) git: &'a Git,
    pub(super) cfg: &'a GitConfig,
    pub(super) attrs: &'a Attributes,
    pub(super) reader: &'a mut CatFile,
    pub(super) scratch: AttributeScratch,
    pub(super) warnings: Vec<String>,
}

impl RescueTreeImporter<'_> {
    fn object(&mut self, id: &GitId, expected: GitObjectType) -> Result<Vec<u8>, CliError> {
        match self.reader.read(id)? {
            Some((kind, body)) if kind == expected => Ok(body),
            Some(_) => Err(CliError::GitData(
                "unexpected object type in staged Git tree",
            )),
            None => Err(CliError::GitData("staged Git tree object is missing")),
        }
    }

    fn enter_directory(
        &mut self,
        budget: &mut TreeBudget,
        parent_name: Option<Vec<u8>>,
        id: &GitId,
        prefix: Vec<u8>,
        depth: usize,
    ) -> Result<RescueFrame, CliError> {
        let body = self.object(id, GitObjectType::Tree)?;
        let entries = parse_tree(self.cfg.object_format, &body)?;
        budget.enter_raw(
            depth,
            prefix.len(),
            entries.iter().map(|entry| entry.name.len()),
        )?;
        Ok(RescueFrame {
            parent_name,
            prefix,
            depth,
            entries: entries.into_iter(),
            converted: Vec::new(),
        })
    }

    pub(super) fn tree(&mut self, id: &GitId, prefix: &[u8]) -> Result<ObjectId, CliError> {
        let mut budget = TreeBudget::default();
        let initial_depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        let root = self.enter_directory(&mut budget, None, id, prefix.to_vec(), initial_depth)?;
        let mut stack = vec![root];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty staged Git tree rescue stack"));
                };
                for entry in frame.entries.by_ref() {
                    let path = join_path(&frame.prefix, &entry.name);
                    let valid_name = check_entry_name(&entry.name).is_ok()
                        && !is_hfs_repository_alias(&entry.name);
                    let supported_mode = matches!(
                        entry.mode,
                        0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
                    );
                    if !valid_name || !supported_mode {
                        self.warnings.push(format!(
                            "skipped staged Git path '{}' that ord cannot represent during index rescue",
                            escape(&path)
                        ));
                        continue;
                    }
                    if entry.mode == 0o040000 {
                        next_child =
                            Some((entry.name, entry.id, path, frame.depth.saturating_add(1)));
                        break;
                    }
                    let converted_entry = match entry.mode {
                        0o160000 => {
                            let link = GitLink {
                                id: entry.id.clone(),
                            };
                            let target = store_in(self.store, &link)?;
                            TreeEntry {
                                name: entry.name,
                                kind: EntryKind::Submodule,
                                target,
                            }
                        }
                        0o120000 => {
                            let blob = self.object(&entry.id, GitObjectType::Blob)?;
                            TreeEntry {
                                name: entry.name,
                                kind: EntryKind::Symlink,
                                target: store_blob(self.store, &blob)?,
                            }
                        }
                        0o100644 | 0o100664 | 0o100755 => {
                            let attrs = self.attrs.for_path(&path)?;
                            let bytes = if convert::asks_git(&attrs) {
                                convert::smudge_with_attributes(
                                    self.git,
                                    &mut self.scratch,
                                    self.attrs,
                                    &path,
                                    &entry.id,
                                )?
                            } else {
                                let blob = self.object(&entry.id, GitObjectType::Blob)?;
                                match convert::smudge(&attrs, self.cfg, &blob)? {
                                    Smudged::Bytes(bytes) => bytes,
                                    Smudged::AskGit => convert::smudge_with_attributes(
                                        self.git,
                                        &mut self.scratch,
                                        self.attrs,
                                        &path,
                                        &entry.id,
                                    )?,
                                }
                            };
                            let kind = if entry.mode == 0o100755 {
                                EntryKind::Executable
                            } else {
                                EntryKind::File
                            };
                            TreeEntry {
                                name: entry.name,
                                kind,
                                target: store_file(
                                    self.store,
                                    self.repo.config().hash,
                                    &bytes,
                                    &ChunkerParams::default(),
                                )?,
                            }
                        }
                        _ => unreachable!("mode checked above"),
                    };
                    frame.converted.push(converted_entry);
                }
            }
            if let Some((name, child_id, child_path, child_depth)) = next_child {
                let child = self.enter_directory(
                    &mut budget,
                    Some(name),
                    &child_id,
                    child_path,
                    child_depth,
                )?;
                stack.push(child);
                continue;
            }
            let Some(mut frame) = stack.pop() else {
                return Err(CliError::GitData("empty staged Git tree rescue stack"));
            };
            frame.converted.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(frame.converted)?;
            let target = store_in(self.store, &tree)?;
            if let Some(parent) = stack.last_mut() {
                let name = frame
                    .parent_name
                    .ok_or(CliError::GitData("missing rescued directory name"))?;
                parent.converted.push(TreeEntry {
                    name,
                    kind: EntryKind::Directory,
                    target,
                });
            } else {
                return Ok(target);
            }
        }
    }
}

fn rescue_parent(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    workspace: &str,
) -> Result<ObjectId, CliError> {
    let op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type != op_type::RESCUE)
        .ok_or(KernelError::InvalidParams(
            "Git index rescue needs an earlier operation",
        ))?;
    let view_id = op.input_view.as_ref().unwrap_or(&op.output_view);
    let view = View::decode(&store.get(view_id)?).map_err(KernelError::from)?;
    Ok(view
        .workspace(workspace.as_bytes())
        .or_else(|| view.default_working_copy())
        .ok_or(KernelError::InvalidParams("workspace not found in view"))?
        .clone())
}

pub(super) fn record_rescue_operation(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    revision: &ObjectId,
) -> Result<(), CliError> {
    if idx.creator(revision).is_some() {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer.resolve()?,
        op_type::RESCUE,
        &view,
        std::slice::from_ref(revision),
        None,
    )?;
    fault::hit(fault::Point::RescueRecorded)
}

pub(super) fn ensure_rescue(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    git: &Git,
    cfg: &GitConfig,
    staged_tree: &GitId,
    marker: &mut Marker,
) -> Result<(), CliError> {
    if let Some(rescue) = marker.rescue.clone() {
        if rescue.staged_tree.as_ref() == Some(staged_tree) {
            return record_rescue_operation(repo, idx, signer, &rescue.revision);
        }
        // The index changed after this rescue was taken: keep the earlier
        // rescue reachable, then rescue what is staged now.
        record_rescue_operation(repo, idx, signer, &rescue.revision)?;
    }

    let mut reader = CatFile::start_without_replacements(git)?;
    let attrs = Attributes::from_git_tree(repo, &mut reader, staged_tree, cfg)?;
    let (warnings, revision) = repo.with_store_batch(|batch| {
        let (tree, warnings) = {
            let mut importer = RescueTreeImporter {
                repo,
                store: batch,
                git,
                cfg,
                attrs: &attrs,
                reader: &mut reader,
                scratch: AttributeScratch::new(repo, cfg),
                warnings: Vec::new(),
            };
            let tree = importer.tree(staged_tree, b"")?;
            (tree, importer.warnings)
        };
        let parent = rescue_parent(batch, idx, repo.workspace())?;
        let change = Change {
            id: ChangeId::random()?,
            parents: vec![parent],
            predecessors: vec![],
            tree,
            description: RESCUE_DESCRIPTION.to_vec(),
            time: SystemClock.now(),
        };
        let revision = store_in(batch, &change)?;
        Ok((warnings, revision))
    })?;
    for warning in &warnings {
        print_warning(warning);
    }
    marker.rescue = Some(MarkerRescue {
        revision: revision.clone(),
        staged_tree: Some(staged_tree.clone()),
    });
    write_marker(repo, marker)?;
    record_rescue_operation(repo, idx, signer, &revision)
}

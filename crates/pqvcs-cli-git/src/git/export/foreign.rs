use std::collections::HashSet;

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::wc::tree::TreeBudget;
use pqvcs_kernel::git::{ForeignEntry, GitObjectType};

use super::super::objects::parse_tree;
use super::format::git_hex;
use super::{BuildError, BuildResult, Objects};

impl Objects<'_> {
    pub(super) fn require_foreign(&mut self, entry: &ForeignEntry) -> BuildResult<()> {
        let mut budget = TreeBudget::default();
        let initial_depth = if entry.path.is_empty() {
            0
        } else {
            entry.path.split(|&b| b == b'/').count()
        };
        let mut work = vec![(
            initial_depth,
            entry.path.len(),
            u64::from(entry.mode),
            entry.id.clone(),
        )];
        let mut visited = HashSet::new();
        while let Some((depth, prefix_len, mode, id)) = work.pop() {
            let kind = match mode & 0o170000 {
                0o160000 => continue,
                0o040000 => GitObjectType::Tree,
                _ => GitObjectType::Blob,
            };
            if kind == GitObjectType::Tree {
                budget.check_depth(depth)?;
            }
            if !visited.insert((kind, id.clone())) {
                continue;
            }
            if kind == GitObjectType::Tree {
                let Some(body) = self.read(&id, GitObjectType::Tree)? else {
                    return Err(BuildError::Missing(format!(
                        "Git object {} for foreign entry {} is missing",
                        git_hex(&id),
                        escape(&entry.path)
                    )));
                };
                let entries = parse_tree(self.cfg.object_format, &body)?;
                budget.enter_raw(
                    depth,
                    prefix_len,
                    entries.iter().map(|entry| entry.name.len()),
                )?;
                let child_depth = depth.saturating_add(1);
                let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
                for child in entries.into_iter().rev() {
                    let child_prefix_len = sep_prefix_len.saturating_add(child.name.len());
                    work.push((child_depth, child_prefix_len, child.mode, child.id));
                }
            } else if !self.exists(&id, kind)? {
                return Err(BuildError::Missing(format!(
                    "Git object {} for foreign entry {} is missing",
                    git_hex(&id),
                    escape(&entry.path)
                )));
            }
        }
        Ok(())
    }
}

//! Multi-workspace accessors, mutators, and validation for [`View`].

use crate::error::{DecodeError, KernelError};
use crate::hash::ObjectId;
use crate::history::{check_branches, View};

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

pub(crate) fn check_workspaces(workspaces: &[(Vec<u8>, ObjectId)]) -> Result<(), DecodeError> {
    for (name, _) in workspaces {
        if name.is_empty() || name.as_slice() == View::DEFAULT_WORKSPACE {
            return Err(invalid("view workspace name"));
        }
    }
    if workspaces
        .iter()
        .zip(workspaces.iter().skip(1))
        .all(|(a, b)| a.0 < b.0)
    {
        Ok(())
    } else {
        Err(invalid("view workspace order"))
    }
}

impl View {
    /// Explicit accessor for the `default` workspace's Working_Copy_Change
    /// Revision. Prefer `Repo::workspace_working_copy` when operating on the
    /// active workspace.
    pub fn default_working_copy(&self) -> &ObjectId {
        &self.working_copy
    }

    /// The secondary workspaces, sorted by name bytes. Does not include
    /// [`Self::DEFAULT_WORKSPACE`] (which is always [`Self::working_copy`]).
    pub fn workspaces(&self) -> &[(Vec<u8>, ObjectId)] {
        &self.workspaces
    }

    /// The Revision the workspace `name` points at, if it exists.
    /// [`Self::DEFAULT_WORKSPACE`] always resolves to [`Self::working_copy`].
    pub fn workspace(&self, name: &[u8]) -> Option<&ObjectId> {
        if name == Self::DEFAULT_WORKSPACE {
            return Some(&self.working_copy);
        }
        self.workspaces
            .binary_search_by(|(n, _)| n.as_slice().cmp(name))
            .ok()
            .and_then(|i| self.workspaces.get(i))
            .map(|(_, id)| id)
    }

    /// Iterates over all workspaces (`default` first, then secondary workspaces
    /// in name-byte order).
    pub fn all_working_copies(&self) -> impl Iterator<Item = (&[u8], &ObjectId)> {
        std::iter::once((Self::DEFAULT_WORKSPACE, &self.working_copy))
            .chain(self.workspaces.iter().map(|(n, id)| (n.as_slice(), id)))
    }

    /// Returns a copy of this `View` with `branches` replaced (sorted by name
    /// bytes and validated for uniqueness), preserving `working_copy`, `tags`,
    /// and all secondary `workspaces`.
    pub fn with_branches(
        &self,
        mut branches: Vec<(Vec<u8>, ObjectId)>,
    ) -> Result<Self, KernelError> {
        branches.sort_by(|a, b| a.0.cmp(&b.0));
        check_branches(&branches)?;
        Ok(Self {
            working_copy: self.working_copy.clone(),
            branches,
            tags: self.tags.clone(),
            workspaces: self.workspaces.clone(),
            tag_objects: self.tag_objects.clone(),
        })
    }

    /// Returns a copy of this `View` with `working_copy`, every branch tip, and
    /// every secondary workspace revision remapped through `remap`, preserving
    /// `tags` and all workspace registrations.
    pub fn remap_revisions<F>(&self, mut remap: F) -> Self
    where
        F: FnMut(&ObjectId) -> ObjectId,
    {
        let working_copy = remap(&self.working_copy);
        let branches = self
            .branches
            .iter()
            .map(|(name, tip)| (name.clone(), remap(tip)))
            .collect();
        let workspaces = self
            .workspaces
            .iter()
            .map(|(name, rev)| (name.clone(), remap(rev)))
            .collect();
        Self {
            working_copy,
            branches,
            tags: self.tags.clone(),
            workspaces,
            tag_objects: self.tag_objects.clone(),
        }
    }

    /// Returns a copy of this `View` with every workspace (`default` and all
    /// secondary workspaces) remapped through `remap(workspace_name, rev)`,
    /// preserving `branches`, `tags`, and all workspace registrations.
    pub fn remap_workspaces<F>(&self, mut remap: F) -> Self
    where
        F: FnMut(&[u8], &ObjectId) -> ObjectId,
    {
        let working_copy = remap(Self::DEFAULT_WORKSPACE, &self.working_copy);
        let workspaces = self
            .workspaces
            .iter()
            .map(|(name, rev)| (name.clone(), remap(name.as_slice(), rev)))
            .collect();
        Self {
            working_copy,
            branches: self.branches.clone(),
            tags: self.tags.clone(),
            workspaces,
            tag_objects: self.tag_objects.clone(),
        }
    }

    /// Returns a copy of this `View` with workspace `name` pointing at
    /// `revision`, preserving all other workspaces, branches, and tags.
    pub fn with_workspace_revision(
        &self,
        name: &[u8],
        revision: ObjectId,
    ) -> Result<Self, KernelError> {
        if name == Self::DEFAULT_WORKSPACE {
            return Ok(Self {
                working_copy: revision,
                branches: self.branches.clone(),
                tags: self.tags.clone(),
                workspaces: self.workspaces.clone(),
                tag_objects: self.tag_objects.clone(),
            });
        }
        if name.is_empty() {
            return Err(invalid("view workspace name").into());
        }
        let mut workspaces = self.workspaces.clone();
        match workspaces.binary_search_by(|(n, _)| n.as_slice().cmp(name)) {
            Ok(i) => {
                if let Some(slot) = workspaces.get_mut(i) {
                    slot.1 = revision;
                }
            }
            Err(i) => workspaces.insert(i, (name.to_vec(), revision)),
        }
        Ok(Self {
            working_copy: self.working_copy.clone(),
            branches: self.branches.clone(),
            tags: self.tags.clone(),
            workspaces,
            tag_objects: self.tag_objects.clone(),
        })
    }

    /// Returns a copy of this `View` with secondary workspace `name` removed.
    /// Fails if `name` is `default` or not present.
    pub fn without_workspace(&self, name: &[u8]) -> Result<Self, KernelError> {
        if name == Self::DEFAULT_WORKSPACE {
            return Err(KernelError::InvalidParams(
                "cannot remove the default workspace",
            ));
        }
        let mut workspaces = self.workspaces.clone();
        let idx = workspaces
            .binary_search_by(|(n, _)| n.as_slice().cmp(name))
            .map_err(|_| KernelError::InvalidParams("workspace not found"))?;
        workspaces.remove(idx);
        Ok(Self {
            working_copy: self.working_copy.clone(),
            branches: self.branches.clone(),
            tags: self.tags.clone(),
            workspaces,
            tag_objects: self.tag_objects.clone(),
        })
    }
}

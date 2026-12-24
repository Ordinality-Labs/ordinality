//! Multi-workspace accessors, mutators, and validation for [`View`].

use crate::error::{DecodeError, KernelError};
use crate::hash::ObjectId;
use crate::history::View;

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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Canonical;
    use crate::hash::HashAlgorithm;

    fn id(byte: u8) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte])
    }

    #[test]
    fn view_v3_workspaces_round_trip_and_compat() {
        let v3 = View::new_with_workspaces(
            id(1),
            vec![(b"main".to_vec(), id(2))],
            vec![(b"v1".to_vec(), id(3))],
            vec![(b"agent-b".to_vec(), id(5)), (b"agent-a".to_vec(), id(4))],
        )
        .unwrap();
        let encoded = v3.encode().unwrap();
        assert!(encoded.starts_with(b"pqvcs/view/v3\0"));
        let decoded = View::decode(&encoded).unwrap();
        assert_eq!(decoded, v3);
        assert_eq!(decoded.workspace(b"default"), Some(&id(1)));
        assert_eq!(decoded.workspace(b"agent-a"), Some(&id(4)));
        assert_eq!(decoded.workspace(b"agent-b"), Some(&id(5)));
        assert_eq!(decoded.workspace(b"missing"), None);

        // Removing all secondary workspaces reverts canonical encoding to v2/v1.
        let back_to_v2 = v3
            .without_workspace(b"agent-a")
            .unwrap()
            .without_workspace(b"agent-b")
            .unwrap();
        assert!(back_to_v2.encode().unwrap().starts_with(b"pqvcs/view/v2\0"));
        let updated = v3.with_workspace_revision(b"agent-a", id(9)).unwrap();
        assert_eq!(updated.workspace(b"agent-a"), Some(&id(9)));
        assert_eq!(updated.workspace(b"agent-b"), Some(&id(5)));

        // Reject duplicate, empty, or "default" secondary workspace names.
        assert!(View::new_with_workspaces(
            id(1),
            vec![],
            vec![],
            vec![(b"default".to_vec(), id(2))]
        )
        .is_err());
        assert!(
            View::new_with_workspaces(id(1), vec![], vec![], vec![(b"".to_vec(), id(2))]).is_err()
        );
        assert!(View::new_with_workspaces(
            id(1),
            vec![],
            vec![],
            vec![(b"ws".to_vec(), id(2)), (b"ws".to_vec(), id(3))]
        )
        .is_err());
    }
}

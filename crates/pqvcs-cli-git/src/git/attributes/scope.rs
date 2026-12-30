use std::borrow::Cow;

use super::super::config::GitConfig;
use super::super::convert::FilterReusePolicy;
use super::{Assignment, Attributes, Rule, Value};

impl Attributes {
    /// Reports whether `self` and `other` were loaded from identical
    /// `.gitattributes`, global attributes, and `.git/info/attributes` sources.
    pub(crate) fn same_attr_sources(&self, other: &Self) -> bool {
        self.tree_files == other.tree_files
            && self.global_bytes == other.global_bytes
            && self.info_bytes == other.info_bytes
    }

    /// Reports whether subtrees exported/imported under `other` can be reused
    /// unchanged under `self`.
    pub fn reusable_with(&self, other: &Self) -> bool {
        self.same_attr_sources(other) && !self.has_delegated_rules() && !other.has_delegated_rules()
    }

    fn has_root_delegated_rules(&self) -> bool {
        self.info
            .iter()
            .flat_map(|rule| &rule.assignments)
            .any(activates_delegated)
            || self.macros.values().flatten().any(activates_delegated)
            || self.delegated_file_dirs.iter().any(Vec::is_empty)
    }

    /// Reports whether any loaded rule or macro can activate a delegated Git
    /// conversion attribute (`filter`, `ident`, or `working-tree-encoding`).
    pub fn has_delegated_rules(&self) -> bool {
        self.has_root_delegated_rules() || !self.delegated_file_dirs.is_empty()
    }

    /// Reports whether any loaded rule or macro assigns `filter=lfs`.
    pub fn has_lfs_filter(&self) -> bool {
        self.any_assignment(|assignment| {
            assignment.name.as_slice() == b"filter"
                && matches!(&assignment.value, Value::String(value) if value.as_slice() == b"lfs")
        })
    }

    fn any_assignment(&self, predicate: impl Fn(&Assignment) -> bool) -> bool {
        self.info
            .iter()
            .flat_map(|rule| &rule.assignments)
            .any(&predicate)
            || self
                .files
                .values()
                .flatten()
                .flat_map(|rule| &rule.assignments)
                .any(&predicate)
            || self.macros.values().flatten().any(predicate)
    }

    /// Reports whether any delegated rule (`filter`, `ident`, or
    /// `working-tree-encoding`) can apply to `dir` or any descendant of `dir`.
    #[doc(hidden)]
    pub fn has_delegated_rules_in_subtree(&self, dir: &[u8]) -> bool {
        if self.has_root_delegated_rules() {
            return true;
        }
        let dir = dir_key(dir, self.ignore_case);
        self.delegated_file_dirs
            .iter()
            .any(|scope| dir_contains(scope, &dir) || dir_contains(&dir, scope))
    }

    /// Reports whether any delegated rule (`filter`, `ident`, or
    /// `working-tree-encoding`) can apply to files directly inside `dir`
    /// (i.e. rules scoped to `dir`, an ancestor of `dir`, `.git/info/attributes`,
    /// global attributes, or root macros).
    #[doc(hidden)]
    pub fn has_delegated_rules_for_dir(&self, dir: &[u8]) -> bool {
        if self.has_root_delegated_rules() {
            return true;
        }
        let dir = dir_key(dir, self.ignore_case);
        self.delegated_file_dirs
            .iter()
            .any(|scope| dir_contains(scope, &dir))
    }

    /// Reports whether any opaque delegated rule for export (a `filter`
    /// attribute that is not classified as deterministic under `cfg`) can apply
    /// to `dir` or any descendant of `dir`.
    #[doc(hidden)]
    pub fn has_opaque_delegated_rules_in_subtree(&self, dir: &[u8], cfg: &GitConfig) -> bool {
        let is_opaque = |assignment: &Assignment| {
            assignment.name == b"filter"
                && match &assignment.value {
                    Value::Set => true,
                    Value::String(name) => {
                        !super::super::convert::is_deterministic_clean_filter(name, cfg)
                    }
                    Value::Unset | Value::Reset => false,
                }
        };
        if self
            .info
            .iter()
            .flat_map(|rule| &rule.assignments)
            .any(is_opaque)
            || self.macros.values().flatten().any(is_opaque)
        {
            return true;
        }
        let dir = dir_key(dir, self.ignore_case);
        self.files.iter().any(|(scope, rules)| {
            (dir_contains(scope, &dir) || dir_contains(&dir, scope))
                && rules
                    .iter()
                    .flat_map(|rule| &rule.assignments)
                    .any(is_opaque)
        })
    }

    /// Reports whether any delegated rule that cannot safely reuse parent
    /// blobs/subtrees under `policy` can apply to `dir` or any descendant of
    /// `dir`.
    #[doc(hidden)]
    pub fn has_non_reusable_delegated_rules_in_subtree(
        &self,
        dir: &[u8],
        policy: &FilterReusePolicy,
    ) -> bool {
        if !policy.external_attrs_match() {
            return self.has_delegated_rules_in_subtree(dir);
        }
        let is_non_reusable = |assignment: &Assignment| {
            assignment.name == b"filter"
                && match &assignment.value {
                    Value::Set => true,
                    Value::String(name) => !policy.is_driver_reusable(name),
                    Value::Unset | Value::Reset => false,
                }
        };
        if self
            .info
            .iter()
            .flat_map(|rule| &rule.assignments)
            .any(is_non_reusable)
            || self.macros.values().flatten().any(is_non_reusable)
        {
            return true;
        }
        let dir = dir_key(dir, self.ignore_case);
        self.files.iter().any(|(scope, rules)| {
            (dir_contains(scope, &dir) || dir_contains(&dir, scope))
                && rules
                    .iter()
                    .flat_map(|rule| &rule.assignments)
                    .any(is_non_reusable)
        })
    }

    /// Reports whether any delegated rule that cannot safely reuse parent
    /// blobs under `policy` can apply to files directly inside `dir`.
    #[doc(hidden)]
    pub fn has_non_reusable_delegated_rules_for_dir(
        &self,
        dir: &[u8],
        policy: &FilterReusePolicy,
    ) -> bool {
        if !policy.external_attrs_match() {
            return self.has_delegated_rules_for_dir(dir);
        }
        let is_non_reusable = |assignment: &Assignment| {
            assignment.name == b"filter"
                && match &assignment.value {
                    Value::Set => true,
                    Value::String(name) => !policy.is_driver_reusable(name),
                    Value::Unset | Value::Reset => false,
                }
        };
        if self
            .info
            .iter()
            .flat_map(|rule| &rule.assignments)
            .any(is_non_reusable)
            || self.macros.values().flatten().any(is_non_reusable)
        {
            return true;
        }
        let dir = dir_key(dir, self.ignore_case);
        self.files.iter().any(|(scope, rules)| {
            dir_contains(scope, &dir)
                && rules
                    .iter()
                    .flat_map(|rule| &rule.assignments)
                    .any(is_non_reusable)
        })
    }
    pub(super) fn record_delegated_dir(&mut self, key: &[u8], rules: &[Rule]) {
        if rules
            .iter()
            .flat_map(|rule| &rule.assignments)
            .any(activates_delegated)
            && !self
                .delegated_file_dirs
                .iter()
                .any(|existing| existing.as_slice() == key)
        {
            self.delegated_file_dirs.push(key.to_vec());
        }
    }
}

fn activates_delegated(assignment: &Assignment) -> bool {
    matches!(
        assignment.name.as_slice(),
        b"filter" | b"ident" | b"working-tree-encoding"
    ) && matches!(assignment.value, Value::Set | Value::String(_))
}

pub(super) fn dir_key(dir: &[u8], ignore_case: bool) -> Cow<'_, [u8]> {
    if ignore_case && dir.iter().any(u8::is_ascii_uppercase) {
        Cow::Owned(dir.to_ascii_lowercase())
    } else {
        Cow::Borrowed(dir)
    }
}

fn dir_contains(ancestor: &[u8], path: &[u8]) -> bool {
    ancestor.is_empty()
        || path == ancestor
        || (path.starts_with(ancestor) && path.get(ancestor.len()) == Some(&b'/'))
}

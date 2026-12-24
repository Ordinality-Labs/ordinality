//! Shared working-copy file-kind classification across scanning, checkout, and
//! conflict resolution.
//!
//! All working-copy code paths share one rule for Unix executability (the owner
//! execute bit, `0o100`) and one rule for preserving `EntryKind::Executable`
//! and plain-file `EntryKind::Symlink` fallbacks on non-Unix platforms.

use std::fs::Metadata;

use pqvcs_kernel::history::{Conflict, EntryKind, MultiConflict};

use crate::display::escape;
use crate::error::CliError;
use crate::wc::state::PathState;

/// The [`EntryKind`] recorded on each side of a three-way conflict for a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConflictSideKinds {
    /// Entry kind on the current (`ours`) side, if present.
    pub current: Option<EntryKind>,
    /// Entry kind on the other (`theirs` / `before`) side, if present.
    pub other: Option<EntryKind>,
    /// Entry kind on the base (`after`) side, if present.
    pub base: Option<EntryKind>,
}

impl ConflictSideKinds {
    /// Extracts the top-level entry kinds from a [`Conflict`].
    pub fn from_conflict(conflict: &Conflict) -> Self {
        Self {
            current: conflict.current.kind,
            other: conflict.other.kind,
            base: conflict.base.kind,
        }
    }

    /// Summarizes an arbitrary sequence of conflict side kinds in precedence
    /// order (`adds` followed by `bases`) into [`ConflictSideKinds`].
    pub fn from_kinds(kinds: impl IntoIterator<Item = Option<EntryKind>>) -> Self {
        let mut preferred = None;
        let mut has_symlink = false;
        let mut has_regular_file = false;
        for kind in kinds.into_iter().flatten() {
            if preferred.is_none() {
                preferred = Some(kind);
            }
            if kind == EntryKind::Symlink {
                has_symlink = true;
            }
            if matches!(kind, EntryKind::File | EntryKind::Executable) {
                has_regular_file = true;
            }
        }
        let other = if has_symlink && preferred != Some(EntryKind::Symlink) {
            Some(EntryKind::Symlink)
        } else if has_regular_file
            && !matches!(preferred, Some(EntryKind::File | EntryKind::Executable))
        {
            Some(EntryKind::File)
        } else {
            None
        };
        let base = if has_regular_file
            && !matches!(preferred, Some(EntryKind::File | EntryKind::Executable))
            && !matches!(other, Some(EntryKind::File | EntryKind::Executable))
        {
            Some(EntryKind::File)
        } else {
            None
        };
        Self {
            current: preferred,
            other,
            base,
        }
    }

    /// Extracts the top-level entry kinds from a [`MultiConflict`].
    pub fn from_multi_conflict(conflict: &MultiConflict) -> Self {
        Self::from_kinds(
            conflict
                .adds
                .iter()
                .chain(conflict.bases.iter())
                .map(|s| s.kind),
        )
    }

    /// Derives the prior entry kind using `(current, other, base)` precedence,
    /// matching `ord resolve --tool`.
    pub fn preferred_kind(self) -> Option<EntryKind> {
        self.current.or(self.other).or(self.base)
    }

    fn has_symlink(self) -> bool {
        [self.current, self.other, self.base]
            .into_iter()
            .any(|kind| kind == Some(EntryKind::Symlink))
    }

    fn has_regular_file(self) -> bool {
        [self.current, self.other, self.base]
            .into_iter()
            .any(|kind| matches!(kind, Some(EntryKind::File | EntryKind::Executable)))
    }
}

/// Whether the regular file `meta` has its owner execute bit (`0o100`) set on
/// Unix.
///
/// Always returns `false` on non-Unix platforms.
#[cfg(unix)]
pub fn owner_exec_bit(meta: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o100 != 0
}

/// Whether the regular file `meta` has its owner execute bit (`0o100`) set on
/// Unix.
///
/// Always returns `false` on non-Unix platforms.
#[cfg(not(unix))]
pub fn owner_exec_bit(_meta: &Metadata) -> bool {
    false
}

/// Classifies a regular file on disk as [`EntryKind::Executable`] or
/// [`EntryKind::File`].
///
/// On Unix, this inspects the owner execute bit (`0o100`) on `meta`.
/// On non-Unix platforms, this preserves [`EntryKind::Executable`] from
/// `prior_kind` and otherwise returns [`EntryKind::File`].
pub fn classify_regular_file(meta: &Metadata, prior_kind: Option<EntryKind>) -> EntryKind {
    classify_regular_file_for_platform(cfg!(unix), owner_exec_bit(meta), prior_kind)
}

/// Platform-parameterized core of [`classify_regular_file`].
pub fn classify_regular_file_for_platform(
    is_unix: bool,
    owner_exec: bool,
    prior_kind: Option<EntryKind>,
) -> EntryKind {
    if is_unix {
        if owner_exec {
            EntryKind::Executable
        } else {
            EntryKind::File
        }
    } else {
        match prior_kind {
            Some(EntryKind::Executable) => EntryKind::Executable,
            _ => EntryKind::File,
        }
    }
}

/// Classifies a plain file on disk during manual conflict resolution
/// (`ord resolve --mark-resolved`).
///
/// On Unix:
/// - Any conflict involving a symlink side returns an actionable error
///   directing the user to `ord resolve --take <side>` or replacing the path
///   with a real symlink.
/// - Otherwise this checks the owner execute bit (`0o100`) on `meta`.
///
/// On non-Unix platforms:
/// - Mixed symlink-vs-regular-file conflicts return an actionable error
///   directing the user to `ord resolve --take`.
/// - Plain-file symlink fallbacks (`PathState::SymlinkAsFile`) or symlink-only
///   conflict sides preserve [`EntryKind::Symlink`].
/// - Otherwise [`EntryKind::Executable`] is derived from
///   `sides.preferred_kind()`.
pub fn classify_resolved_file(
    meta: &Metadata,
    path: &[u8],
    sides: ConflictSideKinds,
    wc_state: Option<&PathState>,
) -> Result<EntryKind, CliError> {
    classify_resolved_file_for_platform(cfg!(unix), owner_exec_bit(meta), path, sides, wc_state)
}

/// Platform-parameterized core of [`classify_resolved_file`].
pub fn classify_resolved_file_for_platform(
    is_unix: bool,
    owner_exec: bool,
    path: &[u8],
    sides: ConflictSideKinds,
    wc_state: Option<&PathState>,
) -> Result<EntryKind, CliError> {
    if is_unix {
        if sides.has_symlink() {
            let escaped = escape(path);
            return Err(CliError::Resolve(format!(
                "cannot mark {escaped} resolved from a regular file on disk: conflict involves a symlink side; use 'ord resolve --take <side> {escaped}' or replace {escaped} with a symlink"
            )));
        }
        return Ok(classify_regular_file_for_platform(true, owner_exec, None));
    }

    let has_symlink = sides.has_symlink();
    let has_regular_file = sides.has_regular_file();
    if has_symlink && has_regular_file {
        let escaped = escape(path);
        return Err(CliError::Resolve(format!(
            "cannot mark {escaped} resolved from a plain file on disk: conflict mixes a symlink side with a regular file side; use 'ord resolve --take <side> {escaped}' to choose the desired entry kind"
        )));
    }

    if matches!(wc_state, Some(PathState::SymlinkAsFile { .. })) || has_symlink {
        return Ok(EntryKind::Symlink);
    }

    Ok(classify_regular_file_for_platform(
        false,
        false,
        sides.preferred_kind(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

    fn dummy_id() -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy")
    }

    #[test]
    fn regular_file_unix_checks_owner_exec_bit() {
        assert_eq!(
            classify_regular_file_for_platform(true, false, Some(EntryKind::Executable)),
            EntryKind::File
        );
        assert_eq!(
            classify_regular_file_for_platform(true, true, Some(EntryKind::File)),
            EntryKind::Executable
        );
    }

    #[test]
    fn regular_file_non_unix_preserves_prior_executable() {
        assert_eq!(
            classify_regular_file_for_platform(false, false, Some(EntryKind::Executable)),
            EntryKind::Executable
        );
        assert_eq!(
            classify_regular_file_for_platform(false, false, Some(EntryKind::File)),
            EntryKind::File
        );
        assert_eq!(
            classify_regular_file_for_platform(false, false, None),
            EntryKind::File
        );
    }

    #[test]
    fn resolved_file_non_unix_executable_precedence_matches_tool() {
        let cases = [
            (
                ConflictSideKinds {
                    current: Some(EntryKind::Executable),
                    other: Some(EntryKind::File),
                    base: Some(EntryKind::File),
                },
                EntryKind::Executable,
            ),
            (
                ConflictSideKinds {
                    current: Some(EntryKind::File),
                    other: Some(EntryKind::Executable),
                    base: Some(EntryKind::Executable),
                },
                EntryKind::File,
            ),
            (
                ConflictSideKinds {
                    current: None,
                    other: Some(EntryKind::Executable),
                    base: Some(EntryKind::File),
                },
                EntryKind::Executable,
            ),
            (
                ConflictSideKinds {
                    current: None,
                    other: Some(EntryKind::File),
                    base: Some(EntryKind::Executable),
                },
                EntryKind::File,
            ),
            (
                ConflictSideKinds {
                    current: None,
                    other: None,
                    base: Some(EntryKind::Executable),
                },
                EntryKind::Executable,
            ),
            (ConflictSideKinds::default(), EntryKind::File),
        ];

        for (sides, expected) in cases {
            let actual =
                classify_resolved_file_for_platform(false, false, b"run.sh", sides, None).unwrap();
            assert_eq!(actual, expected, "sides={sides:?}");
        }
    }

    #[test]
    fn resolved_file_non_unix_preserves_symlink_fallbacks() {
        let symlink_state = PathState::SymlinkAsFile { target: dummy_id() };
        assert_eq!(
            classify_resolved_file_for_platform(
                false,
                false,
                b"link",
                ConflictSideKinds::default(),
                Some(&symlink_state),
            )
            .unwrap(),
            EntryKind::Symlink
        );

        let symlink_only = ConflictSideKinds {
            current: Some(EntryKind::Symlink),
            other: Some(EntryKind::Symlink),
            base: Some(EntryKind::Symlink),
        };
        assert_eq!(
            classify_resolved_file_for_platform(false, false, b"link", symlink_only, None).unwrap(),
            EntryKind::Symlink
        );

        let symlink_vs_delete = ConflictSideKinds {
            current: Some(EntryKind::Symlink),
            other: None,
            base: Some(EntryKind::Symlink),
        };
        assert_eq!(
            classify_resolved_file_for_platform(false, false, b"link", symlink_vs_delete, None)
                .unwrap(),
            EntryKind::Symlink
        );
    }

    #[test]
    fn resolved_file_non_unix_rejects_mixed_symlink_and_file() {
        let mixed_cases = [
            ConflictSideKinds {
                current: Some(EntryKind::Symlink),
                other: Some(EntryKind::File),
                base: None,
            },
            ConflictSideKinds {
                current: Some(EntryKind::Executable),
                other: Some(EntryKind::Symlink),
                base: None,
            },
            ConflictSideKinds {
                current: None,
                other: Some(EntryKind::File),
                base: Some(EntryKind::Symlink),
            },
        ];

        let symlink_state = PathState::SymlinkAsFile { target: dummy_id() };
        for sides in mixed_cases {
            let err = classify_resolved_file_for_platform(
                false,
                false,
                b"ambiguous",
                sides,
                Some(&symlink_state),
            )
            .unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("ord resolve --take"),
                "expected guidance to use ord resolve --take, got: {msg}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn owner_exec_bit_distinguishes_0610_and_0700() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir =
            crate::test_tmp::temp_root().join(format!("ord-file-kind-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let group_exec = dir.join("group_exec");
        fs::write(&group_exec, b"echo hi\n").unwrap();
        fs::set_permissions(&group_exec, fs::Permissions::from_mode(0o610)).unwrap();
        let meta_0610 = fs::symlink_metadata(&group_exec).unwrap();
        assert!(!owner_exec_bit(&meta_0610));
        assert_eq!(classify_regular_file(&meta_0610, None), EntryKind::File);

        let owner_exec = dir.join("owner_exec");
        fs::write(&owner_exec, b"echo hi\n").unwrap();
        fs::set_permissions(&owner_exec, fs::Permissions::from_mode(0o700)).unwrap();
        let meta_0700 = fs::symlink_metadata(&owner_exec).unwrap();
        assert!(owner_exec_bit(&meta_0700));
        assert_eq!(
            classify_regular_file(&meta_0700, None),
            EntryKind::Executable
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolved_file_unix_rejects_any_symlink_conflict_side() {
        let cases = [
            ConflictSideKinds {
                current: Some(EntryKind::Symlink),
                other: Some(EntryKind::Symlink),
                base: Some(EntryKind::Symlink),
            },
            ConflictSideKinds {
                current: Some(EntryKind::File),
                other: Some(EntryKind::Symlink),
                base: None,
            },
            ConflictSideKinds {
                current: Some(EntryKind::Symlink),
                other: Some(EntryKind::Executable),
                base: None,
            },
            ConflictSideKinds {
                current: None,
                other: None,
                base: Some(EntryKind::Symlink),
            },
        ];

        for sides in cases {
            let err =
                classify_resolved_file_for_platform(true, false, b"link", sides, None).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("ord resolve --take <side>"),
                "expected --take guidance, got: {msg}"
            );
            assert!(
                msg.contains("replace link with a symlink"),
                "expected symlink replacement guidance, got: {msg}"
            );
        }

        // Non-symlink conflicts on Unix still resolve based on owner execute bit.
        let file_sides = ConflictSideKinds {
            current: Some(EntryKind::File),
            other: Some(EntryKind::Executable),
            base: Some(EntryKind::File),
        };
        assert_eq!(
            classify_resolved_file_for_platform(true, false, b"f", file_sides, None).unwrap(),
            EntryKind::File
        );
        assert_eq!(
            classify_resolved_file_for_platform(true, true, b"f", file_sides, None).unwrap(),
            EntryKind::Executable
        );
    }
}

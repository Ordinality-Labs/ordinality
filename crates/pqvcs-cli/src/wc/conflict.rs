//! Conflict files written by checkout (Requirement 9.10; design.md,
//! "Conflict files").
//!
//! A Tree_Entry of kind conflict points at a Conflict object with three
//! sides. Checkout writes one file for it:
//!
//! - **Text,** when every present side is a file or symlink whose content is
//!   valid UTF-8 without a zero byte: conflict markers holding the whole
//!   current side, the base side and the other side.
//! - **Binary,** otherwise: the current side's content, or no file at all
//!   when the current side is absent.
//!
//! The written content's Object_ID goes into WC_State, which is how Snapshot
//! tells an untouched conflict file from a resolved one (Requirement 8.10).

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::{Conflict, ConflictSide, EntryKind};
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;

/// The line that opens the current side.
pub const CURRENT_MARKER: &[u8] = b"<<<<<<< current\n";
/// The line that opens the base side.
pub const BASE_MARKER: &[u8] = b"||||||| after agent run\n";
/// The line that opens the other side.
pub const OTHER_MARKER: &[u8] = b"=======\n";
/// The line that ends the conflict.
pub const END_MARKER: &[u8] = b">>>>>>> before agent run\n";

/// One side's content as far as a conflict file cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Side {
    /// The path is absent on this side.
    Absent,
    /// A file, executable file or symlink with these bytes (a symlink's
    /// bytes are its target).
    Bytes(Vec<u8>),
    /// A directory: present, but with no file content to show.
    Opaque,
}

impl Side {
    /// Reads a Conflict side's content from the Object_Store.
    pub fn load(store: &dyn ObjectStore, side: &ConflictSide) -> Result<Self, CliError> {
        match (side.kind, &side.target) {
            (Some(EntryKind::File | EntryKind::Executable | EntryKind::Symlink), Some(target)) => {
                Ok(Self::Bytes(read_file(store, target)?))
            }
            (Some(_), Some(_)) => Ok(Self::Opaque),
            _ => Ok(Self::Absent),
        }
    }

    /// Whether this side can go between text markers: absent, or bytes that
    /// are valid UTF-8 without a zero byte.
    pub fn is_text(&self) -> bool {
        match self {
            Self::Absent => true,
            Self::Bytes(b) => !b.contains(&0) && std::str::from_utf8(b).is_ok(),
            Self::Opaque => false,
        }
    }
}

/// High-level classification of a [`Conflict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    /// Every present side is valid UTF-8 without a zero byte.
    Text,
    /// At least one side is non-UTF-8, contains a zero byte, or is opaque (non-directory).
    Binary,
    /// At least one side is a directory subtree.
    Directory,
}

impl ConflictKind {
    /// Human-readable label printed by `ord resolve --list` and error messages.
    pub fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Binary => "binary",
            Self::Directory => "directory",
        }
    }
}

/// Classifies a [`Conflict`] from its metadata and already-loaded sides.
pub fn classify_sides(
    conflict: &Conflict,
    current: &Side,
    base: &Side,
    other: &Side,
) -> ConflictKind {
    if [
        conflict.current.kind,
        conflict.base.kind,
        conflict.other.kind,
    ]
    .into_iter()
    .any(|kind| kind == Some(EntryKind::Directory))
    {
        return ConflictKind::Directory;
    }
    if current.is_text() && base.is_text() && other.is_text() {
        ConflictKind::Text
    } else {
        ConflictKind::Binary
    }
}

/// Classifies `conflict` by loading its sides from `store`.
pub fn classify(store: &dyn ObjectStore, conflict: &Conflict) -> Result<ConflictKind, CliError> {
    let current = Side::load(store, &conflict.current)?;
    let base = Side::load(store, &conflict.base)?;
    let other = Side::load(store, &conflict.other)?;
    Ok(classify_sides(conflict, &current, &base, &other))
}

/// The content of the conflict file for these sides, or `None` when no file
/// is written (a binary conflict whose current side is absent or a
/// directory).
///
/// Each side's bytes are followed by a line feed when they don't already
/// end in one, so every marker starts a line.
pub fn render_sides(current: &Side, base: &Side, other: &Side) -> Option<Vec<u8>> {
    if !(current.is_text() && base.is_text() && other.is_text()) {
        return match current {
            Side::Bytes(b) => Some(b.clone()),
            Side::Absent | Side::Opaque => None,
        };
    }
    let mut out = Vec::new();
    for (marker, side) in [
        (CURRENT_MARKER, current),
        (BASE_MARKER, base),
        (OTHER_MARKER, other),
    ] {
        out.extend_from_slice(marker);
        if let Side::Bytes(b) = side {
            out.extend_from_slice(b);
            if !b.is_empty() && !b.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
    }
    out.extend_from_slice(END_MARKER);
    Some(out)
}

/// The content of the conflict file for `conflict`, reading its sides from
/// `store` (Requirement 9.10). `None` when no file is written.
pub fn render(store: &dyn ObjectStore, conflict: &Conflict) -> Result<Option<Vec<u8>>, CliError> {
    let current = Side::load(store, &conflict.current)?;
    let base = Side::load(store, &conflict.base)?;
    let other = Side::load(store, &conflict.other)?;
    Ok(render_sides(&current, &base, &other))
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::ConflictOrigin;
    use pqvcs_kernel::store::MemoryStore;

    use super::*;

    fn bytes(s: &[u8]) -> Side {
        Side::Bytes(s.to_vec())
    }

    #[test]
    fn text_sides_get_markers_with_every_side() {
        let got = render_sides(&bytes(b"mine\n"), &bytes(b"agent"), &bytes(b"old\n")).unwrap();
        let want = b"<<<<<<< current\nmine\n||||||| after agent run\nagent\n=======\nold\n>>>>>>> before agent run\n";
        assert_eq!(got, want.to_vec());
    }

    #[test]
    fn absent_sides_are_empty_sections() {
        let got = render_sides(&Side::Absent, &bytes(b"b\n"), &Side::Absent).unwrap();
        let want =
            b"<<<<<<< current\n||||||| after agent run\nb\n=======\n>>>>>>> before agent run\n";
        assert_eq!(got, want.to_vec());
        // An empty side adds no line either.
        let got = render_sides(&bytes(b""), &Side::Absent, &bytes(b"x")).unwrap();
        assert!(got.starts_with(b"<<<<<<< current\n||||||| after agent run\n=======\nx\n"));
    }

    #[test]
    fn binary_writes_the_current_side_or_nothing() {
        let bin = bytes(b"a\0b");
        assert_eq!(
            render_sides(&bytes(b"cur"), &Side::Absent, &bin),
            Some(b"cur".to_vec())
        );
        assert_eq!(
            render_sides(&bin, &bytes(b"x"), &bytes(b"y")),
            Some(b"a\0b".to_vec())
        );
        assert_eq!(render_sides(&Side::Absent, &Side::Absent, &bin), None);
        // Invalid UTF-8 is binary too.
        assert_eq!(
            render_sides(&bytes(b"cur"), &bytes(b"\xff"), &Side::Absent),
            Some(b"cur".to_vec())
        );
        // A directory side has no text, and as the current side writes nothing.
        assert_eq!(
            render_sides(&Side::Opaque, &bytes(b"x"), &bytes(b"y")),
            None
        );
        assert_eq!(
            render_sides(&bytes(b"c"), &Side::Opaque, &bytes(b"y")),
            Some(b"c".to_vec())
        );
    }

    #[test]
    fn render_reads_sides_from_the_store() {
        let alg = HashAlgorithm::Sha384;
        let store = MemoryStore::new(alg);
        let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();
        let conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::entry(EntryKind::File, put(b"base\n")),
            current: ConflictSide::entry(EntryKind::Executable, put(b"cur\n")),
            other: ConflictSide::absent(),
        };
        let got = render(&store, &conflict).unwrap().unwrap();
        assert!(got.starts_with(b"<<<<<<< current\ncur\n||||||| after agent run\nbase\n"));
        assert_eq!(classify(&store, &conflict).unwrap(), ConflictKind::Text);
    }

    #[test]
    fn classify_distinguishes_text_binary_and_directory() {
        let alg = HashAlgorithm::Sha384;
        let store = MemoryStore::new(alg);
        let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();
        let dir_id = ObjectId::of_encoded(alg, b"dir-tree");

        let text = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::entry(EntryKind::File, put(b"a\n")),
            current: ConflictSide::entry(EntryKind::File, put(b"b\n")),
            other: ConflictSide::absent(),
        };
        assert_eq!(classify(&store, &text).unwrap(), ConflictKind::Text);

        let binary = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::entry(EntryKind::File, put(b"a\n")),
            current: ConflictSide::entry(EntryKind::File, put(b"\x00\xff")),
            other: ConflictSide::entry(EntryKind::File, put(b"c\n")),
        };
        assert_eq!(classify(&store, &binary).unwrap(), ConflictKind::Binary);

        let directory = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::entry(EntryKind::File, put(b"\x00\xff")),
            current: ConflictSide::entry(EntryKind::Directory, dir_id),
            other: ConflictSide::absent(),
        };
        assert_eq!(
            classify(&store, &directory).unwrap(),
            ConflictKind::Directory
        );
    }
}

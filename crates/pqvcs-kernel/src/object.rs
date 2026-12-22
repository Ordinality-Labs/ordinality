//! Stored object kinds: M1's blobs, chunks and file manifests (Requirement
//! 4.4), and M2's Trees, Changes, Views and Conflicts ([`crate::history`],
//! M2 Requirement 2.11).
//!
//! Field order (design.md, Data Models):
//!
//! - **Blob** (`pqvcs/blob/v1`): content (bytes).
//! - **Chunk** (`pqvcs/chunk/v1`): content (bytes).
//! - **FileManifest** (`pqvcs/manifest/v1`): chunker ID (bytes), min, avg,
//!   max (u64 each), normalization (u64), total length (u64), chunks
//!   (list of: Object_ID, length u64).
//!
//! Decoding checks structure and value ranges only. Whether a manifest's
//! lengths add up, and whether its chunks exist, is checked when the file is
//! read (task 3.3).

use crate::chunk::ChunkerParams;
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::git::{GitCommitRecord, GitLink, GitSyncRecord};
use crate::hash::ObjectId;
use crate::history::{Change, Conflict, Tree, View};
use crate::record::{AgentChangeWarrant, Payload, Signable};

/// A whole small file (under the 1 MiB chunking threshold).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// The file's bytes.
    pub content: Vec<u8>,
}

/// One content-defined chunk of a large file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// The chunk's bytes.
    pub content: Vec<u8>,
}

/// The ordered list of chunks that make up a large file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileManifest {
    /// The chunker that produced the chunks, for example `fastcdc-2020`.
    pub chunker_id: String,
    /// The chunker parameters used.
    pub params: ChunkerParams,
    /// The file length in bytes.
    pub total_length: u64,
    /// Each chunk's Object_ID and length, in file order.
    pub chunks: Vec<(ObjectId, u64)>,
}

fn encode_content(tag: DomainTag, content: &[u8]) -> Result<Vec<u8>, KernelError> {
    let mut e = Encoder::new(tag);
    e.bytes(content);
    e.finish()
}

pub(crate) fn decode_content_borrowed(bytes: &[u8], tag: DomainTag) -> Result<&[u8], DecodeError> {
    let mut d = Decoder::new(bytes, tag)?;
    let content = d.bytes()?;
    d.finish()?;
    Ok(content)
}

fn decode_content(bytes: &[u8], tag: DomainTag) -> Result<Vec<u8>, DecodeError> {
    decode_content_borrowed(bytes, tag).map(<[u8]>::to_vec)
}

impl Canonical for Blob {
    const TAG: DomainTag = DomainTag::BLOB;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        encode_content(Self::TAG, &self.content)
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_content(bytes, Self::TAG).map(|content| Self { content })
    }
}

impl Canonical for Chunk {
    const TAG: DomainTag = DomainTag::CHUNK;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        encode_content(Self::TAG, &self.content)
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_content(bytes, Self::TAG).map(|content| Self { content })
    }
}

/// Reads a u64 that must fit in `T`.
fn ranged<T: TryFrom<u64>>(d: &mut Decoder<'_>, field: &'static str) -> Result<T, DecodeError> {
    T::try_from(d.u64()?).map_err(|_| DecodeError::InvalidValue { field })
}

impl Canonical for FileManifest {
    const TAG: DomainTag = DomainTag::FILE_MANIFEST;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(self.chunker_id.as_bytes());
        e.u64(self.params.min.into());
        e.u64(self.params.avg.into());
        e.u64(self.params.max.into());
        e.u64(self.params.normalization.into());
        e.u64(self.total_length);
        e.list(&self.chunks, |e, (id, len)| {
            id.encode_into(e);
            e.u64(*len);
        });
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let chunker_id = std::str::from_utf8(d.bytes()?)
            .map_err(|_| DecodeError::InvalidValue {
                field: "chunker id",
            })?
            .to_owned();
        let params = ChunkerParams {
            min: ranged(&mut d, "chunker min")?,
            avg: ranged(&mut d, "chunker avg")?,
            max: ranged(&mut d, "chunker max")?,
            normalization: ranged(&mut d, "chunker normalization")?,
        };
        let total_length = d.u64()?;
        let item_len = ObjectId::MIN_ENCODED_LEN.saturating_add(Decoder::MIN_U64_LEN);
        let chunks = d.list(item_len, |d| Ok((ObjectId::decode_from(d)?, d.u64()?)))?;
        d.finish()?;
        Ok(Self {
            chunker_id,
            params,
            total_length,
            chunks,
        })
    }
}

/// The kinds of object an object store accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// A [`Blob`].
    Blob,
    /// A [`Chunk`].
    Chunk,
    /// A [`FileManifest`].
    FileManifest,
    /// An M2 [`Tree`].
    Tree,
    /// An M2 [`Change`].
    Change,
    /// An M2 [`View`].
    View,
    /// An M2 [`Conflict`].
    Conflict,
    /// An M3 [`GitCommitRecord`].
    GitCommit,
    /// An M3 [`GitSyncRecord`].
    GitSync,
    /// An M3 [`GitLink`].
    GitLink,
    /// An M5 device-signed agent change warrant.
    AgentChangeWarrant,
}

/// Checks that `encoded` is a complete, valid object of a known kind, and returns its kind.
///
/// The kind is chosen by the domain tag. Bytes that start with no object tag
/// fail as [`DecodeError::UnknownRecord`] (or [`DecodeError::Truncated`] if
/// they are a cut-off blob tag). That is how an M2 reader fails cleanly on an
/// object kind a later version adds (E11).
pub fn check_object(encoded: &[u8]) -> Result<ObjectKind, DecodeError> {
    let has_tag = |tag: DomainTag| {
        encoded
            .strip_prefix(tag.name().as_bytes())
            .is_some_and(|rest| rest.first() == Some(&0))
    };
    if has_tag(Chunk::TAG) {
        decode_content_borrowed(encoded, Chunk::TAG).map(|_| ObjectKind::Chunk)
    } else if has_tag(FileManifest::TAG) {
        FileManifest::decode(encoded).map(|_| ObjectKind::FileManifest)
    } else if has_tag(Tree::TAG) {
        Tree::decode(encoded).map(|_| ObjectKind::Tree)
    } else if has_tag(Change::TAG) {
        Change::decode(encoded).map(|_| ObjectKind::Change)
    } else if has_tag(View::TAG) || has_tag(DomainTag::VIEW_V2) {
        View::decode(encoded).map(|_| ObjectKind::View)
    } else if has_tag(Conflict::TAG) {
        Conflict::decode(encoded).map(|_| ObjectKind::Conflict)
    } else if has_tag(GitCommitRecord::TAG) {
        GitCommitRecord::decode(encoded).map(|_| ObjectKind::GitCommit)
    } else if has_tag(GitSyncRecord::TAG) {
        GitSyncRecord::decode(encoded).map(|_| ObjectKind::GitSync)
    } else if has_tag(GitLink::TAG) {
        GitLink::decode(encoded).map(|_| ObjectKind::GitLink)
    } else if has_tag(AgentChangeWarrant::TAG) {
        Payload::<AgentChangeWarrant>::decode(encoded).map(|_| ObjectKind::AgentChangeWarrant)
    } else {
        decode_content_borrowed(encoded, Blob::TAG).map(|_| ObjectKind::Blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::HashAlgorithm;

    #[test]
    fn check_object_dispatches_on_tag() {
        let blob = Blob { content: vec![1] }.encode().unwrap();
        let chunk = Chunk { content: vec![1] }.encode().unwrap();
        assert_eq!(check_object(&blob), Ok(ObjectKind::Blob));
        assert_eq!(check_object(&chunk), Ok(ObjectKind::Chunk));
        for unknown in [
            &b"pqvcs/action/v1\0"[..],
            b"pqvcs/storedrecord/v1\0",
            b"pqvcs/publickey/v1\0",
            b"pqvcs/wcstate/v1\0",
            b"pqvcs/tree/v2\0",
            b"pqvcs/sealed/v1\0\0\0\0\0",
        ] {
            assert!(
                matches!(
                    check_object(unknown),
                    Err(DecodeError::UnknownRecord { .. })
                ),
                "{unknown:?}"
            );
        }
        assert_eq!(
            check_object(&chunk[..chunk.len() - 1]),
            Err(DecodeError::LengthExceedsInput)
        );
        let mut extra = blob.clone();
        extra.push(0);
        assert_eq!(check_object(&extra), Err(DecodeError::TrailingBytes));
    }

    #[test]
    fn check_object_validates_blob_and_chunk_framing_without_copying() {
        let payload = vec![0xAB; 256 * 1024];
        let blob = Blob {
            content: payload.clone(),
        }
        .encode()
        .unwrap();
        let chunk = Chunk {
            content: payload.clone(),
        }
        .encode()
        .unwrap();

        assert_eq!(check_object(&blob), Ok(ObjectKind::Blob));
        assert_eq!(check_object(&chunk), Ok(ObjectKind::Chunk));

        // Borrowed decoder returns a slice inside the input buffer (zero copy).
        let borrowed_blob = decode_content_borrowed(&blob, Blob::TAG).unwrap();
        assert_eq!(borrowed_blob, payload.as_slice());
        assert!(blob.as_ptr_range().contains(&borrowed_blob.as_ptr()));

        let borrowed_chunk = decode_content_borrowed(&chunk, Chunk::TAG).unwrap();
        assert_eq!(borrowed_chunk, payload.as_slice());
        assert!(chunk.as_ptr_range().contains(&borrowed_chunk.as_ptr()));

        // Truncated tag, truncated length prefix, truncated payload, and trailing bytes.
        assert_eq!(check_object(b"pqvcs/blob"), Err(DecodeError::Truncated));
        assert_eq!(
            check_object(b"pqvcs/blob/v1\0\0\0"),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            check_object(b"pqvcs/chunk/v1\0\0\0"),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            check_object(&blob[..blob.len() - 1]),
            Err(DecodeError::LengthExceedsInput)
        );
        assert_eq!(
            check_object(&chunk[..chunk.len() - 1]),
            Err(DecodeError::LengthExceedsInput)
        );
        let mut chunk_extra = chunk.clone();
        chunk_extra.push(0);
        assert_eq!(check_object(&chunk_extra), Err(DecodeError::TrailingBytes));
    }

    #[test]
    fn check_object_accepts_the_m2_history_kinds() {
        use crate::history::{ChangeId, ConflictOrigin, ConflictSide, EntryKind, TreeEntry};
        let id = ObjectId::of_encoded(HashAlgorithm::Sha512, b"x");
        let tree = Tree::new(vec![TreeEntry {
            name: b"a".to_vec(),
            kind: EntryKind::File,
            target: id.clone(),
        }])
        .unwrap();
        let change = Change {
            id: ChangeId([1; 16]),
            parents: vec![],
            predecessors: vec![],
            tree: id.clone(),
            description: vec![],
            time: 0,
        };
        let view = View::new(id.clone(), vec![]).unwrap();
        let conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::absent(),
            current: ConflictSide::entry(EntryKind::File, id.clone()),
            other: ConflictSide::absent(),
        };
        for (encoded, kind) in [
            (tree.encode().unwrap(), ObjectKind::Tree),
            (change.encode().unwrap(), ObjectKind::Change),
            (view.encode().unwrap(), ObjectKind::View),
            (conflict.encode().unwrap(), ObjectKind::Conflict),
        ] {
            assert_eq!(check_object(&encoded), Ok(kind));
            let mut extra = encoded.clone();
            extra.push(0);
            assert_eq!(check_object(&extra), Err(DecodeError::TrailingBytes));
        }
    }

    #[test]
    fn check_object_accepts_the_m3_git_kinds() {
        use crate::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};

        let format = ObjectFormat::Sha1;
        let git_id = git_object_id(format, GitObjectType::Commit, b"");
        let revision = ObjectId::of_encoded(HashAlgorithm::Sha384, b"revision");
        let commit =
            GitCommitRecord::new(git_id.clone(), vec![], revision, Origin::Exported, vec![])
                .unwrap();
        let sync = GitSyncRecord::new(
            format,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let link = GitLink { id: git_id };
        for (encoded, kind) in [
            (commit.encode().unwrap(), ObjectKind::GitCommit),
            (sync.encode().unwrap(), ObjectKind::GitSync),
            (link.encode().unwrap(), ObjectKind::GitLink),
        ] {
            assert_eq!(check_object(&encoded), Ok(kind));
        }
    }

    #[test]
    fn blob_and_chunk_differ_only_in_tag() {
        let b = Blob {
            content: b"x".to_vec(),
        }
        .encode()
        .unwrap();
        let c = Chunk {
            content: b"x".to_vec(),
        }
        .encode()
        .unwrap();
        assert_eq!(b, b"pqvcs/blob/v1\0\0\0\0\x01x");
        assert_eq!(c, b"pqvcs/chunk/v1\0\0\0\0\x01x");
        assert!(Chunk::decode(&b).is_err());
        assert!(Blob::decode(&c).is_err());
    }

    #[test]
    fn manifest_rejects_out_of_range_params_and_bad_utf8() {
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"c");
        let m = FileManifest {
            chunker_id: "fastcdc-2020".into(),
            params: ChunkerParams {
                min: 1,
                avg: 2,
                max: 3,
                normalization: 1,
            },
            total_length: 5,
            chunks: vec![(id, 5)],
        };
        let good = m.encode().unwrap();
        assert_eq!(FileManifest::decode(&good).unwrap(), m);

        // min as 2^32: the u64 at offset tag + 4 + 12.
        let mut bad = good.clone();
        let at = b"pqvcs/manifest/v1\0".len() + 4 + 12;
        bad[at + 3] = 1;
        assert_eq!(
            FileManifest::decode(&bad),
            Err(DecodeError::InvalidValue {
                field: "chunker min"
            })
        );

        let mut bad = good.clone();
        bad[b"pqvcs/manifest/v1\0".len() + 4] = 0xFF;
        assert_eq!(
            FileManifest::decode(&bad),
            Err(DecodeError::InvalidValue {
                field: "chunker id"
            })
        );
    }
}

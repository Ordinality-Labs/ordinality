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

use std::io;

use crate::chunk::ChunkerParams;
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::git::{GitCommitRecord, GitLink, GitSyncRecord};
use crate::hash::ObjectId;
use crate::history::{Change, Conflict, MultiConflict, Tree, View};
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

/// Exact encoded size for a single-bytes record (`tag`, NUL, 4-byte length, `content`),
/// or `0` if `content_len` exceeds `u32::MAX` (so `Encoder::bytes` reports
/// [`KernelError::InvalidParams`] without an oversized allocation).
fn content_encoded_capacity(tag: DomainTag, content_len: usize) -> usize {
    if u32::try_from(content_len).is_ok() {
        tag.name()
            .len()
            .checked_add(5)
            .and_then(|n| n.checked_add(content_len))
            .unwrap_or(0)
    } else {
        0
    }
}

/// Spare capacity reserved beyond the hinted payload length so `Read::read_to_end`
/// can perform its trailing EOF probe without reallocating the buffer.
const READ_TO_END_SLACK: usize = 32;

/// Header length in bytes for a single-bytes canonical object (`tag`, NUL, 4-byte BE length).
pub(crate) fn content_header_len(tag: DomainTag) -> usize {
    tag.name().len().saturating_add(5)
}

/// Allocates a single buffer pre-prefixed with `tag`, NUL, and a 4-byte length
/// placeholder so callers can read payload bytes directly into the tail without
/// an intermediate copy.
pub(crate) fn pre_prefixed_content_buf(tag: DomainTag, payload_hint: usize) -> io::Result<Vec<u8>> {
    let header_len = content_header_len(tag);
    let cap = header_len
        .saturating_add(payload_hint)
        .saturating_add(READ_TO_END_SLACK);
    let mut buf = Vec::new();
    buf.try_reserve_exact(cap)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    buf.extend_from_slice(tag.name().as_bytes());
    buf.push(0);
    buf.extend_from_slice(&[0u8; 4]);
    Ok(buf)
}

/// Writes the 4-byte big-endian payload length into a buffer created by
/// [`pre_prefixed_content_buf`] and returns the payload length in bytes.
pub(crate) fn finish_pre_prefixed_content(
    buf: &mut [u8],
    tag: DomainTag,
) -> Result<u64, KernelError> {
    let header_len = content_header_len(tag);
    let len_offset = tag.name().len().saturating_add(1);
    let payload_len = buf
        .len()
        .checked_sub(header_len)
        .ok_or(KernelError::InvalidParams(
            "pre-prefixed buffer shorter than canonical header",
        ))?;
    let len_u32 = u32::try_from(payload_len)
        .map_err(|_| KernelError::InvalidParams("canonical byte string exceeds u32::MAX bytes"))?;
    let slot = buf
        .get_mut(len_offset..header_len)
        .ok_or(KernelError::InvalidParams(
            "pre-prefixed buffer missing length slot",
        ))?;
    slot.copy_from_slice(&len_u32.to_be_bytes());
    Ok(u64::from(len_u32))
}

pub(crate) fn encode_content(tag: DomainTag, content: &[u8]) -> Result<Vec<u8>, KernelError> {
    let mut e = Encoder::with_capacity(tag, content_encoded_capacity(tag, content.len()));
    e.bytes(content);
    e.finish()
}

pub(crate) fn decode_content_slice(bytes: &[u8], tag: DomainTag) -> Result<&[u8], DecodeError> {
    let mut d = Decoder::new(bytes, tag)?;
    let content = d.bytes()?;
    d.finish()?;
    Ok(content)
}

fn decode_content(bytes: &[u8], tag: DomainTag) -> Result<Vec<u8>, DecodeError> {
    decode_content_slice(bytes, tag).map(<[u8]>::to_vec)
}

pub(crate) fn has_tag(encoded: &[u8], tag: DomainTag) -> bool {
    encoded
        .strip_prefix(tag.name().as_bytes())
        .is_some_and(|rest| rest.first() == Some(&0))
}

fn inspect_content_len(bytes: &[u8], tag: DomainTag) -> Result<u64, DecodeError> {
    let content = decode_content_slice(bytes, tag)?;
    u64::try_from(content.len()).map_err(|_| DecodeError::LengthExceedsInput)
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

/// The result of validating and inspecting a canonical stored object in one pass.
///
/// Payload-heavy [`Blob`] and [`Chunk`] objects are validated in place without
/// copying their byte slices; only their validated payload lengths are returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectedObject {
    /// A validated [`Blob`] and its payload length in bytes.
    Blob {
        /// The blob's byte length.
        len: u64,
    },
    /// A validated [`Chunk`] and its payload length in bytes.
    Chunk {
        /// The chunk's byte length.
        len: u64,
    },
    /// A decoded [`FileManifest`].
    FileManifest(FileManifest),
    /// A decoded [`Tree`].
    Tree(Tree),
    /// A decoded [`Change`].
    Change(Change),
    /// A decoded [`View`].
    View(View),
    /// A decoded [`Conflict`].
    Conflict(Conflict),
    /// A decoded [`MultiConflict`].
    MultiConflict(MultiConflict),
    /// A decoded [`GitCommitRecord`].
    GitCommit(GitCommitRecord),
    /// A decoded [`GitSyncRecord`].
    GitSync(GitSyncRecord),
    /// A decoded [`GitLink`].
    GitLink(GitLink),
    /// A decoded [`AgentChangeWarrant`] payload.
    AgentChangeWarrant(Box<Payload<AgentChangeWarrant>>),
}

impl InspectedObject {
    /// Returns the [`ObjectKind`] of this inspected object.
    pub fn kind(&self) -> ObjectKind {
        match self {
            Self::Blob { .. } => ObjectKind::Blob,
            Self::Chunk { .. } => ObjectKind::Chunk,
            Self::FileManifest(_) => ObjectKind::FileManifest,
            Self::Tree(_) => ObjectKind::Tree,
            Self::Change(_) => ObjectKind::Change,
            Self::View(_) => ObjectKind::View,
            Self::Conflict(_) | Self::MultiConflict(_) => ObjectKind::Conflict,
            Self::GitCommit(_) => ObjectKind::GitCommit,
            Self::GitSync(_) => ObjectKind::GitSync,
            Self::GitLink(_) => ObjectKind::GitLink,
            Self::AgentChangeWarrant(_) => ObjectKind::AgentChangeWarrant,
        }
    }
}

/// Validates that `encoded` is a complete, canonical object of a known kind
/// and returns its inspected representation in a single pass.
///
/// The kind is chosen by the domain tag. Bytes that start with no object tag
/// fail as [`DecodeError::UnknownRecord`] (or [`DecodeError::Truncated`] if
/// they are a cut-off blob tag). [`Blob`] and [`Chunk`] payloads are validated
/// in place without copying their bytes.
pub fn inspect_object(encoded: &[u8]) -> Result<InspectedObject, DecodeError> {
    let has_tag = |tag: DomainTag| has_tag(encoded, tag);
    if has_tag(Chunk::TAG) {
        inspect_content_len(encoded, Chunk::TAG).map(|len| InspectedObject::Chunk { len })
    } else if has_tag(FileManifest::TAG) {
        FileManifest::decode(encoded).map(InspectedObject::FileManifest)
    } else if has_tag(Tree::TAG) {
        Tree::decode(encoded).map(InspectedObject::Tree)
    } else if has_tag(Change::TAG) {
        Change::decode(encoded).map(InspectedObject::Change)
    } else if has_tag(View::TAG) || has_tag(DomainTag::VIEW_V2) || has_tag(DomainTag::VIEW_V3) {
        View::decode(encoded).map(InspectedObject::View)
    } else if has_tag(Conflict::TAG) {
        Conflict::decode(encoded).map(InspectedObject::Conflict)
    } else if has_tag(MultiConflict::TAG) {
        MultiConflict::decode(encoded).map(InspectedObject::MultiConflict)
    } else if has_tag(GitCommitRecord::TAG) {
        GitCommitRecord::decode(encoded).map(InspectedObject::GitCommit)
    } else if has_tag(GitSyncRecord::TAG) {
        GitSyncRecord::decode(encoded).map(InspectedObject::GitSync)
    } else if has_tag(GitLink::TAG) {
        GitLink::decode(encoded).map(InspectedObject::GitLink)
    } else if has_tag(AgentChangeWarrant::TAG) {
        Payload::<AgentChangeWarrant>::decode(encoded)
            .map(|p| InspectedObject::AgentChangeWarrant(Box::new(p)))
    } else {
        inspect_content_len(encoded, Blob::TAG).map(|len| InspectedObject::Blob { len })
    }
}

/// Checks that `encoded` is a complete, valid object of a known kind, and returns its kind.
///
/// The kind is chosen by the domain tag. Bytes that start with no object tag
/// fail as [`DecodeError::UnknownRecord`] (or [`DecodeError::Truncated`] if
/// they are a cut-off blob tag). That is how an M2 reader fails cleanly on an
/// object kind a later version adds (E11).
pub fn check_object(encoded: &[u8]) -> Result<ObjectKind, DecodeError> {
    inspect_object(encoded).map(|obj| obj.kind())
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
        let borrowed_blob = decode_content_slice(&blob, Blob::TAG).unwrap();
        assert_eq!(borrowed_blob, payload.as_slice());
        assert!(blob.as_ptr_range().contains(&borrowed_blob.as_ptr()));

        let borrowed_chunk = decode_content_slice(&chunk, Chunk::TAG).unwrap();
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

    #[test]
    fn encode_content_pre_sizes_and_matches_canonical_wire_format() {
        for payload in [vec![], b"hello".to_vec(), vec![0xAB; 65_536]] {
            for tag in [Blob::TAG, Chunk::TAG] {
                let encoded = encode_content(tag, &payload).unwrap();
                let expected_len = tag.name().len() + 1 + 4 + payload.len();
                assert_eq!(encoded.len(), expected_len);
                assert_eq!(encoded.capacity(), expected_len);

                let mut expected = Vec::with_capacity(expected_len);
                expected.extend_from_slice(tag.name().as_bytes());
                expected.push(0);
                expected.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                expected.extend_from_slice(&payload);
                assert_eq!(encoded, expected);
                assert_eq!(
                    decode_content_slice(&encoded, tag).unwrap(),
                    payload.as_slice()
                );
            }
        }
        assert_eq!(content_encoded_capacity(Blob::TAG, usize::MAX), 0);
        if usize::BITS > 32 {
            assert_eq!(
                content_encoded_capacity(Chunk::TAG, (u32::MAX as usize) + 1),
                0
            );
        }
    }

    #[test]
    fn pre_prefixed_content_buf_matches_encode_content() {
        for payload in [vec![], b"hello".to_vec(), vec![0xCD; 4_096]] {
            for tag in [Blob::TAG, Chunk::TAG] {
                let mut buf = pre_prefixed_content_buf(tag, payload.len()).unwrap();
                buf.extend_from_slice(&payload);
                let len = finish_pre_prefixed_content(&mut buf, tag).unwrap();
                assert_eq!(len, payload.len() as u64);
                assert_eq!(buf, encode_content(tag, &payload).unwrap());
            }
        }
        let mut short = vec![0u8; 4];
        assert!(matches!(
            finish_pre_prefixed_content(&mut short, Blob::TAG),
            Err(KernelError::InvalidParams(_))
        ));
    }

    #[test]
    fn decode_content_slice_and_check_object_reject_malformed_inputs() {
        // Cut-off blob tag.
        for truncated in [&b""[..], b"pqvcs", b"pqvcs/blob/v1"] {
            assert_eq!(check_object(truncated), Err(DecodeError::Truncated));
            assert_eq!(
                decode_content_slice(truncated, Blob::TAG),
                Err(DecodeError::Truncated)
            );
        }

        // Truncated 4-byte length prefix.
        for truncated_len in [
            &b"pqvcs/blob/v1\0"[..],
            b"pqvcs/blob/v1\0\x00\x00",
            b"pqvcs/chunk/v1\0\x00\x00\x01",
        ] {
            assert_eq!(check_object(truncated_len), Err(DecodeError::Truncated));
        }

        // Oversized length prefix.
        for oversized in [
            &b"pqvcs/blob/v1\0\xff\xff\xff\xff"[..],
            b"pqvcs/blob/v1\0\x00\x00\x00\x05abc",
            b"pqvcs/chunk/v1\0\xff\xff\xff\xff",
            b"pqvcs/chunk/v1\0\x00\x00\x00\x04xyz",
        ] {
            assert_eq!(
                check_object(oversized),
                Err(DecodeError::LengthExceedsInput)
            );
        }

        // Trailing bytes on chunk and blob.
        let mut chunk_extra = encode_content(Chunk::TAG, b"abc").unwrap();
        chunk_extra.push(0x42);
        assert_eq!(check_object(&chunk_extra), Err(DecodeError::TrailingBytes));
        assert_eq!(
            decode_content_slice(&chunk_extra, Chunk::TAG),
            Err(DecodeError::TrailingBytes)
        );
    }

    #[test]
    fn inspect_object_validates_blob_and_chunk_lengths_without_copying() {
        let blob_bytes = Blob {
            content: vec![0xAB; 4096],
        }
        .encode()
        .unwrap();
        let chunk_bytes = Chunk {
            content: vec![0xCD; 128 * 1024],
        }
        .encode()
        .unwrap();

        assert_eq!(
            inspect_object(&blob_bytes),
            Ok(InspectedObject::Blob { len: 4096 })
        );
        assert_eq!(
            inspect_object(&chunk_bytes),
            Ok(InspectedObject::Chunk { len: 128 * 1024 })
        );
        assert_eq!(check_object(&blob_bytes), Ok(ObjectKind::Blob));
        assert_eq!(check_object(&chunk_bytes), Ok(ObjectKind::Chunk));

        // Empty payloads are valid and report length 0.
        let empty_blob = Blob { content: vec![] }.encode().unwrap();
        let empty_chunk = Chunk { content: vec![] }.encode().unwrap();
        assert_eq!(
            inspect_object(&empty_blob),
            Ok(InspectedObject::Blob { len: 0 })
        );
        assert_eq!(
            inspect_object(&empty_chunk),
            Ok(InspectedObject::Chunk { len: 0 })
        );
    }

    #[test]
    fn inspect_object_matches_decode_errors_on_malformed_inputs() {
        let blob = Blob {
            content: b"hello".to_vec(),
        }
        .encode()
        .unwrap();
        let chunk = Chunk {
            content: b"world!".to_vec(),
        }
        .encode()
        .unwrap();

        // Truncated tag prefix for Blob.
        assert_eq!(inspect_object(b"pqvcs/blob"), Err(DecodeError::Truncated));
        assert_eq!(check_object(b"pqvcs/blob"), Err(DecodeError::Truncated));

        // Truncated length prefix.
        assert_eq!(
            inspect_object(b"pqvcs/chunk/v1\0\x00\x00"),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            Chunk::decode(b"pqvcs/chunk/v1\0\x00\x00"),
            Err(DecodeError::Truncated)
        );

        // Declared length exceeds input.
        assert_eq!(
            inspect_object(&blob[..blob.len() - 1]),
            Err(DecodeError::LengthExceedsInput)
        );
        assert_eq!(
            inspect_object(&chunk[..chunk.len() - 1]),
            Err(DecodeError::LengthExceedsInput)
        );

        // Trailing bytes.
        let mut blob_trailing = blob.clone();
        blob_trailing.push(0);
        let mut chunk_trailing = chunk.clone();
        chunk_trailing.push(0);
        assert_eq!(
            inspect_object(&blob_trailing),
            Err(DecodeError::TrailingBytes)
        );
        assert_eq!(
            inspect_object(&chunk_trailing),
            Err(DecodeError::TrailingBytes)
        );

        // Unknown record tag.
        assert!(matches!(
            inspect_object(b"pqvcs/future/v9\0\0\0\0\0"),
            Err(DecodeError::UnknownRecord { .. })
        ));
    }

    #[test]
    fn inspect_object_returns_decoded_structured_objects() {
        use crate::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
        use crate::history::{ChangeId, ConflictOrigin, ConflictSide, EntryKind, TreeEntry};

        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"ref");
        let manifest = FileManifest {
            chunker_id: "fastcdc-2020".into(),
            params: ChunkerParams {
                min: 1,
                avg: 2,
                max: 3,
                normalization: 1,
            },
            total_length: 10,
            chunks: vec![(id.clone(), 10)],
        };
        let tree = Tree::new(vec![TreeEntry {
            name: b"file".to_vec(),
            kind: EntryKind::File,
            target: id.clone(),
        }])
        .unwrap();
        let change = Change {
            id: ChangeId([7; 16]),
            parents: vec![id.clone()],
            predecessors: vec![],
            tree: id.clone(),
            description: b"desc".to_vec(),
            time: 42,
        };
        let view = View::new(id.clone(), vec![]).unwrap();
        let conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::absent(),
            current: ConflictSide::entry(EntryKind::File, id.clone()),
            other: ConflictSide::absent(),
        };
        let multi_conflict = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![ConflictSide::absent(), ConflictSide::absent()],
            adds: vec![
                ConflictSide::entry(EntryKind::File, id.clone()),
                ConflictSide::absent(),
                ConflictSide::absent(),
            ],
        };
        let git_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, b"");
        let commit =
            GitCommitRecord::new(git_id.clone(), vec![], id.clone(), Origin::Exported, vec![])
                .unwrap();
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let link = GitLink { id: git_id };

        assert_eq!(
            inspect_object(&manifest.encode().unwrap()),
            Ok(InspectedObject::FileManifest(manifest))
        );
        assert_eq!(
            inspect_object(&tree.encode().unwrap()),
            Ok(InspectedObject::Tree(tree))
        );
        assert_eq!(
            inspect_object(&change.encode().unwrap()),
            Ok(InspectedObject::Change(change))
        );
        assert_eq!(
            inspect_object(&view.encode().unwrap()),
            Ok(InspectedObject::View(view))
        );
        assert_eq!(
            inspect_object(&conflict.encode().unwrap()),
            Ok(InspectedObject::Conflict(conflict))
        );
        let multi_conflict_bytes = multi_conflict.encode().unwrap();
        assert_eq!(
            inspect_object(&multi_conflict_bytes),
            Ok(InspectedObject::MultiConflict(multi_conflict))
        );
        assert_eq!(
            check_object(&multi_conflict_bytes),
            Ok(ObjectKind::Conflict)
        );
        assert_eq!(
            inspect_object(&commit.encode().unwrap()),
            Ok(InspectedObject::GitCommit(commit))
        );
        assert_eq!(
            inspect_object(&sync.encode().unwrap()),
            Ok(InspectedObject::GitSync(sync))
        );
        assert_eq!(
            inspect_object(&link.encode().unwrap()),
            Ok(InspectedObject::GitLink(link))
        );
    }
}

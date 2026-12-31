//! Single-read helpers for writing and decoding stored blobs and chunked
//! `FileManifest` objects during Git export.

use pqvcs_cli_core::CliError;
use pqvcs_kernel::chunk::{
    read_file_from_encoded, read_file_length_from_encoded, read_file_to_writer_from_encoded,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::{decode_content_slice, has_tag, Blob};
use pqvcs_kernel::store::ObjectStore;

use super::LooseWriter;

/// Decodes an already-fetched stored file (reading manifest chunks from `store`
/// if needed) for clean conversion without re-reading `id`.
pub(crate) fn read_blob_source_from_encoded(
    store: &dyn ObjectStore,
    id: &ObjectId,
    encoded: &[u8],
) -> Result<Vec<u8>, CliError> {
    Ok(read_file_from_encoded(store, id, encoded)?)
}

/// Writes an already-fetched stored `Blob` or streams a chunked `FileManifest`
/// directly from `store` into `writer` without re-reading `id` from `store`.
pub(crate) fn write_blob_from_encoded(
    writer: &LooseWriter,
    store: &dyn ObjectStore,
    id: &ObjectId,
    encoded: &[u8],
) -> Result<GitId, CliError> {
    if has_tag(encoded, Blob::TAG) {
        let content =
            decode_content_slice(encoded, Blob::TAG).map_err(pqvcs_kernel::KernelError::from)?;
        return writer.write(GitObjectType::Blob, content);
    }
    let body_len = read_file_length_from_encoded(id, encoded)?;
    writer.write_stream(GitObjectType::Blob, body_len, |mut sink| {
        Ok(read_file_to_writer_from_encoded(
            store, id, encoded, &mut sink,
        )?)
    })
}

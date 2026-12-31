use std::io::Read as _;

use pqvcs_cli_git::git::promisor::try_decode_promisor_ref;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitPromisorRef, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use super::open_show_file;
use crate::error::CliError;
use crate::ops::test_support::fixture;
use crate::wc::overlay::ScanOverlayStore;

#[test]
fn open_show_file_reads_local_blob_and_manifest_in_single_pass() {
    let f = fixture();
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let params = ChunkerParams::default();

    // Small blob
    let blob_data = b"hello single-pass show";
    let blob_id = store_file(&overlay, HashAlgorithm::Sha384, blob_data, &params).unwrap();
    let encoded_blob = overlay.get(&blob_id).unwrap();
    assert!(try_decode_promisor_ref(&encoded_blob).unwrap().is_none());

    let mut reader = open_show_file(
        &f.repo,
        &overlay,
        &blob_id,
        &[b"hello.txt".to_vec()],
        EntryKind::File,
        &blob_id,
    )
    .unwrap();
    let mut read_back = Vec::new();
    reader.read_to_end(&mut read_back).unwrap();
    assert_eq!(read_back, blob_data);

    // Non-file kinds are rejected before reading the object store.
    assert!(matches!(
        open_show_file(
            &f.repo,
            &overlay,
            &blob_id,
            &[b"dir".to_vec()],
            EntryKind::Directory,
            &blob_id,
        ),
        Err(CliError::NotAFile(_))
    ));
    assert!(matches!(
        open_show_file(
            &f.repo,
            &overlay,
            &blob_id,
            &[b"conflict.txt".to_vec()],
            EntryKind::Conflict,
            &blob_id,
        ),
        Err(CliError::PathConflicted(_))
    ));
}

#[test]
fn open_show_file_detects_promisor_ref_and_attempts_hydration() {
    let f = fixture();
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);

    let promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    };
    let encoded = promisor.encode().unwrap();
    assert_eq!(try_decode_promisor_ref(&encoded).unwrap(), Some(promisor));
    let promisor_id = overlay.put(&encoded).unwrap();

    // In a non-colocated repo, `find_and_read_read_only` fails with `NotColocatable`
    // (or `CliError::Git` if Git is unavailable), proving the promisor hydration path
    // ran instead of failing as a non-file object in `open_file_from_encoded`.
    let err = match open_show_file(
        &f.repo,
        &overlay,
        &promisor_id,
        &[b"deferred.bin".to_vec()],
        EntryKind::File,
        &promisor_id,
    ) {
        Ok(_) => panic!("promisor ref without Git must fail hydration"),
        Err(err) => err,
    };
    assert!(
        matches!(err, CliError::NotColocatable(_) | CliError::Git { .. }),
        "expected NotColocatable or Git error from promisor hydration path, got {err:?}"
    );
}

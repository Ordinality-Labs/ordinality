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

#[test]
fn filter_and_hydrate_reads_each_blob_once_and_reuses_read_cache_in_diff() {
    use std::cell::Cell;

    use pqvcs_cli_core::wc::state::Entry;
    use pqvcs_cli_engine::commands::diff_core::{
        diff_planned_entry, DiffChangeKind, DiffDetail, DiffOptions, PlannedDiffEntry,
        WhitespaceMode,
    };
    use pqvcs_kernel::store::MemoryStore;
    use pqvcs_kernel::KernelError;

    struct CountingStore {
        inner: MemoryStore,
        gets: Cell<usize>,
        prefix_probes: Cell<usize>,
    }

    impl CountingStore {
        fn new(alg: HashAlgorithm) -> Self {
            Self {
                inner: MemoryStore::new(alg),
                gets: Cell::new(0),
                prefix_probes: Cell::new(0),
            }
        }
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<pqvcs_kernel::hash::ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &pqvcs_kernel::hash::ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }

        fn get_if_prefix(
            &self,
            id: &pqvcs_kernel::hash::ObjectId,
            prefix: &[u8],
            max_uncompressed_len_hint: Option<u64>,
        ) -> Result<Option<Vec<u8>>, KernelError> {
            self.prefix_probes.set(self.prefix_probes.get() + 1);
            self.inner
                .get_if_prefix(id, prefix, max_uncompressed_len_hint)
        }

        fn contains(&self, id: &pqvcs_kernel::hash::ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let f = fixture();
    let alg = f.repo.config().hash;
    let params = ChunkerParams::default();
    let backing = CountingStore::new(alg);

    let before_id = store_file(&backing, alg, b"line 1\nline 2\n", &params).unwrap();
    let after_id = store_file(&backing, alg, b"line 1\nline 2 modified\n", &params).unwrap();
    let dummy_tree = before_id.clone();

    // FullPatch / StatsOnly (hydrate = true): reads each backing blob once via `get`,
    // zero prefix probes, and subsequent `diff_planned_entry` hits `read_cache` (0 extra gets).
    {
        let overlay = ScanOverlayStore::new(&backing, alg);
        let mut planned = vec![PlannedDiffEntry {
            path: b"file.txt".to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Modified,
            before: Some(Entry {
                kind: EntryKind::File,
                target: before_id.clone(),
            }),
            after: Some(Entry {
                kind: EntryKind::File,
                target: after_id.clone(),
            }),
        }];

        super::filter_and_hydrate_planned_diffs(
            &f.repo,
            &overlay,
            Some(&dummy_tree),
            &dummy_tree,
            &mut planned,
            true,
        )
        .unwrap();
        assert_eq!(planned.len(), 1);
        assert_eq!(backing.gets.get(), 2, "each changed blob opened once");
        assert_eq!(
            backing.prefix_probes.get(),
            0,
            "read-through pass must not double-probe with get_if_prefix"
        );

        let opts = DiffOptions {
            context: 3,
            detail: DiffDetail::FullPatch,
            word_diff: false,
            find_renames: None,
            find_copies: None,
            whitespace: WhitespaceMode::Exact,
            ignore_blank_lines: false,
        };
        let diff = diff_planned_entry(&overlay, &planned[0], opts).unwrap();
        assert_eq!(diff.insertions, Some(1));
        assert_eq!(diff.deletions, Some(1));
        assert_eq!(
            backing.gets.get(),
            2,
            "diff_planned_entry must reuse ScanOverlayStore read_cache without reopening blobs"
        );
    }

    // MetadataOnly (hydrate = false): uses lightweight prefix probing only (0 full `get` calls).
    {
        backing.gets.set(0);
        backing.prefix_probes.set(0);
        let overlay = ScanOverlayStore::new(&backing, alg);
        let mut planned = vec![PlannedDiffEntry {
            path: b"file.txt".to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Modified,
            before: Some(Entry {
                kind: EntryKind::File,
                target: before_id.clone(),
            }),
            after: Some(Entry {
                kind: EntryKind::File,
                target: after_id.clone(),
            }),
        }];

        super::filter_and_hydrate_planned_diffs(
            &f.repo,
            &overlay,
            Some(&dummy_tree),
            &dummy_tree,
            &mut planned,
            false,
        )
        .unwrap();
        assert_eq!(planned.len(), 1);
        assert_eq!(
            backing.gets.get(),
            0,
            "MetadataOnly must not load full blob payloads"
        );
        assert_eq!(
            backing.prefix_probes.get(),
            2,
            "MetadataOnly must probe each candidate target once via get_if_prefix"
        );
    }

    // Large diff exceeding READ_CACHE_MAX_TOTAL_BYTES (4 MiB) falls back cleanly to prefix probing.
    {
        backing.gets.set(0);
        backing.prefix_probes.set(0);
        let overlay = ScanOverlayStore::new(&backing, alg);
        let mut planned = Vec::new();
        for idx in 0..30usize {
            let mut payload = vec![b'x'; 200 * 1024];
            payload[0] = u8::try_from(idx).unwrap();
            let id = store_file(&backing, alg, &payload, &params).unwrap();
            planned.push(PlannedDiffEntry {
                path: format!("large-{idx}.txt").into_bytes(),
                old_path: None,
                similarity: None,
                change: DiffChangeKind::Added,
                before: None,
                after: Some(Entry {
                    kind: EntryKind::File,
                    target: id,
                }),
            });
        }

        super::filter_and_hydrate_planned_diffs(
            &f.repo,
            &overlay,
            Some(&dummy_tree),
            &dummy_tree,
            &mut planned,
            true,
        )
        .unwrap();
        assert_eq!(planned.len(), 30);
        assert!(
            backing.gets.get() <= 22,
            "expected read-through to stop after 4 MiB cache budget, got {} gets",
            backing.gets.get()
        );
        assert!(
            backing.prefix_probes.get() >= 8,
            "expected remaining blobs beyond 4 MiB budget to fall back to prefix probing, got {} prefix probes",
            backing.prefix_probes.get()
        );
    }
}

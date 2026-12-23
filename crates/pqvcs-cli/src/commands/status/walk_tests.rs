use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::object::{Chunk, FileManifest};
use pqvcs_kernel::store::ObjectStore;

use super::tests::{file_entry, test_config};
use super::*;
use crate::git::config::AutoCrlf;
use crate::ops::test_support::fixture;

#[test]
fn line_endings_streams_crlf_and_skips_binary_and_oversized_chunks() {
    let f = fixture();
    let mut cache = TreeCache::new(f.repo.store());
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let git_dir = f.repo.root().join(".git");

    // 1. Small text CRLF-only edit (including CRLF split across the 8192-byte buffer boundary).
    let mut boundary_lf = vec![b'x'; 8191];
    boundary_lf.extend_from_slice(b"\ntail\n");
    let mut boundary_crlf = vec![b'x'; 8191];
    boundary_crlf.extend_from_slice(b"\r\ntail\r\n");
    let old_boundary = file_entry(&f.repo, &boundary_lf);
    let new_boundary = file_entry(&f.repo, &boundary_crlf);
    assert_eq!(
        line_endings::line_endings(
            &f.repo,
            &mut cache,
            b"boundary.txt",
            &old_boundary,
            &new_boundary,
            None,
        )
        .unwrap(),
        LineEndings::Only
    );

    // Identical and lone-\r vs \n edge cases return LineEndings::No.
    assert_eq!(
        line_endings::line_endings(
            &f.repo,
            &mut cache,
            b"same.txt",
            &old_boundary,
            &old_boundary,
            None,
        )
        .unwrap(),
        LineEndings::No
    );
    let lone_cr = file_entry(&f.repo, b"a\r");
    let lone_lf = file_entry(&f.repo, b"a\n");
    assert_eq!(
        line_endings::line_endings(&f.repo, &mut cache, b"cr.txt", &lone_cr, &lone_lf, None)
            .unwrap(),
        LineEndings::No
    );

    // 2. GitIgnoresOnly preserved when Git attributes clean the difference.
    let cfg_true = test_config(AutoCrlf::True);
    let mut lazy = LazyStatusAttributes::new(&f.repo, &git_dir, &empty_tree, &cfg_true);
    assert_eq!(
        line_endings::line_endings(
            &f.repo,
            &mut cache,
            b"boundary.txt",
            &old_boundary,
            &new_boundary,
            Some(&mut lazy),
        )
        .unwrap(),
        LineEndings::GitIgnoresOnly
    );

    // 3. Oversized FileManifest (> 1 MiB) returns LineEndings::No without reading any chunk.
    // The chunk ObjectIds are deliberately NOT stored in the ObjectStore: any chunk read would fail.
    let missing_chunk_a = ObjectId::of_encoded(f.repo.config().hash, b"unstored-oversized-a");
    let missing_chunk_b = ObjectId::of_encoded(f.repo.config().hash, b"unstored-oversized-b");
    let oversized_len = line_endings::MAX_LINE_ENDINGS_BYTES + 1;
    let oversized_params = pqvcs_kernel::chunk::ChunkerParams {
        max: 4 * 1024 * 1024,
        ..pqvcs_kernel::chunk::ChunkerParams::default()
    };
    let oversized_old_id = f
        .repo
        .store()
        .put(
            &FileManifest {
                chunker_id: pqvcs_kernel::chunk::CHUNKER_ID.into(),
                params: oversized_params,
                total_length: oversized_len,
                chunks: vec![(missing_chunk_a, oversized_len)],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let oversized_new_id = f
        .repo
        .store()
        .put(
            &FileManifest {
                chunker_id: pqvcs_kernel::chunk::CHUNKER_ID.into(),
                params: oversized_params,
                total_length: oversized_len,
                chunks: vec![(missing_chunk_b, oversized_len)],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let oversized_old = Entry {
        kind: EntryKind::File,
        target: oversized_old_id,
    };
    let oversized_new = Entry {
        kind: EntryKind::File,
        target: oversized_new_id,
    };
    assert_eq!(
        line_endings::line_endings(
            &f.repo,
            &mut cache,
            b"huge.bin",
            &oversized_old,
            &oversized_new,
            None,
        )
        .unwrap(),
        LineEndings::No
    );

    // 4. Binary FileManifest (<= 1 MiB) with NUL byte in chunk 0 returns LineEndings::No
    // without reading chunk 1 (chunk 1 is deliberately unstored).
    let bin_chunk_0_old = f
        .repo
        .store()
        .put(
            &Chunk {
                content: b"header\0binary\n".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let bin_chunk_0_new = f
        .repo
        .store()
        .put(
            &Chunk {
                content: b"header\0binary\r\n".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let unstored_tail = ObjectId::of_encoded(f.repo.config().hash, b"unstored-binary-tail");
    let bin_params = pqvcs_kernel::chunk::ChunkerParams {
        min: 1,
        avg: 4096,
        max: 65536,
        ..pqvcs_kernel::chunk::ChunkerParams::default()
    };
    let bin_old_id = f
        .repo
        .store()
        .put(
            &FileManifest {
                chunker_id: pqvcs_kernel::chunk::CHUNKER_ID.into(),
                params: bin_params,
                total_length: 14 + 4096,
                chunks: vec![(bin_chunk_0_old, 14), (unstored_tail.clone(), 4096)],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let bin_new_id = f
        .repo
        .store()
        .put(
            &FileManifest {
                chunker_id: pqvcs_kernel::chunk::CHUNKER_ID.into(),
                params: bin_params,
                total_length: 15 + 4096,
                chunks: vec![(bin_chunk_0_new, 15), (unstored_tail, 4096)],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let bin_old = Entry {
        kind: EntryKind::File,
        target: bin_old_id,
    };
    let bin_new = Entry {
        kind: EntryKind::File,
        target: bin_new_id,
    };
    assert_eq!(
        line_endings::line_endings(&f.repo, &mut cache, b"asset.bin", &bin_old, &bin_new, None)
            .unwrap(),
        LineEndings::No
    );
}

#[test]
fn walk_status_tree_portability_matches_portability_warnings() {
    use crate::wc::portable::{portability_warnings, windows_name_problem, Problem};
    use crate::wc::tree::{build_tree, EmptyDirs};

    let f = fixture();
    let blob = file_entry(&f.repo, b"data\n");
    let empty_dir = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();

    // `Tree` caps raw component names at 255 bytes, while `windows_name_problem`
    // flags components over 255 UTF-16 code units.
    assert_eq!(
        windows_name_problem("a".repeat(256).as_bytes()),
        Some(Problem::ComponentTooLong)
    );
    let max_component = format!("dir/{}", "a".repeat(255));
    let too_long_path = format!(
        "deep/{}/{}/{}/leaf.txt",
        "x".repeat(80),
        "y".repeat(80),
        "z".repeat(80)
    );

    let mut flat = BTreeMap::new();
    // Normal portable files
    flat.insert(b"ok/file.txt".to_vec(), blob.clone());
    // Case clash: file vs file
    flat.insert(b"README.md".to_vec(), blob.clone());
    flat.insert(b"readme.md".to_vec(), blob.clone());
    // Case clash: losing directory flags nested leaves, but child ReservedName takes precedence
    flat.insert(b"Src/a.rs".to_vec(), blob.clone());
    flat.insert(b"src/b.rs".to_vec(), blob.clone());
    flat.insert(b"src/CON".to_vec(), blob.clone());
    // Empty directory omitted under EmptyDirs::Omit must NOT cause a case clash with sibling file
    flat.insert(
        b"EmptyOnly".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir,
        },
    );
    flat.insert(b"emptyonly".to_vec(), blob.clone());
    // Reserved names, bad characters, trailing dots/spaces, non-UTF-8, component length, PathTooLong
    flat.insert(b"sub/nul.txt".to_vec(), blob.clone());
    flat.insert(b"bad:char.txt".to_vec(), blob.clone());
    flat.insert(b"trailing.".to_vec(), blob.clone());
    flat.insert(b"space ".to_vec(), blob.clone());
    flat.insert(b"non\xffutf8".to_vec(), blob.clone());
    flat.insert(max_component.into_bytes(), blob.clone());
    flat.insert(too_long_path.into_bytes(), blob.clone());
    // Ordering edge case: '-' (45) < '/' (47) so `foo-bar.` precedes `foo/COM1` in full-path order
    flat.insert(b"foo-bar.".to_vec(), blob.clone());
    flat.insert(b"foo/COM1".to_vec(), blob);

    let root_tree = build_tree(f.repo.store(), &flat).unwrap();

    let mut cache = TreeCache::new(f.repo.store());
    let mut flattened = BTreeMap::new();
    cache
        .flatten(&root_tree, &mut flattened, None, EmptyDirs::Omit)
        .unwrap();
    let tree_paths: Vec<&[u8]> = flattened.keys().map(Vec::as_slice).collect();
    let expected: Vec<(Vec<u8>, _)> = portability_warnings(f.repo.root(), &tree_paths)
        .into_iter()
        .map(|(p, problem)| (p.to_vec(), problem))
        .collect();

    let mut walk_cache = TreeCache::new(f.repo.store());
    let summary = walk_cache
        .walk_status_tree(&root_tree, f.repo.root(), true, |_, _| {})
        .unwrap();

    assert_eq!(summary.portability, expected);
    assert_eq!(
        summary.all_paths,
        flattened.keys().cloned().collect::<Vec<_>>()
    );
}

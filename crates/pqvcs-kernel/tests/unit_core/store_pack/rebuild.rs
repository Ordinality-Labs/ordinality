use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack::{
    get_from_packs, inspect_pack_indexes, rebuild_pack_index, write_pack, write_v1_pack,
    PackIndexIssueKind, HEADER_LEN, TRAILER_LEN,
};

use crate::test_dir::TestDir;

fn snapshot_dir(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            out.insert(
                entry.path().file_name().unwrap().into(),
                fs::read(entry.path()).unwrap(),
            );
        }
    }
    out
}

fn make_blob(content: Vec<u8>) -> (ObjectId, Vec<u8>) {
    let encoded = Blob { content }.encode().unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
    (id, encoded)
}

#[test]
fn rebuild_v1_pack_index_matches_original_bytes_and_restores_reads() {
    let dir = TestDir::new("rebuild-v1-pack-idx");
    let packs = dir.path().join("packs");

    let objs = vec![
        make_blob(b"v1 compressible ".repeat(256)),
        make_blob(b"tiny".to_vec()),
        make_blob((0..1024u32).flat_map(|n| n.to_be_bytes()).collect()),
    ];
    let summary = write_v1_pack(&packs, HashAlgorithm::Sha384, objs.clone()).unwrap();
    let orig_idx = fs::read(&summary.idx_path).unwrap();

    // Corrupt `.idx` -> detected by inspect_pack_indexes, rebuilt byte-identically.
    fs::write(&summary.idx_path, &orig_idx[..HEADER_LEN - 2]).unwrap();
    let issues = inspect_pack_indexes(&packs).unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].idx_path, summary.idx_path);
    assert_eq!(issues[0].pack_path, summary.pack_path);
    assert!(matches!(
        issues[0].kind,
        PackIndexIssueKind::CorruptIndex { .. }
    ));

    let rebuilt = rebuild_pack_index(&summary.pack_path).unwrap();
    assert_eq!(rebuilt.object_count, summary.object_count);
    assert_eq!(rebuilt.idx_path, summary.idx_path);
    assert_eq!(fs::read(&summary.idx_path).unwrap(), orig_idx);
    assert!(inspect_pack_indexes(&packs).unwrap().is_empty());

    for (id, bytes) in &objs {
        assert_eq!(get_from_packs(&packs, id).unwrap().as_ref(), Some(bytes));
    }
}

#[test]
fn rebuild_v2_delta_pack_index_matches_original_bytes_after_idx_deletion() {
    let dir = TestDir::new("rebuild-v2-delta-pack-idx");
    let packs = dir.path().join("packs");

    let base_content: Vec<u8> = (0..4096u32).flat_map(|n| n.to_be_bytes()).collect();
    let mut objs = Vec::new();
    for version in 0..8usize {
        let mut buf = base_content.clone();
        let pos = version * 512;
        buf[pos..pos + 32].fill(u8::try_from(version + 1).unwrap());
        objs.push(make_blob(buf));
    }

    let summary = write_pack(&packs, HashAlgorithm::Sha384, objs.clone()).unwrap();
    let orig_idx = fs::read(&summary.idx_path).unwrap();

    // Delete `.idx` -> inspect_pack_indexes reports MissingIndex without writing.
    fs::remove_file(&summary.idx_path).unwrap();
    let before = snapshot_dir(&packs);
    let issues = inspect_pack_indexes(&packs).unwrap();
    assert_eq!(before, snapshot_dir(&packs));
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].pack_path, summary.pack_path);
    assert_eq!(issues[0].idx_path, summary.idx_path);
    assert_eq!(issues[0].kind, PackIndexIssueKind::MissingIndex);

    // Rebuild `.idx` from v2 delta `.pack` and verify exact byte parity + reads.
    let rebuilt = rebuild_pack_index(&summary.pack_path).unwrap();
    assert_eq!(rebuilt.object_count, summary.object_count);
    assert_eq!(fs::read(&summary.idx_path).unwrap(), orig_idx);
    assert!(inspect_pack_indexes(&packs).unwrap().is_empty());

    for (id, bytes) in &objs {
        assert_eq!(get_from_packs(&packs, id).unwrap().as_ref(), Some(bytes));
    }
}

#[test]
fn rebuild_pack_index_rejects_corrupt_pack_without_publishing_idx() {
    let dir = TestDir::new("rebuild-corrupt-pack");
    let packs = dir.path().join("packs");

    let objs = vec![
        make_blob(b"payload-a ".repeat(200)),
        make_blob(b"payload-b ".repeat(200)),
    ];
    let summary = write_pack(&packs, HashAlgorithm::Sha384, objs).unwrap();
    let orig_pack = fs::read(&summary.pack_path).unwrap();
    fs::remove_file(&summary.idx_path).unwrap();

    // 1. Corrupted payload byte (breaks entry CRC & trailer CRC).
    let mut bad_payload = orig_pack.clone();
    let mid = bad_payload.len() / 2;
    bad_payload[mid] ^= 0xFF;
    fs::write(&summary.pack_path, &bad_payload).unwrap();
    let before = snapshot_dir(&packs);
    let err = rebuild_pack_index(&summary.pack_path).unwrap_err();
    assert!(matches!(
        err,
        KernelError::PackFile { ref path, .. } if *path == summary.pack_path
    ));
    assert_eq!(before, snapshot_dir(&packs));
    assert!(!summary.idx_path.exists());

    // 2. Corrupted trailer CRC only.
    let mut bad_trailer = orig_pack.clone();
    let last = bad_trailer.len() - 1;
    bad_trailer[last] ^= 0x01;
    fs::write(&summary.pack_path, &bad_trailer).unwrap();
    let before = snapshot_dir(&packs);
    let err = rebuild_pack_index(&summary.pack_path).unwrap_err();
    assert!(matches!(
        err,
        KernelError::PackFile { ref path, ref reason }
            if *path == summary.pack_path && reason.contains("CRC32C trailer")
    ));
    assert_eq!(before, snapshot_dir(&packs));

    // 3. Truncated packfile.
    fs::write(
        &summary.pack_path,
        &orig_pack[..orig_pack.len() - TRAILER_LEN - 2],
    )
    .unwrap();
    let before = snapshot_dir(&packs);
    let err = rebuild_pack_index(&summary.pack_path).unwrap_err();
    assert!(matches!(
        err,
        KernelError::PackFile { ref path, .. } if *path == summary.pack_path
    ));
    assert_eq!(before, snapshot_dir(&packs));

    // 4. Bad magic header.
    let mut bad_magic = orig_pack;
    bad_magic[0] = b'X';
    fs::write(&summary.pack_path, &bad_magic).unwrap();
    let before = snapshot_dir(&packs);
    let err = rebuild_pack_index(&summary.pack_path).unwrap_err();
    assert!(matches!(
        err,
        KernelError::PackFile { ref path, ref reason }
            if *path == summary.pack_path && reason.contains("magic")
    ));
    assert_eq!(before, snapshot_dir(&packs));
}

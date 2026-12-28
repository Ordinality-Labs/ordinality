use std::fs;

use pqvcs_kernel::encoding::Canonical;

use crate::error::CliError;
use crate::ops::test_support::TestDir;
use crate::wc::portable::NameFolding;

use super::framing::{
    encode_wc_state_bytes_with_opt_out, MAX_WC_STATE_LEN, WC_STATE_COMP_ZSTD, WC_STATE_HEADER_LEN,
    WC_STATE_MAGIC,
};
use super::tests::populated_state;
use super::{WcState, WcStateDelta, FILE_NAME, JOURNAL_FILE_NAME};

#[test]
fn save_to_compresses_large_state_and_falls_back_to_raw_for_tiny_state() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);

    // Large state compresses with `\0ORDWC\x01` header and shrinks substantially.
    let large = populated_state(200, 10_000);
    let canonical = large.encode().unwrap();
    assert!(canonical.starts_with(b"pqvcs/wcstate/v1\0"));

    large.save_to(&dir.0).unwrap();
    let disk_bytes = fs::read(&base_path).unwrap();
    assert_eq!(disk_bytes.get(..7), Some(WC_STATE_MAGIC.as_slice()));
    assert_eq!(disk_bytes.get(7), Some(&WC_STATE_COMP_ZSTD));
    let declared_len = u32::from_be_bytes(disk_bytes.get(8..12).unwrap().try_into().unwrap());
    assert_eq!(declared_len as usize, canonical.len());
    assert!(
        disk_bytes.len() < canonical.len(),
        "expected compressed wc-state ({}) < canonical ({})",
        disk_bytes.len(),
        canonical.len()
    );

    // Both full and scoped loaders decode the compressed base identically.
    let loaded = WcState::load_from_optional(&base_path).unwrap().unwrap();
    assert_eq!(loaded, large);
    let scoped = WcState::load_scoped_from_optional(
        &base_path,
        &[b"src/mod_0001".to_vec()],
        NameFolding::default(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(scoped.written_ms, large.written_ms);
    assert_eq!(scoped.records.len(), 50);
    for (p, rec) in scoped.records.iter() {
        assert_eq!(large.records.get(p), Some(rec));
    }

    // Tiny empty state cannot shrink below raw canonical size, so it is stored raw.
    let empty = WcState::new(42);
    let empty_canonical = empty.encode().unwrap();
    empty.save_to(&dir.0).unwrap();
    let empty_disk = fs::read(&base_path).unwrap();
    assert_eq!(empty_disk, empty_canonical);
    assert_eq!(
        WcState::load_from_optional(&base_path).unwrap().unwrap(),
        empty
    );
}

#[test]
fn opt_out_stores_raw_canonical_bytes_and_loads_cleanly() {
    let state = populated_state(120, 5_000);
    let canonical = state.encode().unwrap();

    let raw = encode_wc_state_bytes_with_opt_out(&canonical, true);
    assert_eq!(raw.as_ref(), canonical.as_slice());

    let framed = encode_wc_state_bytes_with_opt_out(&canonical, false);
    assert_eq!(framed.get(..7), Some(WC_STATE_MAGIC.as_slice()));
    assert!(framed.len() < canonical.len());

    // End-to-end save_to honors ORD_WC_STATE_COMPRESSION=0.
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    {
        let mut guard = crate::env::EnvGuard::new();
        guard.set(super::framing::WC_STATE_COMPRESSION_ENV, "0");
        state.save_to(&dir.0).unwrap();
    }
    let disk_raw = fs::read(&base_path).unwrap();
    assert_eq!(disk_raw, canonical);
    assert_eq!(WcState::load_from(&base_path).unwrap(), state);
}

#[test]
fn legacy_uncompressed_wc_state_loads_in_full_and_scoped_and_upgrades_on_save() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);

    let state = populated_state(120, 7_000);
    let legacy_bytes = state.encode().unwrap();
    assert_eq!(legacy_bytes.first(), Some(&b'p'));
    fs::write(&base_path, &legacy_bytes).unwrap();

    let loaded = WcState::load_from_optional(&base_path).unwrap().unwrap();
    assert_eq!(loaded, state);

    let scoped = WcState::load_scoped_from_optional(
        &base_path,
        &[b"src/mod_0000".to_vec()],
        NameFolding::default(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(scoped.records.len(), 50);
    assert_eq!(scoped.written_ms, state.written_ms);

    // Next base save writes the compressed format transparently.
    loaded.save_to(&dir.0).unwrap();
    let upgraded_disk = fs::read(&base_path).unwrap();
    assert_eq!(upgraded_disk.get(..7), Some(WC_STATE_MAGIC.as_slice()));
    assert!(upgraded_disk.len() < legacy_bytes.len());
    assert_eq!(WcState::load_from(&base_path).unwrap(), state);
}

#[test]
fn compressed_wc_state_rejects_corrupted_headers_lengths_and_frames() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);

    let state = populated_state(120, 9_000);
    state.save_to(&dir.0).unwrap();
    let valid_disk = fs::read(&base_path).unwrap();
    assert_eq!(valid_disk.get(..7), Some(WC_STATE_MAGIC.as_slice()));
    let valid_len = u32::from_be_bytes(valid_disk.get(8..12).unwrap().try_into().unwrap());

    let assert_corrupt = |label: &str, bytes: &[u8]| {
        fs::write(&base_path, bytes).unwrap();
        let full_err = WcState::load_from_optional(&base_path).unwrap_err();
        assert!(
            matches!(full_err, CliError::CorruptLocalMetadata { .. }),
            "full load case '{label}': expected CorruptLocalMetadata, got {full_err:?}"
        );
        let scoped_err = WcState::load_scoped_from_optional(
            &base_path,
            &[b"src/mod_0000".to_vec()],
            NameFolding::default(),
        )
        .unwrap_err();
        assert!(
            matches!(scoped_err, CliError::CorruptLocalMetadata { .. }),
            "scoped load case '{label}': expected CorruptLocalMetadata, got {scoped_err:?}"
        );
    };

    // 1. Truncated headers (< 12 bytes starting with NUL)
    assert_corrupt("single-nul", &[0]);
    assert_corrupt("short-header", valid_disk.get(..11).unwrap());

    // 2. Bad magic
    let mut bad_magic = valid_disk.clone();
    if let Some(b) = bad_magic.get_mut(3) {
        *b ^= 0xFF;
    }
    assert_corrupt("bad-magic", &bad_magic);

    // 3. Unknown codec tag
    let mut bad_codec = valid_disk.clone();
    if let Some(b) = bad_codec.get_mut(7) {
        *b = 0x7F;
    }
    assert_corrupt("unknown-codec", &bad_codec);

    // 4. Zero and oversized declared uncompressed lengths
    let mut zero_len = valid_disk.clone();
    zero_len
        .get_mut(8..12)
        .unwrap()
        .copy_from_slice(&0u32.to_be_bytes());
    assert_corrupt("zero-len", &zero_len);

    let mut oversized_plus_one = valid_disk.clone();
    oversized_plus_one.get_mut(8..12).unwrap().copy_from_slice(
        &u32::try_from(MAX_WC_STATE_LEN.saturating_add(1))
            .unwrap()
            .to_be_bytes(),
    );
    assert_corrupt("oversized-max-plus-1", &oversized_plus_one);

    let mut oversized_u32_max = valid_disk.clone();
    oversized_u32_max
        .get_mut(8..12)
        .unwrap()
        .copy_from_slice(&u32::MAX.to_be_bytes());
    assert_corrupt("oversized-u32-max", &oversized_u32_max);

    // 5. Empty and truncated Zstd payload
    assert_corrupt(
        "empty-payload",
        valid_disk.get(..WC_STATE_HEADER_LEN).unwrap(),
    );
    assert_corrupt(
        "truncated-payload",
        valid_disk
            .get(..valid_disk.len().saturating_sub(4))
            .unwrap(),
    );

    // 6. Trailing garbage after valid Zstd frame
    let mut trailing_one = valid_disk.clone();
    trailing_one.push(0x00);
    assert_corrupt("trailing-single-byte", &trailing_one);

    let mut trailing_four = valid_disk.clone();
    trailing_four.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    assert_corrupt("trailing-four-bytes", &trailing_four);

    // 7. Declared length mismatch (smaller and larger than actual decompressed length)
    let mut smaller_len = valid_disk.clone();
    smaller_len
        .get_mut(8..12)
        .unwrap()
        .copy_from_slice(&16u32.to_be_bytes());
    assert_corrupt("declared-len-smaller", &smaller_len);

    let mut larger_len = valid_disk.clone();
    larger_len
        .get_mut(8..12)
        .unwrap()
        .copy_from_slice(&valid_len.saturating_add(32).to_be_bytes());
    assert_corrupt("declared-len-larger", &larger_len);

    // 8. Bit flip inside compressed payload
    let mut flipped = valid_disk.clone();
    let mid =
        WC_STATE_HEADER_LEN.saturating_add(flipped.len().saturating_sub(WC_STATE_HEADER_LEN) / 2);
    if let Some(b) = flipped.get_mut(mid) {
        *b ^= 0x01;
    }
    assert_corrupt("flipped-payload-bit", &flipped);
}

#[test]
fn journal_compaction_uses_uncompressed_basis_against_compressed_base() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let state = populated_state(200, 10_000);
    let canonical_len = state.encode().unwrap().len() as u64;
    state.save_to(&dir.0).unwrap();
    let compressed_disk = fs::read(&base_path).unwrap();
    let compressed_len = compressed_disk.len() as u64;
    assert_eq!(compressed_disk.get(..7), Some(WC_STATE_MAGIC.as_slice()));
    assert!(
        compressed_len.saturating_mul(2) < canonical_len,
        "test requires >2x compression ratio (compressed={compressed_len}, canonical={canonical_len})"
    );

    // Append enough TimestampOnly frames to exceed 10% of compressed_len while
    // staying below 10% of canonical_len; journal must NOT prematurely compact.
    let mut loaded = WcState::load_from(&base_path).unwrap();
    let target_journal_len = compressed_len / 10 + 64;
    let frames_needed = usize::try_from(target_journal_len / 17 + 1).unwrap();
    assert!(frames_needed < 256);
    assert!(
        (40u64.saturating_add((frames_needed as u64).saturating_mul(17))).saturating_mul(10)
            <= canonical_len
    );

    for i in 1..=frames_needed {
        let ts = 10_000u64.saturating_add(i as u64);
        loaded.written_ms = ts;
        loaded
            .save_with_delta_to(
                &dir.0,
                Some(&WcStateDelta::TimestampOnly { written_ms: ts }),
            )
            .unwrap();
    }
    assert!(
        jpath.exists(),
        "journal must stay active past 10% of compressed base when below 10% of uncompressed base"
    );
    assert_eq!(fs::read(&base_path).unwrap(), compressed_disk);
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);

    // Scoped loader also replays the journal bound to the compressed on-disk base.
    let scoped = WcState::load_scoped_from_optional(
        &base_path,
        &[b"src/mod_0000".to_vec()],
        NameFolding::default(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(scoped.written_ms, loaded.written_ms);
    assert_eq!(scoped.records.len(), 50);
}

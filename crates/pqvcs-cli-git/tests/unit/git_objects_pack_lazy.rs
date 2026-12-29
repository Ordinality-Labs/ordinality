use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::objects::pack::{take_pack_read_stats, PackIndex, PackStore};
use pqvcs_cli_git::git::objects::zlib::take_loose_object_opens;
use pqvcs_cli_git::git::objects::{take_cat_file_starts, CatFile};
use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;

const IDX_HEADER_AND_FANOUT_LEN: usize = 8 + 256 * 4;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path =
            pqvcs_cli_core::test_tmp::temp_root().join(format!("ord-git-pack-lazy-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_git_repo(root: &Path, format: ObjectFormat) -> Git {
    let git_exe = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let format_arg = match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    };
    let status = std::process::Command::new(&git_exe)
        .current_dir(root)
        .args(["init", "-q", "-b", "main", "--object-format", format_arg])
        .status()
        .unwrap();
    assert!(status.success());
    let git = Git::find(root).unwrap();
    for (k, v) in [
        ("user.name", "Test User"),
        ("user.email", "test@example.invalid"),
    ] {
        git.run(&[OsStr::new("config"), OsStr::new(k), OsStr::new(v)], b"")
            .unwrap();
    }
    git
}

fn parse_git_id(format: ObjectFormat, bytes: &[u8]) -> GitId {
    let hex_str = std::str::from_utf8(bytes).unwrap().trim();
    GitId::new(format, &hex::decode(hex_str).unwrap()).unwrap()
}

fn build_synthetic_idx_v2(format: ObjectFormat, entries: &[(Vec<u8>, u64)]) -> Vec<u8> {
    let hash_len = format.digest_len();
    let mut sorted: Vec<(&[u8], u64)> = entries
        .iter()
        .map(|(oid, off)| (oid.as_slice(), *off))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut out = Vec::new();
    out.extend_from_slice(&[0xff, 0x74, 0x4f, 0x63]);
    out.extend_from_slice(&2u32.to_be_bytes());

    let mut count = 0u32;
    for bucket in 0u8..=255 {
        while (count as usize) < sorted.len() && sorted[count as usize].0[0] <= bucket {
            count += 1;
        }
        out.extend_from_slice(&count.to_be_bytes());
    }

    for (oid, _) in &sorted {
        assert_eq!(oid.len(), hash_len);
        out.extend_from_slice(oid);
    }

    for _ in &sorted {
        out.extend_from_slice(&0u32.to_be_bytes());
    }

    let mut large_offsets: Vec<u64> = Vec::new();
    for (_, offset) in &sorted {
        if *offset < 0x8000_0000 {
            out.extend_from_slice(&(*offset as u32).to_be_bytes());
        } else {
            let idx = large_offsets.len() as u32;
            large_offsets.push(*offset);
            out.extend_from_slice(&(0x8000_0000 | idx).to_be_bytes());
        }
    }

    for large in &large_offsets {
        out.extend_from_slice(&large.to_be_bytes());
    }

    out.resize(out.len() + 2 * hash_len, 0);
    out
}

fn make_oid(format: ObjectFormat, bucket: u8, seq: u32) -> Vec<u8> {
    let len = format.digest_len();
    let mut oid = vec![0u8; len];
    oid[0] = bucket;
    oid[len - 4..].copy_from_slice(&seq.to_be_bytes());
    oid
}

#[test]
fn large_pack_index_opens_lazily_searches_32bit_and_64bit_offsets_and_promotes_to_memory() {
    let scratch = Scratch::new();

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        // Build > 256 KiB .idx with ~11,000 entries across buckets 0x00..=0xfe,
        // leaving bucket 0xff empty and packing 600 entries into bucket 0x42 so
        // binary search exercises both file seeks (> 4 KiB) and the <= 4 KiB window.
        let mut entries: Vec<(Vec<u8>, u64)> = Vec::with_capacity(11_000);
        for i in 0..10_400u32 {
            let bucket = (i % 0xfe) as u8;
            let seq = i * 2 + 2;
            let offset = if i % 100 == 0 {
                0x8000_0000u64 + u64::from(i) * 16
            } else {
                12u64 + u64::from(i) * 32
            };
            entries.push((make_oid(format, bucket, seq), offset));
        }
        // Dense bucket 0x42 with 600 entries (12,000 bytes for SHA-1, 19,200 bytes for SHA-256).
        for j in 0..600u32 {
            let seq = 100_000 + j * 2;
            let offset = match j {
                0 => 12u64,
                1 => 0x7fff_ffffu64,
                300 => 0x8000_0000u64,
                599 => 0x0000_0005_1234_5678u64,
                _ => 4096u64 + u64::from(j) * 64,
            };
            entries.push((make_oid(format, 0x42, seq), offset));
        }

        let raw = build_synthetic_idx_v2(format, &entries);
        assert!(
            raw.len() > 256 * 1024,
            "synthetic .idx must exceed eager-load threshold, got {} bytes",
            raw.len()
        );
        let idx_path = scratch.0.join(format!("large_{format:?}.idx"));
        fs::write(&idx_path, &raw).unwrap();

        // Opening the large .idx must read only the 1,032-byte header + fanout table.
        let _ = take_pack_read_stats();
        let mut idx = PackIndex::open(&idx_path, format).unwrap();
        let open_stats = take_pack_read_stats();
        assert_eq!(open_stats.idx_bytes_read, IDX_HEADER_AND_FANOUT_LEN);
        assert_eq!(open_stats.idx_seeks, 0);
        assert_eq!(open_stats.idx_promotions, 0);

        // Empty bucket (0xff) must return None with zero syscalls.
        let _ = take_pack_read_stats();
        let empty_bucket_id = GitId::new(format, &make_oid(format, 0xff, 1)).unwrap();
        assert_eq!(idx.find_offset(&empty_bucket_id), None);
        let empty_stats = take_pack_read_stats();
        assert_eq!(empty_stats.idx_bytes_read, 0);
        assert_eq!(empty_stats.idx_seeks, 0);
        assert_eq!(empty_stats.idx_promotions, 0);

        // On-demand lookups for 32-bit, 64-bit, boundary, and missing entries in dense bucket.
        let id_32_min = GitId::new(format, &make_oid(format, 0x42, 100_000)).unwrap();
        let id_32_max = GitId::new(format, &make_oid(format, 0x42, 100_002)).unwrap();
        let id_64_boundary =
            GitId::new(format, &make_oid(format, 0x42, 100_000 + 300 * 2)).unwrap();
        let id_64_large = GitId::new(format, &make_oid(format, 0x42, 100_000 + 599 * 2)).unwrap();
        let id_missing_dense =
            GitId::new(format, &make_oid(format, 0x42, 100_000 + 300 * 2 + 1)).unwrap();

        let _ = take_pack_read_stats();
        assert_eq!(idx.find_offset(&id_32_min), Some(12));
        assert_eq!(idx.find_offset(&id_32_max), Some(0x7fff_ffff));
        assert_eq!(idx.find_offset(&id_64_boundary), Some(0x8000_0000));
        assert_eq!(idx.find_offset(&id_64_large), Some(0x0000_0005_1234_5678));
        assert_eq!(idx.find_offset(&id_missing_dense), None);
        let on_demand_stats = take_pack_read_stats();
        assert!(on_demand_stats.idx_seeks > 0);
        assert!(
            on_demand_stats.idx_bytes_read < raw.len() / 4,
            "on-demand lookups should read a small fraction of the file, read {} / {}",
            on_demand_stats.idx_bytes_read,
            raw.len()
        );
        assert_eq!(on_demand_stats.idx_promotions, 0);

        // We have done 5 non-empty-bucket lookups so far; perform 58 more (total 63)
        // and verify promotion has not triggered yet.
        let _ = take_pack_read_stats();
        for step in 0..58u32 {
            let probe = GitId::new(format, &make_oid(format, 0x42, 100_000 + step * 2)).unwrap();
            assert!(idx.find_offset(&probe).is_some());
        }
        let pre_promote_stats = take_pack_read_stats();
        assert_eq!(pre_promote_stats.idx_promotions, 0);

        // The 64th lookup triggers promotion to memory.
        let _ = take_pack_read_stats();
        assert_eq!(idx.find_offset(&id_64_large), Some(0x0000_0005_1234_5678));
        let promote_stats = take_pack_read_stats();
        assert_eq!(promote_stats.idx_promotions, 1);
        assert_eq!(promote_stats.idx_bytes_read, raw.len());

        // Subsequent lookups after promotion must issue zero seeks and zero reads.
        let _ = take_pack_read_stats();
        assert_eq!(idx.find_offset(&id_32_min), Some(12));
        assert_eq!(idx.find_offset(&id_32_max), Some(0x7fff_ffff));
        assert_eq!(idx.find_offset(&id_64_boundary), Some(0x8000_0000));
        assert_eq!(idx.find_offset(&id_64_large), Some(0x0000_0005_1234_5678));
        assert_eq!(idx.find_offset(&id_missing_dense), None);
        let post_promote_stats = take_pack_read_stats();
        assert_eq!(post_promote_stats.idx_seeks, 0);
        assert_eq!(post_promote_stats.idx_bytes_read, 0);
        assert_eq!(post_promote_stats.idx_promotions, 0);
    }
}

#[test]
fn large_pack_index_rejects_corrupt_header_fanout_and_length_on_open() {
    let scratch = Scratch::new();
    let format = ObjectFormat::Sha1;
    let entries: Vec<(Vec<u8>, u64)> = (0..10_500u32)
        .map(|i| (make_oid(format, (i % 256) as u8, i), 12u64 + u64::from(i)))
        .collect();
    let raw = build_synthetic_idx_v2(format, &entries);
    assert!(raw.len() > 256 * 1024);

    // Bad magic.
    let mut bad_magic = raw.clone();
    bad_magic[0] = 0x00;
    let p_magic = scratch.0.join("bad_magic.idx");
    fs::write(&p_magic, &bad_magic).unwrap();
    assert!(PackIndex::open(&p_magic, format).is_none());

    // Bad version (v3).
    let mut bad_version = raw.clone();
    bad_version[7] = 3;
    let p_ver = scratch.0.join("bad_ver.idx");
    fs::write(&p_ver, &bad_version).unwrap();
    assert!(PackIndex::open(&p_ver, format).is_none());

    // Non-monotonic fanout.
    let mut bad_fanout = raw.clone();
    let pos = 8 + 0x80 * 4;
    bad_fanout[pos..pos + 4].copy_from_slice(&0u32.to_be_bytes());
    let p_fanout = scratch.0.join("bad_fanout.idx");
    fs::write(&p_fanout, &bad_fanout).unwrap();
    assert!(PackIndex::open(&p_fanout, format).is_none());

    // Truncated by 1 byte.
    let p_trunc = scratch.0.join("truncated.idx");
    fs::write(&p_trunc, &raw[..raw.len() - 1]).unwrap();
    assert!(PackIndex::open(&p_trunc, format).is_none());

    // Misaligned 64-bit table (+4 bytes instead of multiple of 8).
    let mut misaligned = raw;
    misaligned.extend_from_slice(&[0u8; 4]);
    let p_align = scratch.0.join("misaligned.idx");
    fs::write(&p_align, &misaligned).unwrap();
    assert!(PackIndex::open(&p_align, format).is_none());
}

#[test]
fn pack_store_and_cat_file_read_lazily_with_large_synthetic_idx_and_zero_loose_opens() {
    let scratch = Scratch::new();
    let git = init_git_repo(&scratch.0, ObjectFormat::Sha1);
    let blob_body = b"packed blob read via lazy large pack index\n";
    fs::write(scratch.0.join("hello.txt"), blob_body).unwrap();
    git.run(&[OsStr::new("add"), OsStr::new(".")], b"").unwrap();
    git.run(
        &[
            OsStr::new("commit"),
            OsStr::new("-q"),
            OsStr::new("-m"),
            OsStr::new("initial"),
        ],
        b"",
    )
    .unwrap();
    git.run(
        &[
            OsStr::new("gc"),
            OsStr::new("--quiet"),
            OsStr::new("--prune=now"),
        ],
        b"",
    )
    .unwrap();

    let blob_id = parse_git_id(
        ObjectFormat::Sha1,
        &git.run(
            &[OsStr::new("rev-parse"), OsStr::new("HEAD:hello.txt")],
            b"",
        )
        .unwrap(),
    );

    // Find the real pack's .idx and discover the real blob offset, then rewrite
    // that .idx with 10,500 synthetic padding OIDs + the real blob OID so the
    // on-disk .idx exceeds 256 KiB while still pointing into the real .pack.
    let pack_dir = git.common_dir().join("objects").join("pack");
    let idx_path = fs::read_dir(&pack_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("idx"))
        .expect("expected pack .idx after git gc");
    let orig_bytes = fs::read(&idx_path).unwrap();
    let mut orig_idx = PackIndex::parse(orig_bytes, ObjectFormat::Sha1).unwrap();
    let real_offset = orig_idx.find_offset(&blob_id).unwrap();

    let mut entries: Vec<(Vec<u8>, u64)> = Vec::with_capacity(10_501);
    entries.push((blob_id.bytes().to_vec(), real_offset));
    for i in 0..10_500u32 {
        let oid = make_oid(ObjectFormat::Sha1, (i % 256) as u8, i + 1);
        if oid.as_slice() != blob_id.bytes() {
            entries.push((oid, 12u64));
        }
    }
    let large_idx = build_synthetic_idx_v2(ObjectFormat::Sha1, &entries);
    assert!(large_idx.len() > 256 * 1024);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&idx_path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = fs::metadata(&idx_path).unwrap().permissions();
            perms.set_readonly(false);
            fs::set_permissions(&idx_path, perms).unwrap();
        }
    }
    fs::write(&idx_path, &large_idx).unwrap();

    // PackStore::open must read only the 1,032-byte header on open.
    let _ = take_pack_read_stats();
    let mut store = PackStore::open(&git.common_dir().join("objects"), ObjectFormat::Sha1).unwrap();
    let open_stats = take_pack_read_stats();
    assert_eq!(open_stats.idx_bytes_read, IDX_HEADER_AND_FANOUT_LEN);
    assert_eq!(open_stats.idx_seeks, 0);
    assert_eq!(open_stats.idx_promotions, 0);

    // On-demand read through PackStore succeeds without loading the full .idx.
    let _ = take_pack_read_stats();
    let (kind, body) = store.read_object(&blob_id).unwrap();
    let read_stats = take_pack_read_stats();
    assert_eq!(kind, GitObjectType::Blob);
    assert_eq!(body, blob_body);
    assert!(read_stats.idx_seeks > 0);
    assert!(read_stats.idx_bytes_read < large_idx.len() / 4);
    assert_eq!(read_stats.idx_promotions, 0);

    // End-to-end CatFile::read opens lazily, reads packed with 0 loose opens and 0 git spawns.
    let _ = take_pack_read_stats();
    let _ = take_loose_object_opens();
    let _ = take_cat_file_starts();
    let mut reader = CatFile::start(&git).unwrap();
    let (cf_kind, cf_body) = reader.read(&blob_id).unwrap().unwrap();
    let cf_stats = take_pack_read_stats();
    assert_eq!(cf_kind, GitObjectType::Blob);
    assert_eq!(cf_body, blob_body);
    assert_eq!(take_loose_object_opens(), 0);
    assert_eq!(take_cat_file_starts(), 0);
    assert!(
        cf_stats.idx_bytes_read < large_idx.len() / 4,
        "CatFile::read should not eagerly read the full large .idx, read {} / {}",
        cf_stats.idx_bytes_read,
        large_idx.len()
    );
    assert_eq!(cf_stats.idx_promotions, 0);

    // Brand-new loose object still falls back to loose cleanly.
    let loose_body = b"fresh loose blob alongside large idx\n";
    let loose_id = parse_git_id(
        ObjectFormat::Sha1,
        &git.run(
            &[
                OsStr::new("hash-object"),
                OsStr::new("-w"),
                OsStr::new("--stdin"),
            ],
            loose_body,
        )
        .unwrap(),
    );
    let _ = take_loose_object_opens();
    let _ = take_cat_file_starts();
    let (l_kind, l_body) = reader.read(&loose_id).unwrap().unwrap();
    assert_eq!(l_kind, GitObjectType::Blob);
    assert_eq!(l_body, loose_body);
    assert_eq!(take_loose_object_opens(), 1);
    assert_eq!(take_cat_file_starts(), 0);
}

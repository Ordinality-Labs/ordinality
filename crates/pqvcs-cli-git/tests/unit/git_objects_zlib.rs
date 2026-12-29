use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::objects::zlib::{
    decode_loose_zlib_bytes, read_loose_zlib, read_loose_zlib_with_limits,
    write_stored_zlib_unbuffered, MAX_LOOSE_INFLATE_COMPRESSED_BYTES,
};
use pqvcs_cli_git::git::objects::{
    read_cat_file_response, take_cat_file_check_starts, take_cat_file_read_counts,
    take_cat_file_starts, tree_body, CatFile, CatFileCheck, GitTreeEntry, LooseWriter,
};
use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let random = hex::encode(ChangeId::random().unwrap().0);
        let path =
            pqvcs_cli_core::test_tmp::temp_root().join(format!("ord-git-zlib-tests-{random}"));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn loose_path(objects: &Path, id: &GitId) -> PathBuf {
    let hex = hex::encode(id.bytes());
    let (shard, name) = hex.split_at(2);
    objects.join(shard).join(name)
}

fn init_git_repo(root: &Path) -> Git {
    let git_exe = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let status = std::process::Command::new(&git_exe)
        .current_dir(root)
        .args(["init", "-q", "-b", "main"])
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

fn parse_sha1_id(bytes: &[u8]) -> GitId {
    let hex_str = std::str::from_utf8(bytes).unwrap().trim();
    GitId::new(ObjectFormat::Sha1, &hex::decode(hex_str).unwrap()).unwrap()
}

fn batch_cat_file_direct(git: &Git, id: &GitId) -> (GitObjectType, Vec<u8>) {
    let hex = hex::encode(id.bytes());
    let mut batch = git
        .batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])
        .unwrap();
    writeln!(batch, "{hex}").unwrap();
    batch.flush().unwrap();
    read_cat_file_response(&mut batch, hex.as_bytes())
        .unwrap()
        .unwrap()
}

#[test]
fn pure_rust_zlib_decodes_stored_fixed_and_dynamic_huffman_matching_git() {
    let scratch = Scratch::new();
    let git = init_git_repo(&scratch.0);
    let objects_dir = git.common_dir().join("objects");

    // 1. Stored-zlib (btype = 0) written by LooseWriter (small + multi-block).
    let writer = LooseWriter::new(objects_dir.clone(), ObjectFormat::Sha1);
    let stored_small_body = b"stored loose blob payload\n".to_vec();
    let stored_large_body: Vec<u8> = (0..70_000usize)
        .map(|i| ((i * 29 + 3) & 0xff) as u8)
        .collect();
    let stored_small_id = writer
        .write(GitObjectType::Blob, &stored_small_body)
        .unwrap();
    let stored_large_id = writer
        .write(GitObjectType::Blob, &stored_large_body)
        .unwrap();
    writer.flush().unwrap();
    let stored_raw = fs::read(loose_path(&objects_dir, &stored_small_id)).unwrap();
    assert_eq!(
        (stored_raw[2] >> 1) & 0x03,
        0,
        "expected stored block (btype=0)"
    );

    // 2. Fixed Huffman (btype = 1) produced by Git for a short compressible blob.
    let fixed_body = b"fixed huffman short blob!".to_vec();
    let fixed_out = git
        .run(
            &[
                OsStr::new("hash-object"),
                OsStr::new("-w"),
                OsStr::new("--stdin"),
            ],
            &fixed_body,
        )
        .unwrap();
    let fixed_id = parse_sha1_id(&fixed_out);
    let fixed_raw = fs::read(loose_path(&objects_dir, &fixed_id)).unwrap();
    assert_eq!(
        (fixed_raw[2] >> 1) & 0x03,
        1,
        "expected fixed Huffman block (btype=1)"
    );

    // 3. Dynamic Huffman (btype = 2) produced by Git for a larger varied text blob.
    let mut dynamic_body = Vec::new();
    for i in 0..400u32 {
        writeln!(
            &mut dynamic_body,
            "line {i:04}: the quick brown fox jumps over the lazy dog #{:x}",
            i.wrapping_mul(2654435761)
        )
        .unwrap();
    }
    let dynamic_out = git
        .run(
            &[
                OsStr::new("hash-object"),
                OsStr::new("-w"),
                OsStr::new("--stdin"),
            ],
            &dynamic_body,
        )
        .unwrap();
    let dynamic_id = parse_sha1_id(&dynamic_out);
    let dynamic_raw = fs::read(loose_path(&objects_dir, &dynamic_id)).unwrap();
    assert_eq!(
        (dynamic_raw[2] >> 1) & 0x03,
        2,
        "expected dynamic Huffman block (btype=2)"
    );

    // 4. Tree, commit, and annotated tag loose objects written by Git.
    fs::write(scratch.0.join("hello.txt"), b"hello world\n").unwrap();
    git.run(&[OsStr::new("add"), OsStr::new("hello.txt")], b"")
        .unwrap();
    git.run(
        &[
            OsStr::new("commit"),
            OsStr::new("-q"),
            OsStr::new("-m"),
            OsStr::new("init"),
        ],
        b"",
    )
    .unwrap();
    let commit_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD")], b"")
            .unwrap(),
    );
    let tree_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD^{tree}")], b"")
            .unwrap(),
    );
    git.run(
        &[
            OsStr::new("tag"),
            OsStr::new("-a"),
            OsStr::new("v1"),
            OsStr::new("-m"),
            OsStr::new("annotated tag"),
        ],
        b"",
    )
    .unwrap();
    let tag_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("v1")], b"")
            .unwrap(),
    );

    let _ = take_cat_file_starts();
    let _ = take_cat_file_read_counts();
    let mut reader = CatFile::start(&git).unwrap();
    for id in [
        stored_small_id,
        stored_large_id,
        fixed_id,
        dynamic_id,
        tree_id,
        commit_id,
        tag_id,
    ] {
        let expected = batch_cat_file_direct(&git, &id);
        let direct = read_loose_zlib(&loose_path(&objects_dir, &id)).unwrap();
        assert_eq!(direct, expected);
        let via_cat = reader.read(&id).unwrap().unwrap();
        assert_eq!(via_cat, expected);
    }
    assert_eq!(
        take_cat_file_starts(),
        0,
        "all loose objects must be inflated in-process without spawning git cat-file"
    );
    let (tree_reads, blob_reads) = take_cat_file_read_counts();
    assert_eq!(tree_reads, 1);
    assert_eq!(blob_reads, 4);
}

#[test]
fn pure_rust_zlib_rejects_bad_headers_truncated_streams_size_mismatches_and_bad_adler32() {
    let mut valid = Vec::new();
    write_stored_zlib_unbuffered(&mut valid, b"blob 5\0", b"hello").unwrap();
    assert_eq!(
        decode_loose_zlib_bytes(&valid, 1024).unwrap(),
        (GitObjectType::Blob, b"hello".to_vec())
    );

    // Bad CM (not 8) and bad FCHECK.
    let mut bad_cm = valid.clone();
    bad_cm[0] = 0x79;
    assert!(decode_loose_zlib_bytes(&bad_cm, 1024).is_err());

    // CINFO > 7 (0x88 with valid FCHECK: 0x8808 % 31 == 0).
    let mut bad_cinfo = valid.clone();
    bad_cinfo[0] = 0x88;
    bad_cinfo[1] = 0x08;
    assert!(decode_loose_zlib_bytes(&bad_cinfo, 1024).is_err());

    // FDICT bit set (0x78, 0x3b -> 0x783b % 31 == 0 and 0x3b & 0x20 != 0).
    let mut fdict = valid.clone();
    fdict[0] = 0x78;
    fdict[1] = 0x3b;
    assert!(decode_loose_zlib_bytes(&fdict, 1024).is_err());

    // Truncated stream (missing part of Adler-32 and mid-payload).
    assert!(decode_loose_zlib_bytes(&valid[..valid.len() - 2], 1024).is_err());
    assert!(decode_loose_zlib_bytes(&valid[..8], 1024).is_err());

    // Trailing garbage byte.
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert!(decode_loose_zlib_bytes(&trailing, 1024).is_err());

    // Bad Adler-32 checksum.
    let mut bad_adler = valid.clone();
    let last = bad_adler.len() - 1;
    bad_adler[last] ^= 0x01;
    assert!(decode_loose_zlib_bytes(&bad_adler, 1024).is_err());

    // Output cap exceeded.
    assert!(decode_loose_zlib_bytes(&valid, 4).is_err());

    // Git object header errors: size mismatch, non-digit size, unknown type, missing NUL.
    for (hdr, body) in [
        (&b"blob 9\0"[..], &b"hello"[..]),
        (&b"blob +5\0"[..], &b"hello"[..]),
        (&b"bogus 5\0"[..], &b"hello"[..]),
        (&b"blob 5"[..], &b"hello"[..]),
    ] {
        let mut encoded = Vec::new();
        write_stored_zlib_unbuffered(&mut encoded, hdr, body).unwrap();
        assert!(
            decode_loose_zlib_bytes(&encoded, 1024).is_err(),
            "accepted invalid git object header {hdr:?}"
        );
    }

    // Compressed file limit check.
    let scratch = Scratch::new();
    let file_path = scratch.0.join("obj");
    fs::write(&file_path, &valid).unwrap();
    assert!(read_loose_zlib_with_limits(&file_path, 4, 1024).is_err());
}

#[test]
fn cat_file_falls_back_on_packed_replaced_oversized_and_corrupt_loose_objects() {
    let scratch = Scratch::new();
    let git = init_git_repo(&scratch.0);
    let objects_dir = git.common_dir().join("objects");

    // Create two blobs and commit them so they can be packed and replaced.
    let blob_a_body = b"original blob A\n".to_vec();
    let blob_b_body = b"replacement blob B\n".to_vec();
    fs::write(scratch.0.join("a.txt"), &blob_a_body).unwrap();
    fs::write(scratch.0.join("b.txt"), &blob_b_body).unwrap();
    git.run(
        &[OsStr::new("add"), OsStr::new("a.txt"), OsStr::new("b.txt")],
        b"",
    )
    .unwrap();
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
    let blob_a_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:a.txt")], b"")
            .unwrap(),
    );
    let blob_b_id = parse_sha1_id(
        &git.run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:b.txt")], b"")
            .unwrap(),
    );

    // 1. Replacement refs: CatFile::start must fall back to git cat-file --batch and honor
    // refs/replace/, while CatFile::start_without_replacements reads the loose original in-process.
    git.run(
        &[
            OsStr::new("replace"),
            OsStr::new(&hex::encode(blob_a_id.bytes())),
            OsStr::new(&hex::encode(blob_b_id.bytes())),
        ],
        b"",
    )
    .unwrap();
    let _ = take_cat_file_starts();
    let mut aware = CatFile::start(&git).unwrap();
    assert_eq!(
        aware.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_b_body.clone()))
    );
    assert_eq!(take_cat_file_starts(), 1);

    let mut no_replace = CatFile::start_without_replacements(&git).unwrap();
    assert_eq!(
        no_replace.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_a_body.clone()))
    );
    assert_eq!(take_cat_file_starts(), 0);

    // Remove replacement ref before testing packed, oversized, and corrupt loose fallback.
    git.run(
        &[
            OsStr::new("replace"),
            OsStr::new("-d"),
            OsStr::new(&hex::encode(blob_a_id.bytes())),
        ],
        b"",
    )
    .unwrap();

    // 2. Packed objects after `git gc` are decoded in-process without spawning git cat-file.
    git.run(
        &[
            OsStr::new("gc"),
            OsStr::new("--quiet"),
            OsStr::new("--prune=now"),
        ],
        b"",
    )
    .unwrap();
    assert!(!loose_path(&objects_dir, &blob_a_id).exists());
    let _ = take_cat_file_starts();
    let mut packed_reader = CatFile::start(&git).unwrap();
    assert_eq!(
        packed_reader.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_a_body.clone()))
    );
    assert_eq!(take_cat_file_starts(), 0);

    // 3a. Packed object with a corrupt loose duplicate is resolved pack-first in-process.
    let corrupt_path = loose_path(&objects_dir, &blob_b_id);
    fs::create_dir_all(corrupt_path.parent().unwrap()).unwrap();
    fs::write(&corrupt_path, b"not-a-valid-zlib-stream").unwrap();
    let _ = take_cat_file_starts();
    let mut corrupt_reader = CatFile::start(&git).unwrap();
    assert_eq!(
        corrupt_reader.read(&blob_b_id).unwrap(),
        Some((GitObjectType::Blob, blob_b_body))
    );
    assert_eq!(take_cat_file_starts(), 0);
    let _ = fs::remove_file(&corrupt_path);

    // 3b. Unpacked corrupt loose object falls back to git cat-file --batch.
    let unpacked_corrupt_id = GitId::new(ObjectFormat::Sha1, &[0xde; 20]).unwrap();
    let unpacked_corrupt_path = loose_path(&objects_dir, &unpacked_corrupt_id);
    fs::create_dir_all(unpacked_corrupt_path.parent().unwrap()).unwrap();
    fs::write(&unpacked_corrupt_path, b"not-a-valid-zlib-stream").unwrap();
    let _ = take_cat_file_starts();
    let mut unpacked_corrupt_reader = CatFile::start(&git).unwrap();
    assert_eq!(
        unpacked_corrupt_reader.read(&unpacked_corrupt_id).unwrap(),
        None
    );
    assert_eq!(take_cat_file_starts(), 1);
    let _ = fs::remove_file(&unpacked_corrupt_path);

    // 4. Oversized loose object (> MAX_LOOSE_INFLATE_COMPRESSED_BYTES) falls back to git cat-file.
    let oversized_len = usize::try_from(MAX_LOOSE_INFLATE_COMPRESSED_BYTES).unwrap() + 1024;
    let oversized_body = vec![b'x'; oversized_len];
    let writer = LooseWriter::new(objects_dir, ObjectFormat::Sha1);
    let oversized_id = writer.write(GitObjectType::Blob, &oversized_body).unwrap();
    writer.flush().unwrap();
    let _ = take_cat_file_starts();
    let mut oversized_reader = CatFile::start(&git).unwrap();
    assert_eq!(
        oversized_reader.read(&oversized_id).unwrap(),
        Some((GitObjectType::Blob, oversized_body))
    );
    assert_eq!(take_cat_file_starts(), 1);
}

#[test]
fn cat_file_in_linked_worktree_resolves_loose_and_packed_replacement_refs_via_common_dir() {
    let dir = Scratch::new();
    let main_repo = dir.0.join("main");
    let wt_repo = dir.0.join("linked-wt");
    fs::create_dir_all(&main_repo).unwrap();
    let main_git = init_git_repo(&main_repo);

    let blob_a_body = b"linked worktree original\n".to_vec();
    let blob_b_body = b"linked worktree replacement\n".to_vec();
    fs::write(main_repo.join("a.txt"), &blob_a_body).unwrap();
    fs::write(main_repo.join("b.txt"), &blob_b_body).unwrap();
    main_git
        .run(
            &[OsStr::new("add"), OsStr::new("a.txt"), OsStr::new("b.txt")],
            b"",
        )
        .unwrap();
    main_git
        .run(
            &[
                OsStr::new("commit"),
                OsStr::new("-q"),
                OsStr::new("-m"),
                OsStr::new("initial"),
            ],
            b"",
        )
        .unwrap();
    main_git
        .run(
            &[
                OsStr::new("worktree"),
                OsStr::new("add"),
                OsStr::new("-q"),
                OsStr::new("-b"),
                OsStr::new("wt-branch"),
                wt_repo.as_os_str(),
            ],
            b"",
        )
        .unwrap();

    let wt_git = Git::find(&wt_repo).unwrap();
    assert_ne!(
        wt_git.git_dir(),
        wt_git.common_dir(),
        "linked worktree must have distinct git_dir and common_dir"
    );

    let blob_a_id = parse_sha1_id(
        &wt_git
            .run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:a.txt")], b"")
            .unwrap(),
    );
    let blob_b_id = parse_sha1_id(
        &wt_git
            .run(&[OsStr::new("rev-parse"), OsStr::new("HEAD:b.txt")], b"")
            .unwrap(),
    );

    // 1. Loose replacement ref in common_dir is honored from the linked worktree.
    main_git
        .run(
            &[
                OsStr::new("replace"),
                OsStr::new(&hex::encode(blob_a_id.bytes())),
                OsStr::new(&hex::encode(blob_b_id.bytes())),
            ],
            b"",
        )
        .unwrap();
    let _ = take_cat_file_starts();
    let mut loose_reader = CatFile::start(&wt_git).unwrap();
    assert_eq!(
        loose_reader.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_b_body.clone()))
    );
    assert_eq!(take_cat_file_starts(), 1);

    // 2. Packed replacement ref in common_dir/packed-refs is honored from the linked worktree.
    main_git
        .run(&[OsStr::new("pack-refs"), OsStr::new("--all")], b"")
        .unwrap();
    let _ = take_cat_file_starts();
    let mut packed_reader = CatFile::start(&wt_git).unwrap();
    assert_eq!(
        packed_reader.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_b_body))
    );
    assert_eq!(take_cat_file_starts(), 1);

    // 3. After removing the replacement ref, linked worktree reads loose objects in-process.
    main_git
        .run(
            &[
                OsStr::new("replace"),
                OsStr::new("-d"),
                OsStr::new(&hex::encode(blob_a_id.bytes())),
            ],
            b"",
        )
        .unwrap();
    let _ = take_cat_file_starts();
    let mut direct_reader = CatFile::start(&wt_git).unwrap();
    assert_eq!(
        direct_reader.read(&blob_a_id).unwrap(),
        Some((GitObjectType::Blob, blob_a_body))
    );
    assert_eq!(take_cat_file_starts(), 0);
}

#[test]
fn cat_file_check_respects_replacement_refs_and_falls_back_to_git() {
    let scratch = Scratch::new();
    let git = init_git_repo(&scratch.0);
    let objects = scratch.0.join(".git").join("objects");
    let format = ObjectFormat::Sha1;
    let writer = LooseWriter::new(objects, format);
    let blob_id = writer.write(GitObjectType::Blob, b"original").unwrap();
    let tree = tree_body(&[GitTreeEntry {
        mode: 0o100644,
        name: b"replaced".to_vec(),
        id: blob_id.clone(),
    }])
    .unwrap();
    let tree_id = writer.write(GitObjectType::Tree, &tree).unwrap();
    writer.flush().unwrap();

    // Without replacement refs, loose object checks run in-process with zero spawns.
    let _ = take_cat_file_check_starts();
    let mut direct_checker = CatFileCheck::start(&git).unwrap();
    assert_eq!(
        direct_checker.check(&blob_id).unwrap(),
        Some(GitObjectType::Blob)
    );
    assert_eq!(
        take_cat_file_check_starts(),
        0,
        "loose object check without replacement refs should not spawn git cat-file --batch-check"
    );
    drop(direct_checker);

    let replace_ref = format!("refs/replace/{}", hex::encode(blob_id.bytes()));
    let tree_hex = hex::encode(tree_id.bytes());
    git.run(
        &[
            OsStr::new("update-ref"),
            OsStr::new(&replace_ref),
            OsStr::new(&tree_hex),
        ],
        b"",
    )
    .unwrap();

    let _ = take_cat_file_check_starts();
    let mut checker = CatFileCheck::start(&git).unwrap();
    assert_eq!(
        checker.check(&blob_id).unwrap(),
        Some(GitObjectType::Tree),
        "CatFileCheck must honor refs/replace instead of returning the loose blob type"
    );
    assert_eq!(
        take_cat_file_check_starts(),
        1,
        "replacement refs must disable loose shortcut and spawn git cat-file --batch-check"
    );
}

struct TestBitWriter {
    bytes: Vec<u8>,
    bit_buf: u64,
    bit_count: u32,
}

impl TestBitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn write_bits(&mut self, value: u32, count: u32) {
        self.bit_buf |= u64::from(value) << self.bit_count;
        self.bit_count += count;
        while self.bit_count >= 8 {
            self.bytes.push((self.bit_buf & 0xff) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    fn write_huffman(&mut self, code: u32, len: u8) {
        let rev = code.reverse_bits() >> (32 - u32::from(len));
        self.write_bits(rev, u32::from(len));
    }

    fn align_byte(&mut self) {
        if self.bit_count != 0 {
            self.bytes.push((self.bit_buf & 0xff) as u8);
            self.bit_buf = 0;
            self.bit_count = 0;
        }
    }

    fn write_bytes(&mut self, data: &[u8]) {
        self.align_byte();
        self.bytes.extend_from_slice(data);
    }

    fn into_zlib(mut self, uncompressed: &[u8]) -> Vec<u8> {
        self.align_byte();
        let (first, second) = pqvcs_cli_git::git::objects::zlib::adler32_update(1, 0, uncompressed);
        let adler = ((second << 16) | first).to_be_bytes();
        let mut out = Vec::with_capacity(2 + self.bytes.len() + 4);
        out.extend_from_slice(&[0x78, 0x9c]);
        out.extend_from_slice(&self.bytes);
        out.extend_from_slice(&adler);
        out
    }
}

fn canonical_huffman_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut counts = [0u32; 16];
    for &len in lengths {
        if len > 0 {
            counts[usize::from(len)] += 1;
        }
    }
    let mut next_code = [0u32; 16];
    let mut code = 0u32;
    for bits in 1..16 {
        code = (code + counts[bits - 1]) << 1;
        next_code[bits] = code;
    }
    lengths
        .iter()
        .map(|&len| {
            if len == 0 {
                (0, 0)
            } else {
                let c = next_code[usize::from(len)];
                next_code[usize::from(len)] += 1;
                (c, len)
            }
        })
        .collect()
}

fn fixed_litlen_codes() -> Vec<(u32, u8)> {
    let mut lengths = [0u8; 288];
    lengths[..144].fill(8);
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    lengths[280..288].fill(8);
    canonical_huffman_codes(&lengths)
}

#[test]
fn pure_rust_zlib_decodes_fast_9bit_and_slow_10_to_15bit_huffman_codes() {
    // Build a complete 16-symbol comb Huffman tree with code lengths 1..=15
    // (1 symbol each of lengths 1..=14, 2 symbols of length 15).
    let mut lit_lengths = vec![0u8; 257];
    let assignments: [(usize, u8); 16] = [
        (usize::from(b'b'), 1),
        (usize::from(b'l'), 2),
        (usize::from(b'o'), 3),
        (usize::from(b' '), 4),
        (usize::from(b'1'), 5),
        (usize::from(b'0'), 6),
        (0, 7),
        (usize::from(b'A'), 8),
        (usize::from(b'B'), 9),
        // 10..=15 bit codes exercise the slow-path fallback beyond the 9-bit table.
        (usize::from(b'C'), 10),
        (usize::from(b'D'), 11),
        (usize::from(b'E'), 12),
        (usize::from(b'F'), 13),
        (usize::from(b'G'), 14),
        (usize::from(b'H'), 15),
        (256, 15), // EOB
    ];
    for (sym, len) in assignments {
        lit_lengths[sym] = len;
    }
    let lit_codes = canonical_huffman_codes(&lit_lengths);

    // Code-length alphabet: assign uniform 5-bit codes to all 19 code-length symbols
    // so every length 0..=15 can be emitted directly.
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let cl_lengths = [5u8; 19];
    let cl_codes = canonical_huffman_codes(&cl_lengths);

    let mut bw = TestBitWriter::new();
    bw.write_bits(1, 1); // bfinal = 1
    bw.write_bits(2, 2); // btype = 2 (dynamic Huffman)
    bw.write_bits(0, 5); // HLIT = 257 - 257 = 0
    bw.write_bits(0, 5); // HDIST = 1 - 1 = 0
    bw.write_bits(15, 4); // HCLEN = 19 - 4 = 15
    for &slot in &CL_ORDER {
        bw.write_bits(u32::from(cl_lengths[slot]), 3);
    }
    for &len in &lit_lengths {
        let (c, l) = cl_codes[usize::from(len)];
        bw.write_huffman(c, l);
    }
    // Single unused distance symbol (length 0).
    let (c0, l0) = cl_codes[0];
    bw.write_huffman(c0, l0);

    let raw = b"blob 10\0ABCDEFGHAB";
    for &b in raw {
        let (c, l) = lit_codes[usize::from(b)];
        bw.write_huffman(c, l);
    }
    let (eob_c, eob_l) = lit_codes[256];
    bw.write_huffman(eob_c, eob_l);

    let zlib = bw.into_zlib(raw);
    let (ty, body) = decode_loose_zlib_bytes(&zlib, 1024).unwrap();
    assert_eq!(ty, GitObjectType::Blob);
    assert_eq!(body, b"ABCDEFGHAB");

    // Truncating before the 15-bit symbols complete must fail cleanly.
    assert!(decode_loose_zlib_bytes(&zlib[..zlib.len() - 6], 1024).is_err());
}

#[test]
fn pure_rust_zlib_decodes_overlapping_and_non_overlapping_lz77_and_multiblock_alignment() {
    let lit_codes = fixed_litlen_codes();
    let dist_codes = canonical_huffman_codes(&[5u8; 32]);

    let mut expected_raw = Vec::new();
    expected_raw.extend_from_slice(b"blob 80\0");
    // 1. Literal "ABCD" (4 bytes)
    expected_raw.extend_from_slice(b"ABCD");
    // 2. Non-overlapping copy: distance=4, length=4 -> "ABCD"
    expected_raw.extend_from_slice(b"ABCD");
    // 3. Overlapping RLE copy: literal 'Z', then distance=1, length=20 -> 21 'Z's
    expected_raw.extend_from_slice(&[b'Z'; 21]);
    // 4. Overlapping doubling copy: literal "xyz", then distance=3, length=25
    expected_raw.extend_from_slice(b"xyz");
    for i in 0..25 {
        expected_raw.push(b"xyz"[i % 3]);
    }
    // 5. Non-overlapping copy from earlier window: distance=28, length=23
    let start = expected_raw.len() - 28;
    let tail_copy = expected_raw[start..start + 23].to_vec();
    expected_raw.extend_from_slice(&tail_copy);
    assert_eq!(expected_raw.len(), b"blob 80\0".len() + 80);

    let mut bw = TestBitWriter::new();
    // Block 1 (bfinal=0, btype=1): emit header + "ABCD" + non-overlapping copy + RLE copy
    bw.write_bits(0, 1);
    bw.write_bits(1, 2);
    for &b in b"blob 80\0ABCD" {
        let (c, l) = lit_codes[usize::from(b)];
        bw.write_huffman(c, l);
    }
    // length=4 (sym 258, 0 extra), distance=4 (dist sym 3, 0 extra)
    let (c, l) = lit_codes[258];
    bw.write_huffman(c, l);
    let (dc, dl) = dist_codes[3];
    bw.write_huffman(dc, dl);
    // literal 'Z'
    let (c, l) = lit_codes[usize::from(b'Z')];
    bw.write_huffman(c, l);
    // length=20 (sym 269 => base 19, 2 extra bits = 1), distance=1 (dist sym 0, 0 extra)
    let (c, l) = lit_codes[269];
    bw.write_huffman(c, l);
    bw.write_bits(1, 2);
    let (dc, dl) = dist_codes[0];
    bw.write_huffman(dc, dl);
    // EOB for block 1
    let (eob_c, eob_l) = lit_codes[256];
    bw.write_huffman(eob_c, eob_l);

    // Block 2 (bfinal=0, btype=0): stored block with "xyz" (tests align_byte rewinding buffered bytes)
    bw.write_bits(0, 1);
    bw.write_bits(0, 2);
    bw.align_byte();
    let stored_len: u16 = 3;
    bw.write_bytes(&stored_len.to_le_bytes());
    bw.write_bytes(&(!stored_len).to_le_bytes());
    bw.write_bytes(b"xyz");

    // Block 3 (bfinal=1, btype=1): overlapping distance=3 copy + non-overlapping distance=28 copy
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);
    // length=25 (sym 270 => base 23, 2 extra bits = 2), distance=3 (dist sym 2, 0 extra)
    let (c, l) = lit_codes[270];
    bw.write_huffman(c, l);
    bw.write_bits(2, 2);
    let (dc, dl) = dist_codes[2];
    bw.write_huffman(dc, dl);
    // length=23 (sym 270 => base 23, 2 extra bits = 0), distance=28 (dist sym 9 => base 25, 3 extra bits = 3)
    let (c, l) = lit_codes[270];
    bw.write_huffman(c, l);
    bw.write_bits(0, 2);
    let (dc, dl) = dist_codes[9];
    bw.write_huffman(dc, dl);
    bw.write_bits(3, 3);
    // EOB for block 3
    bw.write_huffman(eob_c, eob_l);

    let zlib = bw.into_zlib(&expected_raw);
    let (ty, body) = decode_loose_zlib_bytes(&zlib, 1024).unwrap();
    assert_eq!(ty, GitObjectType::Blob);
    assert_eq!(body, expected_raw[b"blob 80\0".len()..]);
}

#[test]
fn pack_embedded_inflate_retries_on_unexpected_eof_and_decodes_large_objects() {
    let scratch = Scratch::new();
    let git = init_git_repo(&scratch.0);

    // High-entropy 32 KiB blob: its compressed pack entry exceeds the 8 KiB
    // initial pack read window, forcing PackStore::read_and_inflate_entry to
    // observe UnexpectedEof from inflate_zlib_embedded and retry with more bytes.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let large_random: Vec<u8> = (0..32_768)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        })
        .collect();
    // Structured 64 KiB blob with repeated patterns (heavy LZ77 + dynamic Huffman).
    let mut large_patterned = Vec::with_capacity(65_536);
    for i in 0..1024u32 {
        writeln!(
            &mut large_patterned,
            "record-{i:04}: AAAAAAAAAA xyzxyzxyzxyz {:08x}",
            i.wrapping_mul(2_654_435_761)
        )
        .unwrap();
    }

    fs::write(scratch.0.join("random.bin"), &large_random).unwrap();
    fs::write(scratch.0.join("patterned.txt"), &large_patterned).unwrap();
    git.run(
        &[
            OsStr::new("add"),
            OsStr::new("random.bin"),
            OsStr::new("patterned.txt"),
        ],
        b"",
    )
    .unwrap();
    git.run(
        &[
            OsStr::new("commit"),
            OsStr::new("-q"),
            OsStr::new("-m"),
            OsStr::new("large packed blobs"),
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

    let random_id = parse_sha1_id(
        &git.run(
            &[OsStr::new("rev-parse"), OsStr::new("HEAD:random.bin")],
            b"",
        )
        .unwrap(),
    );
    let patterned_id = parse_sha1_id(
        &git.run(
            &[OsStr::new("rev-parse"), OsStr::new("HEAD:patterned.txt")],
            b"",
        )
        .unwrap(),
    );

    let _ = take_cat_file_starts();
    let mut reader = CatFile::start(&git).unwrap();
    for id in [random_id, patterned_id] {
        let expected = batch_cat_file_direct(&git, &id);
        let decoded = reader.read(&id).unwrap().unwrap();
        assert_eq!(decoded, expected);
    }
    assert_eq!(
        take_cat_file_starts(),
        0,
        "packed blobs exceeding the initial read window must decode in-process via UnexpectedEof retry"
    );
}

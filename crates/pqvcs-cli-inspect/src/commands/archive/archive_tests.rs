use std::io::Write;
use std::path::Path;

use super::crc32::Crc32;
use super::deflate::DeflateWriter;
use super::gzip_writer::GzipWriter;
use super::tar_writer::TarWriter;
use super::zip_writer::{unix_secs_to_dos, ZipWriter};
use super::{normalize_prefix, resolve_format, ArchiveFormat};

#[test]
fn crc32_matches_standard_check_value() {
    let mut crc = Crc32::new();
    crc.update(b"123456789");
    assert_eq!(crc.finalize(), 0xCBF4_3926);
}

#[test]
fn format_inference_and_override() {
    assert_eq!(resolve_format(None, None).unwrap(), ArchiveFormat::Tar);
    assert_eq!(
        resolve_format(None, Some(Path::new("dist/app.tar"))).unwrap(),
        ArchiveFormat::Tar
    );
    assert_eq!(
        resolve_format(None, Some(Path::new("dist/app.tar.gz"))).unwrap(),
        ArchiveFormat::TarGz
    );
    assert_eq!(
        resolve_format(None, Some(Path::new("dist/app.tgz"))).unwrap(),
        ArchiveFormat::TarGz
    );
    assert_eq!(
        resolve_format(None, Some(Path::new("dist/app.ZIP"))).unwrap(),
        ArchiveFormat::Zip
    );
    assert_eq!(
        resolve_format(Some(ArchiveFormat::Zip), Some(Path::new("dist/app.out"))).unwrap(),
        ArchiveFormat::Zip
    );
    assert!(resolve_format(None, Some(Path::new("dist/app.unknown"))).is_err());
}

#[test]
fn prefix_normalization_and_safety() {
    assert_eq!(normalize_prefix(None).unwrap(), b"");
    assert_eq!(normalize_prefix(Some("")).unwrap(), b"");
    assert_eq!(normalize_prefix(Some("rel-1.0")).unwrap(), b"rel-1.0/");
    assert_eq!(normalize_prefix(Some("rel-1.0/")).unwrap(), b"rel-1.0/");
    assert_eq!(normalize_prefix(Some("a/b/c")).unwrap(), b"a/b/c/");
    assert!(normalize_prefix(Some("../escape")).is_err());
    assert!(normalize_prefix(Some("a/../b")).is_err());
    assert!(normalize_prefix(Some("a\0b")).is_err());
    assert!(normalize_prefix(Some("/abs/path")).is_err());
    assert!(normalize_prefix(Some(".ord/evil")).is_err());
    assert!(normalize_prefix(Some(".git/evil")).is_err());
}

#[test]
fn dos_timestamp_clamps_pre_1980_and_formats_utc() {
    // Unix epoch clamps to 1980-01-01 00:00:00.
    assert_eq!(unix_secs_to_dos(0), (0, (1 << 5) | 1));
    // 2025-01-02T03:04:06Z -> 1735787046
    let (time, date) = unix_secs_to_dos(1_735_787_046);
    assert_eq!(time, (3 << 11) | (4 << 5) | (6 >> 1));
    assert_eq!(date, ((2025 - 1980) << 9) | (1 << 5) | 2);
}

#[test]
fn deflate_and_gzip_are_deterministic_and_non_empty() {
    let payload = b"hello world! ".repeat(200);
    let mut gz1 = GzipWriter::new(Vec::new(), 1_700_000_000).unwrap();
    gz1.write_all(&payload).unwrap();
    let bytes1 = gz1.finish().unwrap();

    let mut gz2 = GzipWriter::new(Vec::new(), 1_700_000_000).unwrap();
    gz2.write_all(&payload).unwrap();
    let bytes2 = gz2.finish().unwrap();

    assert_eq!(bytes1, bytes2);
    assert!(bytes1.len() < payload.len());
    assert_eq!(&bytes1[..2], &[0x1F, 0x8B]);

    // Empty deflate stream succeeds.
    let (_out, comp_len) = DeflateWriter::new(Vec::new()).finish().unwrap();
    assert!(comp_len > 0);
}

#[test]
fn empty_tar_and_zip_archives_have_valid_trailers() {
    let tar_bytes = TarWriter::new(Vec::new(), 0).finish().unwrap();
    assert_eq!(tar_bytes.len(), 1024);
    assert!(tar_bytes.iter().all(|&b| b == 0));

    let zip_bytes = ZipWriter::new(Vec::new(), 0).finish().unwrap();
    assert_eq!(zip_bytes.len(), 22);
    assert_eq!(&zip_bytes[..4], &[0x50, 0x4B, 0x05, 0x06]);
}

use std::io;

use super::*;

#[test]
fn ignored_untracked_entries_skip_symlink_metadata_and_preserve_symlink_safety() {
    struct MetadataLogGuard;
    impl MetadataLogGuard {
        fn start() -> Self {
            SYMLINK_METADATA_LOG.with(|log| {
                *log.borrow_mut() = Some(Vec::new());
            });
            Self
        }
        fn take(&self) -> Vec<std::path::PathBuf> {
            SYMLINK_METADATA_LOG.with(|log| log.borrow_mut().take().unwrap_or_default())
        }
    }
    impl Drop for MetadataLogGuard {
        fn drop(&mut self) {
            SYMLINK_METADATA_LOG.with(|log| {
                *log.borrow_mut() = None;
            });
        }
    }

    let mut f = setup();
    write(&f, ".gitignore", b"*.ign\nignored_dir/\nlink_to_dir/\n");
    write(&f, "tracked.txt", b"hello");
    write(&f, "skip1.ign", b"ignored-1");
    write(&f, "sub/skip2.ign", b"ignored-2");
    write(&f, "ignored_dir/inside.txt", b"ignored-dir-file");
    write(&f, "real_dir/child.txt", b"child");

    #[cfg(unix)]
    let has_symlink =
        std::os::unix::fs::symlink(root(&f).join("real_dir"), root(&f).join("link_to_dir")).is_ok();
    #[cfg(windows)]
    let has_symlink =
        std::os::windows::fs::symlink_dir(root(&f).join("real_dir"), root(&f).join("link_to_dir"))
            .is_ok();

    let guard = MetadataLogGuard::start();
    let r = snap(&mut f);
    let stat_paths = guard.take();
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    // Ignored untracked files and directories must never trigger symlink_metadata
    // when DirEntry::file_type() provides the entry type.
    for forbidden in [
        root(&f).join("skip1.ign"),
        root(&f).join("sub/skip2.ign"),
        root(&f).join("ignored_dir"),
        root(&f).join("ignored_dir/inside.txt"),
    ] {
        assert!(
            !stat_paths.contains(&forbidden),
            "expected no symlink_metadata on ignored path {}, got {stat_paths:?}",
            forbidden.display()
        );
    }

    let t = tree(&f);
    assert!(t.contains_key("tracked.txt"));
    assert!(t.contains_key("real_dir/child.txt"));
    assert!(!t.contains_key("skip1.ign"));
    assert!(!t.contains_key("sub/skip2.ign"));
    assert!(!t.contains_key("ignored_dir/inside.txt"));
    if has_symlink {
        // Directory-only rule `link_to_dir/` must not ignore a symlink to a directory,
        // and the symlink must be recorded as a Symlink, never descended as a directory.
        assert_eq!(t["link_to_dir"].0, EntryKind::Symlink);
        assert!(!t.contains_key("link_to_dir/child.txt"));
    }
}

#[cfg(unix)]
#[test]
fn gated_seen_preserves_unmaterialized_pending_and_unwritten_conflict_add_back() {
    let mut f = setup();
    let unmat_id = blob(&f, b"unmat-recorded");
    let pending_id = blob(&f, b"pending-wanted");
    let pending_disk_id = blob(&f, b"pending-disk");
    let conflict_id = blob(&f, b"conflict-obj");
    let submod_id = blob(&f, b"submod-commit");

    let unmat_entry = Entry {
        kind: EntryKind::File,
        target: unmat_id.clone(),
    };
    let pending_entry = Entry {
        kind: EntryKind::File,
        target: pending_id.clone(),
    };
    let conflict_entry = Entry {
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    };
    let submod_entry = Entry {
        kind: EntryKind::Submodule,
        target: submod_id.clone(),
    };

    set_tree(
        &mut f,
        &[
            ("unmat.txt", unmat_entry.clone()),
            ("pending.txt", pending_entry.clone()),
            ("conflict.txt", conflict_entry.clone()),
            ("submod", submod_entry.clone()),
        ],
    );

    let mut s = WcState::new(0);
    s.records.insert(
        b"unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: unmat_entry.clone(),
                reason: reason::UNSUPPORTED_KIND.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.records.insert(
        b"pending.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(pending_entry.clone()),
                disk: pending_disk_id,
                reason: reason::IN_USE.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.records.insert(
        b"conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id.clone(),
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    s.save(&f.repo).unwrap();

    // Put files on disk for `unmat.txt` and `submod` (as a plain dir without `.git`),
    // while leaving `pending.txt` and `conflict.txt` absent on disk.
    write(&f, "unmat.txt", b"disk-override");
    fs::create_dir(root(&f).join("submod")).unwrap();

    let r = snap(&mut f);
    assert!(
        r.warnings.contains(&Warning::UnmaterializedKept {
            path: b"unmat.txt".to_vec(),
        }),
        "expected UnmaterializedKept for unmat.txt, got {:?}",
        r.warnings
    );
    assert!(
        r.warnings.contains(&Warning::UnmaterializedKept {
            path: b"submod".to_vec(),
        }),
        "expected UnmaterializedKept for submod, got {:?}",
        r.warnings
    );

    let t = tree(&f);
    assert_eq!(t["unmat.txt"], file("unmat-recorded"));
    assert_eq!(t["pending.txt"], file("pending-wanted"));
    assert_eq!(
        t["conflict.txt"],
        (EntryKind::Conflict, conflict_id.render().into_bytes())
    );
    assert_eq!(
        t["submod"],
        (EntryKind::Submodule, submod_id.render().into_bytes())
    );

    let new_s = state(&f);
    assert!(matches!(
        new_s.records.get(&b"unmat.txt"[..]).map(|r| &r.state),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(matches!(
        new_s.records.get(&b"pending.txt"[..]).map(|r| &r.state),
        Some(PathState::Pending {
            wanted: Some(_),
            ..
        })
    ));
    assert!(matches!(
        new_s.records.get(&b"conflict.txt"[..]).map(|r| &r.state),
        Some(PathState::ConflictWritten { written: None, .. })
    ));
}

#[test]
fn iter_under_and_has_key_under_cover_prefixes_siblings_and_long_paths() {
    let mut m = BTreeMap::new();
    for (k, v) in [
        ("a", 1),
        ("a-dash", 2),
        ("a.b", 3),
        ("a/x", 4),
        ("a/y/z", 5),
        ("a0", 6),
        ("b", 7),
    ] {
        m.insert(k.as_bytes().to_vec(), v);
    }

    let got: Vec<(&[u8], i32)> = iter_under(&m, b"a")
        .map(|(k, &v)| (k.as_slice(), v))
        .collect();
    assert_eq!(
        got,
        vec![(&b"a"[..], 1), (&b"a/x"[..], 4), (&b"a/y/z"[..], 5)]
    );
    assert!(has_key_under(&m, b"a"));
    assert!(has_key_under(&m, b"a/y"));
    assert!(!has_key_under(&m, b"a/z"));
    assert!(!has_key_under(&m, b"c"));
    assert_eq!(iter_under(&m, b"").count(), 7);
    assert!(has_key_under(&m, b""));

    // Path >= 512 bytes exercises the heap fallback cleanly.
    let long_prefix = vec![b'p'; 600];
    let mut long_child = long_prefix.clone();
    long_child.extend_from_slice(b"/leaf");
    m.insert(long_child.clone(), 99);
    assert!(has_key_under(&m, &long_prefix));
    let long_got: Vec<&[u8]> = iter_under(&m, &long_prefix)
        .map(|(k, _)| k.as_slice())
        .collect();
    assert_eq!(long_got, vec![long_child.as_slice()]);
}

#[test]
fn reusable_buf_reader_handles_chunked_and_multi_file_reads() {
    use std::io::Read as _;

    // Direct unit check on ReusableBufReader with small reads, Interrupted, and errors.
    struct FlakyReader {
        data: Vec<u8>,
        pos: usize,
        interrupted_once: bool,
        fail_at_end: bool,
    }
    impl io::Read for FlakyReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted_once {
                self.interrupted_once = true;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "retry"));
            }
            if self.pos >= self.data.len() {
                if self.fail_at_end {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"));
                }
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(buf.len()).min(13);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let mut scratch = vec![0u8; 64];
    let ptr_before = scratch.as_ptr();
    let payload: Vec<u8> = (0..200u8).collect();
    let mut r1 = ReusableBufReader::new(
        FlakyReader {
            data: payload.clone(),
            pos: 0,
            interrupted_once: false,
            fail_at_end: false,
        },
        &mut scratch,
    );
    let mut out = Vec::new();
    let mut tmp = [0u8; 7];
    loop {
        match r1.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert_eq!(out, payload);
    assert!(r1.read_err.is_none());
    drop(r1);

    // Reuse the exact same scratch allocation for a failing read.
    assert_eq!(scratch.as_ptr(), ptr_before);
    let mut r2 = ReusableBufReader::new(
        FlakyReader {
            data: b"abc".to_vec(),
            pos: 0,
            interrupted_once: true,
            fail_at_end: true,
        },
        &mut scratch,
    );
    let mut sink = Vec::new();
    let err = r2.read_to_end(&mut sink).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        r2.read_err.as_ref().map(io::Error::kind),
        Some(io::ErrorKind::PermissionDenied)
    );
    assert_eq!(sink, b"abc");

    // End-to-end scan across multiple cache-miss files (small + >256 KiB + >1 MiB chunked).
    let mut f = setup();
    let small = b"small-file".to_vec();
    let medium: Vec<u8> = (0..(300 << 10)).map(|i| (i % 251) as u8).collect();
    let large: Vec<u8> = (0..(1_200 << 10)).map(|i| ((i * 7) % 251) as u8).collect();
    write(&f, "a_small.bin", &small);
    write(&f, "b_medium.bin", &medium);
    write(&f, "c_large.bin", &large);
    let r = snap_with(&mut f, &["c_large.bin"]);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert!(r.too_large.is_empty(), "{:?}", r.too_large);
    let t = tree(&f);
    assert_eq!(t["a_small.bin"].1, small);
    assert_eq!(t["b_medium.bin"].1, medium);
    assert_eq!(t["c_large.bin"].1, large);
}

#[test]
fn preclassify_windows_kind_maps_all_fs_entry_kinds() {
    use crate::wc::scan::meta::{preclassify_windows_kind, PreClassifiedEntry};
    use pqvcs_cli_core::helpers::FsEntryKind;

    assert_eq!(
        preclassify_windows_kind(FsEntryKind::RealDir),
        PreClassifiedEntry::RealDir
    );
    assert_eq!(
        preclassify_windows_kind(FsEntryKind::RealFile),
        PreClassifiedEntry::PrunableNonDir
    );
    assert_eq!(
        preclassify_windows_kind(FsEntryKind::Symlink),
        PreClassifiedEntry::PrunableNonDir
    );
    assert_eq!(
        preclassify_windows_kind(FsEntryKind::ReparsePoint),
        PreClassifiedEntry::PrunableNonDir
    );
    assert_eq!(
        preclassify_windows_kind(FsEntryKind::Other),
        PreClassifiedEntry::Unknown
    );
}

#[test]
fn preclassify_entry_uses_platform_cached_metadata() {
    use crate::wc::scan::meta::{preclassify_entry, DirEntryKind, PreClassifiedEntry};

    #[cfg(unix)]
    {
        assert_eq!(
            preclassify_entry(Some(DirEntryKind::Dir), None),
            PreClassifiedEntry::RealDir
        );
        assert_eq!(
            preclassify_entry(Some(DirEntryKind::File), None),
            PreClassifiedEntry::PrunableNonDir
        );
        assert_eq!(
            preclassify_entry(Some(DirEntryKind::Symlink), None),
            PreClassifiedEntry::PrunableNonDir
        );
        assert_eq!(
            preclassify_entry(Some(DirEntryKind::Other), None),
            PreClassifiedEntry::Unknown
        );
        assert_eq!(preclassify_entry(None, None), PreClassifiedEntry::Unknown);
    }

    #[cfg(windows)]
    {
        use crate::wc::scan::meta::list_dir_std;

        let f = setup();
        write(&f, "plain.txt", b"hello");
        fs::create_dir(root(&f).join("real_dir")).unwrap();

        // Never trust cached_ft alone on Windows when cached_meta is absent.
        assert_eq!(
            preclassify_entry(Some(DirEntryKind::Dir), None),
            PreClassifiedEntry::Unknown
        );
        assert_eq!(
            preclassify_entry(Some(DirEntryKind::File), None),
            PreClassifiedEntry::Unknown
        );

        let entries = list_dir_std(&root(&f)).unwrap();
        let file_entry = entries
            .iter()
            .find(|e| e.name.as_deref() == Some(b"plain.txt"))
            .unwrap();
        let dir_entry = entries
            .iter()
            .find(|e| e.name.as_deref() == Some(b"real_dir"))
            .unwrap();
        assert!(file_entry.metadata.is_some());
        assert!(dir_entry.metadata.is_some());
        assert_eq!(
            preclassify_entry(file_entry.file_type, file_entry.metadata.as_ref()),
            PreClassifiedEntry::PrunableNonDir
        );
        assert_eq!(
            preclassify_entry(dir_entry.file_type, dir_entry.metadata.as_ref()),
            PreClassifiedEntry::RealDir
        );
    }
}

#[test]
fn entry_meta_classify_at_skips_lazy_path_to_cow_for_files_and_dirs() {
    use std::ffi::OsStr;

    use crate::wc::scan::meta::{
        lazy_path_to_cow_count, reset_lazy_path_to_cow_count, EntryMeta, LazyPath,
    };
    use pqvcs_cli_core::helpers::FsEntryKind;

    let f = setup();
    write(&f, "regular.txt", b"payload");
    fs::create_dir(root(&f).join("subdir")).unwrap();

    let root_dir = root(&f);
    let file_meta = EntryMeta::Std(fs::symlink_metadata(root_dir.join("regular.txt")).unwrap());
    let dir_meta = EntryMeta::Std(fs::symlink_metadata(root_dir.join("subdir")).unwrap());

    reset_lazy_path_to_cow_count();
    let file_lazy = LazyPath::child(&root_dir, OsStr::new("regular.txt"));
    assert_eq!(file_meta.classify_at(&file_lazy), FsEntryKind::RealFile);
    assert_eq!(
        lazy_path_to_cow_count(),
        0,
        "classify_at must not allocate via abs.to_cow() for regular files"
    );

    let dir_lazy = LazyPath::child(&root_dir, OsStr::new("subdir"));
    assert_eq!(dir_meta.classify_at(&dir_lazy), FsEntryKind::RealDir);
    assert_eq!(
        lazy_path_to_cow_count(),
        0,
        "classify_at must not allocate via abs.to_cow() for real directories"
    );
}

#[test]
fn ignored_untracked_symlinks_pruned_with_sequential_and_parallel_parity() {
    use crate::wc::overlay::ScanOverlayStore;
    use crate::wc::scan::meta::list_dir_std;
    use crate::wc::scan::parallel::last_scan_bg_threads;
    use crate::wc::tree::SnapshotRetention;

    const FIXED_SCAN_TIME: u64 = 1_700_000_000_000;

    let mut f = setup();
    write(&f, "tracked.txt", b"v1");
    snap(&mut f);

    write(&f, ".gitignore", b"*.ign\nignored_link\nignored_dir/\n");
    write(&f, "tracked.txt", b"v2");
    write(&f, "untracked.txt", b"new");
    write(&f, "skip.ign", b"ignored-file");
    write(&f, "ignored_dir/nested.txt", b"ignored-dir");
    write(&f, "real_dir/child.txt", b"child");

    #[cfg(unix)]
    let has_symlinks = {
        let a = std::os::unix::fs::symlink("tracked.txt", root(&f).join("ignored_link")).is_ok();
        let b = std::os::unix::fs::symlink("tracked.txt", root(&f).join("active_link")).is_ok();
        a && b
    };
    #[cfg(windows)]
    let has_symlinks = {
        let a = std::os::windows::fs::symlink_file("tracked.txt", root(&f).join("ignored_link"))
            .is_ok();
        let b =
            std::os::windows::fs::symlink_file("tracked.txt", root(&f).join("active_link")).is_ok();
        a && b
    };
    #[cfg(not(any(unix, windows)))]
    let has_symlinks = false;

    let run = |workers: usize, min_entries: usize| {
        let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
        scan_revision_with_store_and_rules_configured(
            &f.repo,
            &f.idx,
            ExplicitView::LoadCurrent,
            &[],
            &[],
            &[],
            &overlay,
            ScanTimestamp::Explicit(FIXED_SCAN_TIME),
            GitWcRules::default(),
            None,
            true,
            SnapshotRetention::FOR_STATUS,
            None,
            Some(workers),
            min_entries,
        )
        .unwrap()
    };

    let serial = run(1, usize::MAX);
    let par = run(4, 0);
    assert!(
        last_scan_bg_threads() > 0,
        "expected parallel scan to spawn background workers"
    );
    assert_eq!(serial.changed, par.changed);
    assert_eq!(serial.report.warnings, par.report.warnings);
    assert_eq!(serial.report.too_large, par.report.too_large);
    assert_eq!(serial.state.records, par.state.records);
    assert_eq!(
        serial.snapshot_tree.as_ref().map(|s| &s.entries),
        par.snapshot_tree.as_ref().map(|s| &s.entries),
    );
    assert!(
        serial.report.warnings.is_empty(),
        "{:?}",
        serial.report.warnings
    );

    let entries = serial
        .snapshot_tree
        .as_ref()
        .unwrap()
        .entries
        .as_ref()
        .unwrap();
    assert!(entries.contains_key(b"tracked.txt".as_slice()));
    assert!(entries.contains_key(b"untracked.txt".as_slice()));
    assert!(entries.contains_key(b"real_dir/child.txt".as_slice()));
    assert!(!entries.contains_key(b"skip.ign".as_slice()));
    assert!(!entries.contains_key(b"ignored_dir/nested.txt".as_slice()));
    assert!(!entries.contains_key(b"ignored_link".as_slice()));
    if has_symlinks {
        assert_eq!(
            entries.get(b"active_link".as_slice()).map(|e| e.kind),
            Some(EntryKind::Symlink)
        );
    }

    let listing = list_dir_std(&root(&f)).unwrap();
    assert!(listing
        .iter()
        .any(|e| e.name.as_deref() == Some(b"tracked.txt")));
}

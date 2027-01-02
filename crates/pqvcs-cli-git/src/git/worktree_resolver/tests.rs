#[cfg(not(unix))]
use std::fs;

use super::split_validated_components_inner;
#[cfg(all(not(unix), debug_assertions))]
use super::take_regular_file_open_count;
#[cfg(not(unix))]
use super::{SafeOpen, SafeStat, WorktreeResolver};

#[test]
fn windows_guards_reject_ads_reserved_controls_and_invalid_chars() {
    let rejected: &[(&str, &[u8])] = &[
        // NTFS Alternate Data Streams
        ("file ADS", b"file.txt:stream"),
        ("git DATA stream", b".git:$DATA"),
        ("ancestor ADS", b"dir:ads/file.txt"),
        ("nested colons", b"sub/a:b:c"),
        // Windows reserved device names (with and without extensions/spaces)
        ("CON", b"CON"),
        ("con lowercase", b"con"),
        ("NUL.txt", b"NUL.txt"),
        ("ancestor PRN", b"PRN/file.txt"),
        ("nested AUX.md", b"dir/AUX.md"),
        ("COM1", b"COM1"),
        ("LPT9.log", b"dir/LPT9.log"),
        // Control bytes below 32
        ("SOH control byte", b"dir/bad\x01name"),
        ("tab control byte", b"tab\tname"),
        ("CR control byte", b"cr\rname"),
        ("LF control byte", b"lf\nname"),
        ("US control byte", b"unit\x1fsep"),
        // Invalid Windows characters
        ("less-than", b"a<b"),
        ("greater-than", b"a>b"),
        ("double-quote", b"a\"b"),
        ("backslash", b"a\\b"),
        ("pipe", b"a|b"),
        ("question", b"a?b"),
        ("asterisk", b"a*b"),
        // Trailing dots and spaces in leaf and ancestor
        ("trailing dot leaf", b"file."),
        ("trailing space leaf", b"file "),
        ("trailing dot ancestor", b"Sub./123"),
        ("trailing space ancestor", b"Sub /123"),
        // Non-UTF-8 bytes
        ("non-UTF-8", b"dir/\xff.txt"),
        // Structural / NUL rejections
        ("empty", b""),
        ("leading slash", b"/file.txt"),
        ("trailing slash", b"dir/"),
        ("empty segment", b"dir//file.txt"),
        ("dot segment", b"dir/./file.txt"),
        ("dotdot segment", b"dir/../file.txt"),
        ("NUL byte", b"dir/a\0b"),
    ];

    for (label, path) in rejected {
        assert!(
            split_validated_components_inner(path, true).is_none(),
            "Windows guards must reject {label} ({:?})",
            String::from_utf8_lossy(path)
        );
    }

    // Over 255 UTF-16 code units (both ASCII and supplementary-plane UTF-8).
    let ascii_256 = vec![b'a'; 256];
    assert!(split_validated_components_inner(&ascii_256, true).is_none());
    let emoji_128 = "\u{1F600}".repeat(128); // 256 UTF-16 code units
    assert!(split_validated_components_inner(emoji_128.as_bytes(), true).is_none());

    // Exactly 255 UTF-16 code units is allowed.
    let ascii_255 = vec![b'a'; 255];
    assert!(split_validated_components_inner(&ascii_255, true).is_some());
}

#[test]
fn windows_guards_accept_valid_relative_paths() {
    type AcceptedCase<'a> = (&'a [u8], &'a [&'a [u8]], &'a [u8]);
    let accepted: &[AcceptedCase<'_>] = &[
        (b".gitattributes", &[], b".gitattributes"),
        (b"Sub/.gitattributes", &[b"Sub"], b".gitattributes"),
        (b"Sub/Item.txt", &[b"Sub"], b"Item.txt"),
        (b"Sub/123", &[b"Sub"], b"123"),
        (b"Sub/123456~1", &[b"Sub"], b"123456~1"),
        (b"a/b/c.txt", &[b"a", b"b"], b"c.txt"),
        (
            "café/résumé.txt".as_bytes(),
            &["café".as_bytes()],
            "résumé.txt".as_bytes(),
        ),
    ];

    for (path, expected_ancestors, expected_leaf) in accepted {
        let parsed = split_validated_components_inner(path, true);
        assert_eq!(
            parsed,
            Some((expected_ancestors.to_vec(), *expected_leaf)),
            "Windows guards must accept {:?}",
            String::from_utf8_lossy(path)
        );
    }
}

#[test]
fn unix_mode_preserves_unix_valid_names_and_rejects_malformed() {
    for unix_valid in [
        b"file.txt:stream".as_slice(),
        b"CON".as_slice(),
        b"NUL.txt".as_slice(),
        b"file.".as_slice(),
        b"file ".as_slice(),
        b"dir/\xff.txt".as_slice(),
    ] {
        assert!(
            split_validated_components_inner(unix_valid, false).is_some(),
            "Unix mode must preserve acceptance of {:?}",
            String::from_utf8_lossy(unix_valid)
        );
    }

    for malformed in [
        b"".as_slice(),
        b"/a".as_slice(),
        b"a/".as_slice(),
        b"a//b".as_slice(),
        b".".as_slice(),
        b"..".as_slice(),
        b"a/../b".as_slice(),
        b"a\0b".as_slice(),
    ] {
        assert!(
            split_validated_components_inner(malformed, false).is_none(),
            "Unix mode must reject {:?}",
            String::from_utf8_lossy(malformed)
        );
    }
}

#[cfg(not(unix))]
#[test]
fn non_unix_resolver_enforces_windows_guards_and_exact_entries_when_ignore_case_is_false() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = pqvcs_cli_core::test_tmp::temp_root().join(format!(
        "ord-worktree-resolver-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(root.join("Sub")).unwrap();
    fs::write(root.join("Sub/Item.txt"), b"hello\n").unwrap();
    fs::write(root.join("Sub/1234567890"), b"digits\n").unwrap();

    let mut resolver = WorktreeResolver::new(&root, false);

    // Exact-cased paths resolve cleanly.
    assert!(matches!(
        resolver.stat_regular_file(b"Sub/Item.txt"),
        SafeStat::Regular { .. }
    ));
    assert!(matches!(
        resolver.open_regular_file(b"Sub/Item.txt"),
        SafeOpen::File(_)
    ));

    // Windows-unsafe names are rejected as InvalidPath before any OS call.
    #[cfg(debug_assertions)]
    let _ = take_regular_file_open_count();
    for invalid in [
        b"Sub/Item.txt:stream".as_slice(),
        b"Sub/Item.txt:$DATA".as_slice(),
        b".git:$DATA".as_slice(),
        b"CON".as_slice(),
        b"Sub/NUL.txt".as_slice(),
        b"Sub/Item.txt.".as_slice(),
        b"Sub/Item.txt ".as_slice(),
        b"Sub./Item.txt".as_slice(),
    ] {
        assert!(
            matches!(resolver.stat_regular_file(invalid), SafeStat::InvalidPath),
            "stat_regular_file must reject {:?} as InvalidPath",
            String::from_utf8_lossy(invalid)
        );
        assert!(
            matches!(resolver.open_regular_file(invalid), SafeOpen::InvalidPath),
            "open_regular_file must reject {:?} as InvalidPath",
            String::from_utf8_lossy(invalid)
        );
    }

    // Case-folded leaf and ancestor aliases are rejected even with ignore_case = false.
    for aliased in [b"Sub/item.txt".as_slice(), b"sub/Item.txt".as_slice()] {
        assert!(
            matches!(resolver.stat_regular_file(aliased), SafeStat::NotFound),
            "stat_regular_file must reject case-folded {:?} with ignore_case=false",
            String::from_utf8_lossy(aliased)
        );
        assert!(
            matches!(resolver.open_regular_file(aliased), SafeOpen::NotFound),
            "open_regular_file must reject case-folded {:?} with ignore_case=false",
            String::from_utf8_lossy(aliased)
        );
    }

    // 8.3 short-name alias (when enabled on the NTFS volume) is rejected with ignore_case = false.
    if fs::symlink_metadata(root.join("Sub/123456~1")).is_ok() {
        assert!(matches!(
            resolver.stat_regular_file(b"Sub/123456~1"),
            SafeStat::NotFound
        ));
        assert!(matches!(
            resolver.open_regular_file(b"Sub/123456~1"),
            SafeOpen::NotFound
        ));
    }

    #[cfg(debug_assertions)]
    assert_eq!(
        take_regular_file_open_count(),
        0,
        "rejected invalid or aliased paths must never open a regular file handle"
    );

    // `stat_regular_file` on Windows must produce `StatFields` matching
    // `StatFields::from_metadata` without issuing a second `symlink_metadata`.
    let item_meta = fs::symlink_metadata(root.join("Sub/Item.txt")).unwrap();
    let expected_stat = crate::git::index::dirc::StatFields::from_metadata(&item_meta).unwrap();
    match resolver.stat_regular_file(b"Sub/Item.txt") {
        SafeStat::Regular { stat, len } => {
            assert_eq!(stat, expected_stat);
            assert_eq!(len, item_meta.len());
        }
        other => panic!("expected SafeStat::Regular, got {other:?}"),
    }

    // Symlink leaf and directory junction ancestor must be rejected.
    #[cfg(windows)]
    {
        use std::process::Command;

        let outside = root.join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"secret\n").unwrap();

        let junction = root.join("JunctionDir");
        let output = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .output()
            .unwrap();
        if output.status.success() {
            assert!(matches!(
                resolver.stat_regular_file(b"JunctionDir/secret.txt"),
                SafeStat::Blocked
            ));
            assert!(matches!(
                resolver.open_regular_file(b"JunctionDir/secret.txt"),
                SafeOpen::Blocked
            ));
        }

        let file_link = root.join("Sub/Link.txt");
        if std::os::windows::fs::symlink_file(outside.join("secret.txt"), &file_link).is_ok() {
            assert!(matches!(
                resolver.stat_regular_file(b"Sub/Link.txt"),
                SafeStat::NotRegular
            ));
            assert!(matches!(
                resolver.open_regular_file(b"Sub/Link.txt"),
                SafeOpen::NotRegular
            ));
        }
    }

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn unix_shared_resolver_upgrades_relaxed_cached_ancestor_for_exact_case_refresh() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{SafeOpen, SafeRead, SafeStat, WorktreeResolver};

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = pqvcs_cli_core::test_tmp::temp_root().join(format!(
        "ord-worktree-resolver-unix-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(root.join("Sub/Nested")).unwrap();
    fs::write(root.join("Sub/Nested/.gitattributes"), b"*.txt text\n").unwrap();
    fs::write(root.join("Sub/Nested/Item.txt"), b"hello\n").unwrap();

    // Shared resolver with ignore_case = true:
    // 1. Case-relaxed `.gitattributes` probe caches `Sub` and `Sub/Nested`
    //    with `exact_verified = false`.
    // 2. Subsequent exact-case stat/open upgrades the cached fds without
    //    reopening and succeeds for exact-cased paths.
    let mut resolver = WorktreeResolver::new(&root, true);
    assert!(matches!(
        resolver.read_regular_file_relaxed(b"Sub/Nested/.gitattributes", 4096),
        SafeRead::Bytes(ref bytes) if bytes == b"*.txt text\n"
    ));
    assert!(matches!(
        resolver.stat_regular_file(b"Sub/Nested/Item.txt"),
        SafeStat::Regular { .. }
    ));
    assert!(matches!(
        resolver.open_regular_file(b"Sub/Nested/Item.txt"),
        SafeOpen::File(_)
    ));

    // If the filesystem is case-insensitive (e.g. macOS APFS), a case-relaxed
    // probe on `sub/nested/.gitattributes` succeeds, while a subsequent
    // exact-case stat on `sub/nested/Item.txt` must STILL reject the
    // case-mismatched cached ancestor as `NotFound`.
    if fs::symlink_metadata(root.join("sub/nested/Item.txt")).is_ok() {
        let mut ci_resolver = WorktreeResolver::new(&root, true);
        assert!(matches!(
            ci_resolver.read_regular_file_relaxed(b"sub/nested/.gitattributes", 4096),
            SafeRead::Bytes(_)
        ));
        assert!(matches!(
            ci_resolver.stat_regular_file(b"sub/nested/Item.txt"),
            SafeStat::NotFound
        ));
        assert!(matches!(
            ci_resolver.open_regular_file(b"sub/nested/Item.txt"),
            SafeOpen::NotFound
        ));
    }

    let _ = fs::remove_dir_all(&root);
}

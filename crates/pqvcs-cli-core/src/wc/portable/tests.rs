#[cfg(not(windows))]
use super::exact_utf16_units;
use super::{
    is_any_repository_alias, is_hfs_repository_alias, is_windows_reserved_device,
    portability_warnings, windows_name_problem, NameFolding, Normalization, Path, PathBuf, Problem,
};

#[cfg(not(windows))]
#[test]
fn non_utf8_length_bytes_are_not_collapsed() {
    assert_eq!(exact_utf16_units(b"a\xffb"), 3);
    assert_eq!(exact_utf16_units(b"\xe2\x82"), 2);
    assert_eq!(exact_utf16_units("\u{1F600}".as_bytes()), 2);
}

#[test]
fn portability_warnings_reserved_names_and_reason_strings() {
    let root = Path::new("/r");
    let paths: Vec<&[u8]> = vec![
        b"CON",
        b"dir/nul.txt",
        b"dir/ok.txt",
        b"sub/COM1/file",
        b"dir/CON .txt",
        b"dir/COM1 .txt",
        b"dir/COM0 .log",
        "dir/LPT\u{b9} .txt".as_bytes(),
    ];
    let got = portability_warnings(root, &paths);
    assert_eq!(
        got,
        vec![
            (b"CON".as_slice(), Problem::ReservedName),
            (b"dir/nul.txt".as_slice(), Problem::ReservedName),
            (b"sub/COM1/file".as_slice(), Problem::ReservedName),
            (b"dir/CON .txt".as_slice(), Problem::ReservedName),
            (b"dir/COM1 .txt".as_slice(), Problem::ReservedName),
            (b"dir/COM0 .log".as_slice(), Problem::ReservedName),
            ("dir/LPT\u{b9} .txt".as_bytes(), Problem::ReservedName),
        ]
    );
    assert_eq!(got[0].1.reason(), "reserved name");
}

#[test]
fn windows_name_problem_flags_spaced_devices_and_preserves_colon_bad_char() {
    for reserved in [
        "CON .txt",
        "COM1 .txt",
        "CON   ",
        "COM0 .log",
        "LPT0 .txt",
        "LPT\u{b9} .txt",
    ] {
        assert_eq!(
            windows_name_problem(reserved.as_bytes()),
            Some(Problem::ReservedName),
            "{reserved:?}"
        );
    }
    for colon in ["CON:$DATA", "NUL:stream"] {
        assert_eq!(
            windows_name_problem(colon.as_bytes()),
            Some(Problem::BadCharacter),
            "{colon:?}"
        );
        assert!(is_windows_reserved_device(colon.as_bytes()), "{colon:?}");
    }
}

#[test]
fn portability_warnings_case_clashes_ascii_unicode_and_unsorted() {
    let root = Path::new("/r");
    // Unsorted input with ASCII clash, Unicode long-s clash (`S` vs `ſ`),
    // and directory clash propagating to descendants.
    let paths: Vec<&[u8]> = vec![
        b"readme",
        b"README",
        b"docs/b",
        b"Docs/a",
        "dir/ſ".as_bytes(),
        b"dir/S",
    ];
    let got = portability_warnings(root, &paths);
    assert_eq!(
        got,
        vec![
            (b"readme".as_slice(), Problem::CaseClash),
            (b"docs/b".as_slice(), Problem::CaseClash),
            ("dir/ſ".as_bytes(), Problem::CaseClash),
        ]
    );
    assert_eq!(got[0].1.reason(), "case clash");
}

#[test]
fn portability_warnings_ascii_map_promotion_above_linear_limit() {
    let root = Path::new("/r");
    let mut owned: Vec<Vec<u8>> = (0..24)
        .map(|i| format!("dir/File{i:02}.txt").into_bytes())
        .collect();
    owned.push(b"dir/file05.txt".to_vec());
    owned.sort();
    let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let got = portability_warnings(root, &refs);
    assert_eq!(
        got,
        vec![(b"dir/file05.txt".as_slice(), Problem::CaseClash)]
    );
}

#[test]
fn portability_warnings_non_utf8_and_max_path_chars() {
    let root = PathBuf::from(format!("/{}", "r".repeat(230)));
    let long_ok = "a".repeat(28);
    let long_over = "b".repeat(29);
    let paths: Vec<&[u8]> = vec![b"bad/\xffname", long_ok.as_bytes(), long_over.as_bytes()];
    let got = portability_warnings(&root, &paths);
    assert_eq!(
        got,
        vec![
            (b"bad/\xffname".as_slice(), Problem::NotUtf8),
            (long_over.as_bytes(), Problem::PathTooLong),
        ]
    );
    assert_eq!(got[0].1.reason(), "not UTF-8");
    assert_eq!(got[1].1.reason(), "path too long");
}

#[test]
fn hfs_repository_alias_detects_control_bytes_unicode_folding_and_format_chars() {
    let aliases = [
        // ASCII control ranges ignored by HFS+ FastUnicodeCompare
        ".\x01git",
        ".\x08ord",
        ".\x0egit",
        ".\x1ford",
        ".\x7fgit",
        ".\x7fORD",
        "\x01.\x08g\x0ei\x1ft\x7f",
        // Unicode simple-uppercase folding via `fold` (dotless i U+0131 -> 'I')
        ".\x01g\u{0131}t",
        ".g\u{0131}t",
        // Existing Unicode format-character aliases
        ".g\u{200c}it",
        ".o\u{feff}rd",
        "\u{200e}.GIT",
        ".g\u{206f}i\u{202a}t",
        // Direct case variants
        ".git",
        ".GIT",
        ".ord",
        ".ORD",
    ];
    for alias in aliases {
        assert!(
            is_hfs_repository_alias(alias.as_bytes()),
            "expected alias match for {alias:?}"
        );
    }

    let ordinary = [
        b"readme.md".as_slice(),
        b".gitignore".as_slice(),
        b".ordignore".as_slice(),
        b".gitx".as_slice(),
        b".ordx".as_slice(),
        b"git".as_slice(),
        b"ord".as_slice(),
        b".\x01gitignore".as_slice(),
        b"a\x01b".as_slice(),
        b"notes\x7f.txt".as_slice(),
        // Non-ignorable ASCII control bytes (0x00, 0x09..=0x0D)
        b".\x00git".as_slice(),
        b".\tgit".as_slice(),
        b".\ngit".as_slice(),
        b".\x0bgit".as_slice(),
        b".\x0cgit".as_slice(),
        b".\rgit".as_slice(),
        b". git".as_slice(),
        // Invalid UTF-8
        b".g\xffit".as_slice(),
    ];
    for name in ordinary {
        assert!(
            !is_hfs_repository_alias(name),
            "expected non-alias for {name:?}"
        );
    }
}

#[test]
fn any_repository_alias_reexport_covers_all_alias_classes() {
    for alias in [
        ".ord",
        ".git",
        ".ORD",
        ".GIT",
        ".g\u{200c}it",
        ".o\u{feff}rd",
        ".g\u{0131}t",
        ".git.",
        ".ord ",
        ".git:$DATA",
        "ORD~1",
        "GIT~1",
    ] {
        assert!(
            is_any_repository_alias(alias.as_bytes()),
            "expected unified repository alias match for {alias:?}"
        );
    }
    for ordinary in [
        b"README.md".as_slice(),
        b".gitignore",
        b".ordignore",
        b"git",
        b"ord",
        b"ORD~",
        b".g\xffit",
    ] {
        assert!(
            !is_any_repository_alias(ordinary),
            "expected non-alias for {ordinary:?}"
        );
    }
}

#[test]
fn name_folding_path_key_empty_single_multi_and_separators() {
    let case_only = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    let canonical = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    let hfs_case_sensitive = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };
    let none = NameFolding::default();

    for folding in [none, case_only, canonical, hfs_case_sensitive] {
        assert_eq!(folding.path_key(b""), Vec::<u8>::new());
    }

    // Single segment and multi-segment ASCII case folding.
    assert_eq!(case_only.path_key(b"Readme.md"), b"README.MD");
    assert_eq!(
        case_only.path_key(b"Src/SubDir/File.rs"),
        b"SRC/SUBDIR/FILE.RS"
    );
    assert_eq!(
        case_only.path_key(b"Src/SubDir/File.rs"),
        case_only.path_key(b"src/subdir/file.rs")
    );

    // Leading, trailing, and repeated `/` separators are preserved identically.
    assert_eq!(case_only.path_key(b"/a//B/"), b"/A//B/");
    assert_eq!(case_only.path_key(b"///"), b"///");
    assert_eq!(none.path_key(b"/a//B/"), b"/a//B/");
}

#[test]
fn name_folding_path_key_unicode_nfd_hfs_non_utf8_and_identity() {
    let none = NameFolding::default();
    let case_only = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    let canonical = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    let hfs_case_sensitive = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };
    let hfs_case_insensitive = NameFolding {
        case: true,
        normalization: Normalization::Hfs,
    };

    // No-folding identity preserves bytes verbatim across ASCII, Unicode, and non-UTF-8.
    let nfc = "Caf\u{00e9}/File.txt".as_bytes();
    let nfd = "Cafe\u{0301}/File.txt".as_bytes();
    let nfd_lower = "cafe\u{0301}/file.txt".as_bytes();
    assert_eq!(none.path_key(nfc), nfc);
    assert_eq!(none.path_key(nfd), nfd);
    assert_ne!(none.path_key(nfc), none.path_key(nfd));

    // Case-only (NTFS) does not equate NFC and NFD.
    assert_ne!(case_only.path_key(nfc), case_only.path_key(nfd));

    // Canonical NFD + case folding (APFS) equates NFC/NFD and case variants across segments.
    assert_eq!(canonical.path_key(nfc), canonical.path_key(nfd_lower));

    // HFS+ normalization equates NFC/NFD while respecting `case`.
    assert_eq!(
        hfs_case_sensitive.path_key(nfc),
        hfs_case_sensitive.path_key(nfd)
    );
    assert_ne!(
        hfs_case_sensitive.path_key(nfc),
        hfs_case_sensitive.path_key(nfd_lower)
    );
    assert_eq!(
        hfs_case_insensitive.path_key(nfc),
        hfs_case_insensitive.path_key(nfd_lower)
    );

    // HFS+ TN1150 excludes U+2000..=U+2FFF (e.g. OHM SIGN U+2126), whereas
    // Canonical NFD decomposes U+2126 -> U+03A9 (GREEK CAPITAL LETTER OMEGA).
    let ohm = "dir/\u{2126}.txt".as_bytes();
    let omega = "dir/\u{03a9}.txt".as_bytes();
    assert_eq!(canonical.path_key(ohm), canonical.path_key(omega));
    assert_ne!(
        hfs_case_insensitive.path_key(ohm),
        hfs_case_insensitive.path_key(omega)
    );

    // Non-UTF-8 bytes fold ASCII only when `case` is enabled and preserve `/` separators.
    let non_utf8 = b"Dir/\xffab/Name\xfe";
    assert_eq!(case_only.path_key(non_utf8), b"DIR/\xffAB/NAME\xfe");
    assert_eq!(canonical.path_key(non_utf8), b"DIR/\xffAB/NAME\xfe");
    assert_eq!(hfs_case_sensitive.path_key(non_utf8), non_utf8);
    assert_eq!(none.path_key(non_utf8), non_utf8);
}

#[test]
fn name_folding_key_into_matches_key_and_reuses_ascii_buffer() {
    let modes = [
        NameFolding::default(),
        NameFolding {
            case: true,
            normalization: Normalization::None,
        },
        NameFolding {
            case: true,
            normalization: Normalization::Canonical,
        },
        NameFolding {
            case: false,
            normalization: Normalization::Hfs,
        },
        NameFolding {
            case: true,
            normalization: Normalization::Hfs,
        },
    ];
    let inputs: [&[u8]; 7] = [
        b"",
        b"Readme.md",
        b"SRC_FILE_01.rs",
        "Caf\u{00e9}.txt".as_bytes(),
        "Cafe\u{0301}.txt".as_bytes(),
        "\u{2126}.txt".as_bytes(),
        b"Bad\xffName",
    ];

    let mut buf = Vec::with_capacity(64);
    let initial_ptr = buf.as_ptr();
    let initial_cap = buf.capacity();

    for folding in modes {
        for input in inputs {
            folding.key_into(input, &mut buf);
            assert_eq!(
                buf,
                folding.key(input),
                "folding={folding:?} input={input:?}"
            );
            if input.is_ascii() {
                assert_eq!(buf.as_ptr(), initial_ptr);
                assert_eq!(buf.capacity(), initial_cap);
            }
        }
    }
}

#[test]
fn name_folding_key_and_path_key_match_across_all_modes_for_ascii_mixed_and_non_utf8() {
    let modes = [
        NameFolding {
            case: false,
            normalization: Normalization::None,
        },
        NameFolding {
            case: true,
            normalization: Normalization::None,
        },
        NameFolding {
            case: false,
            normalization: Normalization::Canonical,
        },
        NameFolding {
            case: true,
            normalization: Normalization::Canonical,
        },
        NameFolding {
            case: false,
            normalization: Normalization::Hfs,
        },
        NameFolding {
            case: true,
            normalization: Normalization::Hfs,
        },
    ];

    // All 128 ASCII bytes fold to ASCII uppercase iff `case` is true, regardless of normalization.
    for folding in modes {
        for b in 0u8..=0x7f {
            let expected = if folding.case {
                vec![b.to_ascii_uppercase()]
            } else {
                vec![b]
            };
            assert_eq!(
                folding.key(&[b]),
                expected,
                "key mismatch for ASCII byte 0x{b:02x} under {folding:?}"
            );
        }
    }

    let paths: &[&[u8]] = &[
        b"",
        b"/",
        b"///",
        b"Readme.md",
        b"Src/SubDir/File.rs",
        b"/a//B/",
        b"crates/pqvcs-cli-core/src/wc/portable/folding.rs",
        "Src/Caf\u{00e9}/File.txt".as_bytes(),
        "Src/Cafe\u{0301}/File.txt".as_bytes(),
        "src/cafe\u{0301}/file.txt".as_bytes(),
        "dir/\u{2126}/Sub/File.txt".as_bytes(),
        "dir/\u{03a9}/Sub/File.txt".as_bytes(),
        "a/j\u{030c}/b".as_bytes(),
        "a/J\u{030c}/b".as_bytes(),
        "a/\u{01f0}/b".as_bytes(),
        "/a/Caf\u{00e9}//B/".as_bytes(),
        b"Dir/\xffab/Name\xfe",
        b"\xff",
        b"/\xff//aB/",
        b"Ascii/\x80/MoreAscii",
    ];

    for folding in modes {
        for &path in paths {
            let mut expected = Vec::with_capacity(path.len());
            for (i, comp) in path.split(|&b| b == b'/').enumerate() {
                if i > 0 {
                    expected.push(b'/');
                }
                expected.extend_from_slice(&folding.key(comp));
            }
            assert_eq!(
                folding.path_key(path),
                expected,
                "path_key vs per-segment key mismatch for {path:?} under {folding:?}"
            );
        }
    }

    // Mixed ASCII + Unicode decomposition and case folding equivalence.
    let canonical_ci = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    let hfs_ci = NameFolding {
        case: true,
        normalization: Normalization::Hfs,
    };
    for folding in [canonical_ci, hfs_ci] {
        let a = folding.path_key("Src/j\u{030c}/File.rs".as_bytes());
        let b = folding.path_key("src/J\u{030c}/file.rs".as_bytes());
        let c = folding.path_key("SRC/\u{01f0}/FILE.RS".as_bytes());
        assert_eq!(
            a, b,
            "expected decomposed j+caron equivalence under {folding:?}"
        );
        assert_eq!(
            a, c,
            "expected precomposed U+01F0 equivalence under {folding:?}"
        );
    }
}

#[test]
#[ignore = "microbenchmark for NameFolding::path_key on 50,000 multi-segment ASCII paths"]
fn bench_name_folding_path_key_50k_ascii_paths() {
    let paths: Vec<Vec<u8>> = (0..50_000usize)
        .map(|i| {
            format!(
                "crates/module_{:02}/src/subdir_{:02}/Component_{:05}.rs",
                i % 32,
                (i / 32) % 64,
                i
            )
            .into_bytes()
        })
        .collect();

    let modes = [
        (
            "case_only",
            NameFolding {
                case: true,
                normalization: Normalization::None,
            },
        ),
        (
            "canonical",
            NameFolding {
                case: true,
                normalization: Normalization::Canonical,
            },
        ),
        (
            "hfs",
            NameFolding {
                case: true,
                normalization: Normalization::Hfs,
            },
        ),
    ];

    for (label, folding) in modes {
        let start = std::time::Instant::now();
        let mut total_bytes = 0usize;
        for path in &paths {
            total_bytes += std::hint::black_box(folding.path_key(std::hint::black_box(path))).len();
        }
        let elapsed = start.elapsed();
        std::hint::black_box(total_bytes);
        eprintln!(
            "bench_name_folding_path_key_50k_ascii_paths [{label}]: {:?} ({total_bytes} bytes)",
            elapsed
        );
    }
}

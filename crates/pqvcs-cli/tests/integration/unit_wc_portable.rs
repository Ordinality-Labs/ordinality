//! Public-API `wc::portable` unit tests relocated from `src/wc/portable.rs`.

#[cfg(unix)]
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use pqvcs_cli::wc::portable::*;

fn problem(name: &str) -> Option<Problem> {
    windows_name_problem(name.as_bytes())
}

#[test]
fn name_examples() {
    assert_eq!(problem("nul.txt"), Some(Problem::ReservedName));
    assert_eq!(problem("COM¹"), Some(Problem::ReservedName));
    assert_eq!(problem("LPT0"), Some(Problem::ReservedName));
    assert_eq!(problem("aux"), Some(Problem::ReservedName));
    assert_eq!(problem("a."), Some(Problem::TrailingDotOrSpace));
    assert_eq!(problem("a "), Some(Problem::TrailingDotOrSpace));
    assert_eq!(problem("a:b"), Some(Problem::BadCharacter));
    assert_eq!(problem("a\tb"), Some(Problem::BadCharacter));
    assert_eq!(windows_name_problem(b"a\xffb"), Some(Problem::NotUtf8));
    assert_eq!(problem(&"a".repeat(255)), None);
    assert_eq!(problem(&"a".repeat(256)), Some(Problem::ComponentTooLong));
    // 128 characters of two UTF-16 units each.
    assert_eq!(problem(&"\u{1F600}".repeat(127)), None);
    assert_eq!(
        problem(&"\u{1F600}".repeat(128)),
        Some(Problem::ComponentTooLong)
    );
    for fine in [
        "README",
        "console",
        "com10",
        "COM",
        "nul_",
        "a.b",
        ".gitignore",
        "COM¹²",
    ] {
        assert_eq!(problem(fine), None, "{fine}");
    }
}

#[test]
fn fold_examples() {
    assert_eq!(fold("readme"), "README");
    assert_eq!(fold("ſ"), "S");
    // `ß` uppercases to two characters, so it stays.
    assert_eq!(fold("ß"), "ß");
}

#[test]
fn name_folding_follows_the_volume() {
    let nfc = "caf\u{e9}".as_bytes();
    let nfd = "cafe\u{301}".as_bytes();
    let nfd_upper = "CAFE\u{301}".as_bytes();
    let j_lower = "j\u{30c}".as_bytes();
    let j_upper = "J\u{30c}".as_bytes();
    let j_composed = "\u{1f0}".as_bytes();

    let none = NameFolding::default();
    assert!(!none.any());
    assert_ne!(none.key(b"README"), none.key(b"readme"));
    assert_ne!(none.key(nfc), none.key(nfd));

    // NTFS: case only, on the original spelling.
    let ntfs = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    assert_eq!(ntfs.key(b"README"), ntfs.key(b"readme"));
    assert_ne!(ntfs.key(nfc), ntfs.key(nfd));
    assert_eq!(ntfs.key(j_lower), ntfs.key(j_upper));
    assert_ne!(ntfs.key(j_composed), ntfs.key(j_upper));
    assert_eq!(ntfs.key(&[0xff, b'a']), ntfs.key(&[0xff, b'A']));

    // Normalization only (case-sensitive APFS).
    let norm = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    assert_eq!(norm.key(nfc), norm.key(nfd));
    assert_ne!(norm.key(b"README"), norm.key(b"readme"));
    assert_ne!(norm.key(j_lower), norm.key(j_upper));
    assert_eq!(norm.key(j_composed), norm.key(j_lower));

    // APFS and HFS+: both.
    let apfs = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    assert_eq!(apfs.key(nfc), apfs.key(nfd));
    assert_eq!(apfs.key(nfc), apfs.key(nfd_upper));
    assert_eq!(apfs.key(j_lower), apfs.key(j_upper));
    assert_eq!(apfs.key(j_composed), apfs.key(j_upper));
    assert_ne!(apfs.key(b"cafe"), apfs.key(nfc));
}

#[test]
fn hfs_folding_keeps_tn1150_exclusions_apart() {
    let hfs = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };
    let canonical = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    let compatibility = "\u{f900}".as_bytes();
    let unified = "\u{8c48}".as_bytes();
    assert_ne!(hfs.key(compatibility), hfs.key(unified));
    assert_eq!(canonical.key(compatibility), canonical.key(unified));

    // TN1150 also excludes the whole U+2000..=U+2FFF block: U+2126
    // (OHM SIGN) and U+03A9 (GREEK CAPITAL LETTER OMEGA) stay apart on HFS+.
    assert_ne!(
        hfs.key("\u{2126}".as_bytes()),
        hfs.key("\u{3a9}".as_bytes())
    );
    assert_eq!(
        canonical.key("\u{2126}".as_bytes()),
        canonical.key("\u{3a9}".as_bytes())
    );

    // Unicode 3.2 did not yet encode these Balinese decompositions, so
    // the HFS+ kernel leaves them composed even though current NFD doesn't.
    let balinese = "\u{1b06}".as_bytes();
    let balinese_decomposed = "\u{1b05}\u{1b35}".as_bytes();
    assert_ne!(hfs.key(balinese), hfs.key(balinese_decomposed));
    assert_eq!(canonical.key(balinese), canonical.key(balinese_decomposed));
}

#[test]
fn hfs_decomposition_orders_combining_marks() {
    let hfs = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };
    let canonical = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    // U+0315 has class 232 and U+0300 class 230. HFS+ ordering outside the
    // excluded ranges is the same canonical ordering as NFD.
    let reordered = "a\u{315}\u{300}".as_bytes();
    let ordered = "a\u{300}\u{315}".as_bytes();
    assert_eq!(hfs.key(reordered), hfs.key(ordered));
    assert_eq!(hfs.key(reordered), canonical.key(ordered));
    // Hangul syllables are outside TN1150's exclusions and decompose.
    assert_eq!(
        hfs.key("\u{ac01}".as_bytes()),
        hfs.key("\u{1100}\u{1161}\u{11a8}".as_bytes())
    );
}

#[test]
fn clash_examples() {
    let names: [&[u8]; 4] = [b"README", b"b", b"readme", b"Readme"];
    assert_eq!(case_clashes(&names), vec![2, 3]);
    // The first in byte order wins, whatever the input order.
    let names: [&[u8]; 2] = [b"readme", b"README"];
    assert_eq!(case_clashes(&names), vec![0]);
}

#[test]
fn warning_examples() {
    let root = Path::new("/r");
    let long = format!("{}/{}", "d".repeat(130), "f".repeat(130));
    let paths: Vec<Vec<u8>> = [
        "README",
        "readme",
        "src/nul.txt",
        "Docs/a",
        "docs/b",
        "ok/file",
        long.as_str(),
    ]
    .iter()
    .map(|p| p.as_bytes().to_vec())
    .collect();
    let got = portability_warnings(root, &paths);
    let want: Vec<(Vec<u8>, Problem)> = vec![
        (b"readme".to_vec(), Problem::CaseClash),
        (b"src/nul.txt".to_vec(), Problem::ReservedName),
        (b"docs/b".to_vec(), Problem::CaseClash),
        (long.as_bytes().to_vec(), Problem::PathTooLong),
    ];
    assert_eq!(got, want);
    // `/r` is two units and the join separator is one, so a 257-unit
    // tree path fills the joined path exactly to the 260-unit limit.
    let at_limit = vec!["a".repeat(100) + "/" + &"b".repeat(156)];
    let at_limit: Vec<Vec<u8>> = at_limit.into_iter().map(String::into_bytes).collect();
    assert_eq!(at_limit.first().map(Vec::len), Some(257));
    assert!(portability_warnings(root, &at_limit).is_empty());
}

#[test]
fn path_length_includes_the_repository_root() {
    // The root is 201 units. Joining adds one separator unit, so tree
    // paths of 58 and 59 units land exactly at and just over the limit.
    let root = PathBuf::from(format!("/{}", "r".repeat(200)));
    let at = vec!["a".repeat(58).into_bytes()];
    assert!(portability_warnings(&root, &at).is_empty());
    let over = vec!["a".repeat(59).into_bytes()];
    let got = portability_warnings(&root, &over);
    assert_eq!(got, vec![(over[0].clone(), Problem::PathTooLong)]);
}

#[test]
fn path_length_counts_utf16_units_exactly() {
    // `/r` plus the join separator is three units. These tree paths are
    // 257 units, and every component also fits the tree format's 255-byte
    // name limit. In bytes the `é` form is far longer; in Unicode scalar
    // values the astral form is far shorter. Neither mistake may change
    // the verdict.
    let root = Path::new("/r");
    let bmp = format!("{}/{}/x", "é".repeat(127), "é".repeat(127));
    assert!(portability_warnings(root, &[bmp.into_bytes()]).is_empty());
    let astral = format!("{}/{}/xxx", "\u{1F600}".repeat(63), "\u{1F600}".repeat(63));
    assert!(portability_warnings(root, &[astral.into_bytes()]).is_empty());
    let over = format!("{}/{}/xxxx", "\u{1F600}".repeat(63), "\u{1F600}".repeat(63));
    let over_bytes = over.into_bytes();
    assert_eq!(
        portability_warnings(root, std::slice::from_ref(&over_bytes)),
        vec![(over_bytes, Problem::PathTooLong)]
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_root_bytes_are_not_collapsed() {
    use std::os::unix::ffi::OsStrExt as _;

    // `/`, 198 ASCII bytes and two bytes of an incomplete UTF-8 sequence
    // are 201 units by the lossless rule above. The join separator and a
    // 58-unit tree path fill the joined path exactly to the limit.
    let mut root_bytes = b"/".to_vec();
    root_bytes.extend_from_slice("r".repeat(198).as_bytes());
    root_bytes.extend_from_slice(b"\xe2\x82");
    let root = Path::new(OsStr::from_bytes(&root_bytes));
    let at = vec!["a".repeat(58).into_bytes()];
    assert!(portability_warnings(root, &at).is_empty());
    let over = vec!["a".repeat(59).into_bytes()];
    let got = portability_warnings(root, &over);
    assert_eq!(got, vec![(over[0].clone(), Problem::PathTooLong)]);
}

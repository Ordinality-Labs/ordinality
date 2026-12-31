use std::path::PathBuf;

use super::tree_rel_path;

#[test]
fn tree_rel_path_converts_utf8_paths() {
    let expected = PathBuf::from(format!(
        "a{}b{}file.txt",
        std::path::MAIN_SEPARATOR,
        std::path::MAIN_SEPARATOR
    ));
    assert_eq!(tree_rel_path(b"a/b/file.txt"), Some(expected));
}

#[cfg(unix)]
#[test]
fn tree_rel_path_preserves_exact_non_utf8_bytes_on_unix() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let raw = b"dir/bad-\xff-name.txt";
    let path = tree_rel_path(raw);
    assert_eq!(path, Some(PathBuf::from(OsStr::from_bytes(raw))));
}

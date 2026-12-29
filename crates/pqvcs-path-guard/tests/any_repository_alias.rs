use pqvcs_path_guard::{is_any_repository_alias, is_hfs_repository_alias, is_repository_alias};

#[test]
fn any_repository_alias_combines_repository_and_hfs_aliases() {
    for alias in [
        ".ord",
        ".git",
        ".ORD",
        ".GIT",
        ".g\u{200c}it",
        ".o\u{feff}rd",
        "\u{200e}.GIT",
        ".g\x01it",
        ".g\u{0131}t",
        "G\u{0131}T~9",
        ".git.",
        ".ord ",
        ".git:$DATA",
        ".ord.:stream",
        "ORD~1",
        "GIT~1",
        "GIT~1:$DATA",
    ] {
        let bytes = alias.as_bytes();
        assert!(is_any_repository_alias(bytes), "{alias:?}");
        assert_eq!(
            is_any_repository_alias(bytes),
            is_repository_alias(bytes) || is_hfs_repository_alias(bytes),
            "predicate mismatch for {alias:?}"
        );
    }

    for allowed in [
        &b""[..],
        b".gitignore",
        b".ordignore",
        b".gitx",
        b"ord",
        b"git",
        b"ORD~",
        b"GIT~a",
        b"README.md",
        b"\xff.git",
    ] {
        assert!(!is_any_repository_alias(allowed), "{allowed:?}");
        assert!(!is_repository_alias(allowed), "{allowed:?}");
        assert!(!is_hfs_repository_alias(allowed), "{allowed:?}");
    }
}

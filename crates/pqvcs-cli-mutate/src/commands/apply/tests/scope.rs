use pqvcs_cli_engine::commands::apply_core::path::{
    prepend_directory_prefix, validate_directory_prefix,
};

use super::super::parser::parse_patch;
use super::super::scope::{apply_scope_to_patches, validate_scope};
use super::sample_apply_args;

#[test]
fn validate_directory_prefix_normalizes_trailing_slashes_and_rejects_unsafe_inputs() {
    assert_eq!(
        validate_directory_prefix(b"packages/api").unwrap(),
        b"packages/api"
    );
    assert_eq!(
        validate_directory_prefix(b"packages/api/").unwrap(),
        b"packages/api"
    );
    assert_eq!(
        validate_directory_prefix(b"packages/api///").unwrap(),
        b"packages/api"
    );

    assert_eq!(
        prepend_directory_prefix(b"packages/api/", b"src/lib.rs").unwrap(),
        b"packages/api/src/lib.rs"
    );

    for bad in [
        b"".as_slice(),
        b"/",
        b"///",
        b"/abs/path",
        b"../out",
        b"a/../out",
        b".",
        b"./sub",
        b"a//b",
        b"a\\b",
        b"a\0b",
        b"C:/dir",
        b"d:dir",
        b".git",
        b"sub/.git",
        b".ord",
        b"sub/.o\xe2\x80\x8crd",
        b"CON",
        b"sub/NUL",
        b"sub/aux.txt",
    ] {
        assert!(
            validate_directory_prefix(bad).is_err(),
            "expected directory prefix {:?} to be rejected",
            String::from_utf8_lossy(bad)
        );
    }

    assert!(prepend_directory_prefix(b"packages/api", b"../escape.rs").is_err());
    assert!(prepend_directory_prefix(b"../escape", b"src/lib.rs").is_err());
}

#[test]
fn validate_scope_rejects_empty_globs_and_unsafe_directory() {
    let mut empty_inc = sample_apply_args(false);
    empty_inc.include = vec![String::new()];
    let err = validate_scope(&empty_inc).unwrap_err().to_string();
    assert!(err.contains("--include"), "{err}");

    let mut empty_exc = sample_apply_args(false);
    empty_exc.exclude = vec!["src/**".to_owned(), String::new()];
    let err = validate_scope(&empty_exc).unwrap_err().to_string();
    assert!(err.contains("--exclude"), "{err}");

    let mut bad_dir = sample_apply_args(false);
    bad_dir.directory = Some("../escape".to_owned());
    assert!(validate_scope(&bad_dir).is_err());

    let mut ok_args = sample_apply_args(false);
    ok_args.directory = Some("packages/web/".to_owned());
    ok_args.include = vec!["packages/web/**".to_owned()];
    ok_args.exclude = vec!["**/*.md".to_owned()];
    let scope = validate_scope(&ok_args).unwrap();
    assert_eq!(scope.directory.as_deref(), Some(b"packages/web".as_slice()));
}

#[test]
fn include_exclude_precedence_and_directory_prefixing() {
    let patch = b"\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-a
+b
diff --git a/src/secret.rs b/src/secret.rs
--- a/src/secret.rs
+++ b/src/secret.rs
@@ -1 +1 @@
-x
+y
diff --git a/docs/readme.md b/docs/readme.md
--- a/docs/readme.md
+++ b/docs/readme.md
@@ -1 +1 @@
-old
+new
";
    let parsed = parse_patch(patch, 1, false).unwrap();

    let mut args = sample_apply_args(false);
    args.directory = Some("crates/app/".to_owned());
    args.include = vec!["crates/app/src/**".to_owned()];
    args.exclude = vec!["**/secret.rs".to_owned()];

    let mut scope = validate_scope(&args).unwrap();
    let filtered = apply_scope_to_patches(parsed, &mut scope).unwrap();

    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].path, b"crates/app/src/lib.rs");
    assert_eq!(
        scope.skipped_files,
        vec![
            b"crates/app/docs/readme.md".to_vec(),
            b"crates/app/src/secret.rs".to_vec(),
        ]
    );
}

#[test]
fn rename_and_copy_filtering_checks_both_old_and_new_paths() {
    let patch = b"\
diff --git a/old/a.rs b/new/a.rs
similarity index 100%
rename from old/a.rs
rename to new/a.rs
diff --git a/src/b.rs b/dst/b.rs
similarity index 100%
copy from src/b.rs
copy to dst/b.rs
";

    // Matching old_path with --include selects the rename.
    let parsed = parse_patch(patch, 1, false).unwrap();
    let mut args = sample_apply_args(false);
    args.include = vec!["old/**".to_owned()];
    let mut scope = validate_scope(&args).unwrap();
    let selected = apply_scope_to_patches(parsed, &mut scope).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].path, b"new/a.rs");
    assert_eq!(
        selected[0].old_path.as_deref(),
        Some(b"old/a.rs".as_slice())
    );
    assert_eq!(scope.skipped_files, vec![b"dst/b.rs".to_vec()]);

    // Matching new path with --include selects the copy.
    let parsed = parse_patch(patch, 1, false).unwrap();
    let mut args = sample_apply_args(false);
    args.include = vec!["dst/**".to_owned()];
    let mut scope = validate_scope(&args).unwrap();
    let selected = apply_scope_to_patches(parsed, &mut scope).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].path, b"dst/b.rs");
    assert_eq!(scope.skipped_files, vec![b"new/a.rs".to_vec()]);

    // Matching either old_path or new path with --exclude excludes it even when --include matches.
    let parsed = parse_patch(patch, 1, false).unwrap();
    let mut args = sample_apply_args(false);
    args.include = vec!["**".to_owned()];
    args.exclude = vec!["old/**".to_owned(), "dst/**".to_owned()];
    let mut scope = validate_scope(&args).unwrap();
    let selected = apply_scope_to_patches(parsed, &mut scope).unwrap();
    assert!(selected.is_empty());
    assert_eq!(
        scope.skipped_files,
        vec![b"dst/b.rs".to_vec(), b"new/a.rs".to_vec()]
    );
}

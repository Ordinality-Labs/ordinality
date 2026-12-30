//! Integration tests for cross-process on-disk Git template publication and
//! read-only permission enforcement.

use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::git::{
    colocated_repo, colocated_with_bare_origin, colocated_with_save_repo,
    DISABLE_TEMPLATE_CACHE_ENV,
};

fn cache_disabled() -> bool {
    std::env::var_os(DISABLE_TEMPLATE_CACHE_ENV).is_some_and(|raw| {
        let text = raw.to_string_lossy();
        let trimmed = text.trim();
        !trimmed.is_empty() && trimmed != "0"
    })
}

fn assert_published_template_permissions(key_dir: &Path) {
    let cache_entry_root = key_dir
        .parent()
        .expect("template key_dir must live inside published cache entry");
    let ready_marker = cache_entry_root.join(".ready");
    assert!(
        ready_marker.is_file(),
        "published template must contain .ready marker: {}",
        cache_entry_root.display()
    );

    if let (Some(cache_root), Some(entry_name)) =
        (cache_entry_root.parent(), cache_entry_root.file_name())
    {
        let entry_name = entry_name.to_string_lossy();
        let lock_file = cache_root.join(format!("{entry_name}.lock"));
        assert!(
            !lock_file.exists(),
            "lockfile must be cleaned up after publication: {}",
            lock_file.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let root_mode = fs::metadata(cache_entry_root).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            root_mode,
            0o555,
            "published template root must be read-only (0o555): {}",
            cache_entry_root.display()
        );

        let work_dir = cache_entry_root.join("work");
        let work_mode = fs::metadata(&work_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            work_mode,
            0o555,
            "published template work dir must be read-only (0o555): {}",
            work_dir.display()
        );

        let ready_mode = fs::metadata(&ready_marker).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            ready_mode & 0o222,
            0,
            "published template .ready marker must be read-only"
        );

        let key_dir_mode = fs::metadata(key_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            key_dir_mode, 0o500,
            "published template device-keys dir must be 0o500"
        );

        let mut saw_key_file = false;
        for entry in fs::read_dir(key_dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                saw_key_file = true;
                let file_mode = fs::metadata(entry.path()).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    file_mode,
                    0o400,
                    "published template device key file must be 0o400: {}",
                    entry.path().display()
                );
            }
        }
        assert!(
            saw_key_file,
            "published template must contain at least one pre-created device key"
        );
    }
}

#[test]
fn published_colocated_template_is_readonly_and_reused_across_instantiations() {
    let first = colocated_repo("disk-cache-pub-colocated-1");
    let second = colocated_repo("disk-cache-pub-colocated-2");

    assert_ne!(
        first.work(),
        second.work(),
        "each instantiation must receive an isolated worktree"
    );
    assert_eq!(
        first.key_dir(),
        second.key_dir(),
        "repeated instantiations must reuse the same template key_dir"
    );

    // Instantiated worktree must remain writable even though the published template is read-only.
    fs::write(first.work().join("probe.txt"), b"writable\n").unwrap();

    if !cache_disabled() {
        assert_published_template_permissions(&first.key_dir());
    }
}

#[test]
fn published_saved_and_bare_origin_templates_enforce_permissions_and_writable_instances() {
    let saved = colocated_with_save_repo("disk-cache-pub-saved");
    let note_path = saved.work().join("note.txt");
    assert_eq!(fs::read_to_string(&note_path).unwrap(), "first\n");
    fs::write(&note_path, "updated\n").unwrap();

    let (origin_ord, bare_dir) = colocated_with_bare_origin("disk-cache-pub-bare-origin");
    assert!(bare_dir.join("HEAD").is_file());
    fs::write(origin_ord.work().join("README.md"), "updated\n").unwrap();

    if !cache_disabled() {
        assert_published_template_permissions(&saved.key_dir());
        assert_published_template_permissions(&origin_ord.key_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let origin_cache_root = origin_ord.key_dir().parent().unwrap().to_path_buf();
            let cached_bare_mode = fs::metadata(origin_cache_root.join("origin.git"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                cached_bare_mode, 0o555,
                "published template origin.git dir must be read-only (0o555)"
            );
        }
    }
}

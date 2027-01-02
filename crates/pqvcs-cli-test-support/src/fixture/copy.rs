//! Directory-tree copy helpers with immutable-file hardlinking for test fixtures.

use std::fs;
use std::io;
use std::path::Path;

/// Copies a directory tree.
pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyParent {
    None,
    Ord,
    Git,
}

/// Copies a directory tree, hardlinking immutable files inside `.ord/objects`,
/// `.git/objects`, `.ord/signers`, `.ord/device-keys`, and `.ord/.git` (falling
/// back to `fs::copy` if hardlinking fails, e.g. across filesystems or
/// link-count limits) while copying all mutable files normally.
pub fn copy_dir_linking_objects(from: &Path, to: &Path) {
    copy_dir_linking_objects_with_writability(from, to, false);
}

/// Like [`copy_dir_linking_objects`], but also normalizes copied non-linked
/// files to be writable. Used when instantiating read-only disk-cached
/// templates.
pub(crate) fn copy_dir_linking_objects_writable(from: &Path, to: &Path) {
    copy_dir_linking_objects_with_writability(from, to, true);
}

fn copy_dir_linking_objects_with_writability(from: &Path, to: &Path, ensure_writable: bool) {
    let from_name = from.file_name();
    let parent_name = from.parent().and_then(Path::file_name);
    let link_files = match (parent_name, from_name) {
        (Some(parent), Some(name))
            if parent == ".ord"
                && (name == "objects"
                    || name == "signers"
                    || name == "device-keys"
                    || name == ".git") =>
        {
            true
        }
        (Some(parent), Some(name)) if parent == ".git" && name == "objects" => true,
        _ => false,
    };
    let parent = if link_files {
        CopyParent::None
    } else if from_name.is_some_and(|name| name == ".ord") {
        CopyParent::Ord
    } else if from_name.is_some_and(|name| name == ".git") {
        CopyParent::Git
    } else {
        CopyParent::None
    };
    fs::create_dir_all(to).unwrap();
    copy_dir_linking_objects_inner(from, to, parent, link_files, ensure_writable);
}

fn create_child_dir(path: &Path) {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => panic!("create directory {}: {err}", path.display()),
    }
}

fn copy_dir_linking_objects_inner(
    from: &Path,
    to: &Path,
    parent: CopyParent,
    link_files: bool,
    ensure_writable: bool,
) {
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let src = entry.path();
        let target = to.join(&name);
        if entry.file_type().unwrap().is_dir() {
            let (next_parent, next_link) = if link_files {
                (CopyParent::None, true)
            } else {
                match parent {
                    CopyParent::Ord
                        if name == "objects"
                            || name == "signers"
                            || name == "device-keys"
                            || name == ".git" =>
                    {
                        (CopyParent::None, true)
                    }
                    CopyParent::Git if name == "objects" => (CopyParent::None, true),
                    CopyParent::None if name == ".ord" => (CopyParent::Ord, false),
                    CopyParent::None if name == ".git" => (CopyParent::Git, false),
                    _ => (CopyParent::None, false),
                }
            };
            create_child_dir(&target);
            copy_dir_linking_objects_inner(&src, &target, next_parent, next_link, ensure_writable);
        } else if link_files {
            if fs::hard_link(&src, &target).is_err() {
                copy_writable_file(&src, &target);
            }
        } else if ensure_writable {
            copy_writable_file(&src, &target);
        } else {
            fs::copy(&src, &target).unwrap();
        }
    }
}

/// Copies `src` into a newly created writable file at `dst` without calling
/// `fs::copy` (avoiding per-file `fchmod` on Unix and avoiding copying
/// `FILE_ATTRIBUTE_READONLY` followed by `make_writable` on Windows).
/// Preserves executable bits on Unix only when `src` is executable.
fn copy_writable_file(src: &Path, dst: &Path) {
    let mut reader = fs::File::open(src).unwrap();
    let mut writer = fs::File::create(dst).unwrap();
    io::copy(&mut reader, &mut writer).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = reader.metadata().unwrap().permissions().mode();
        if mode & 0o111 != 0 {
            writer
                .set_permissions(fs::Permissions::from_mode((mode | 0o200) & 0o777))
                .unwrap();
        }
    }
}

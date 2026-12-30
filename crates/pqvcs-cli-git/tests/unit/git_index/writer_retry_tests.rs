use std::cell::Cell;
use std::collections::BTreeSet;
use std::io;
use std::rc::Rc;

use super::{fs, read_marked, write_last_index_state, write_marked, GitId, ObjectFormat};
use pqvcs_cli_git::git::atomic_write::TestRenameHookGuard;
use pqvcs_cli_git::git::binary::test_support::TestDir;

#[test]
#[allow(clippy::disallowed_methods)]
fn write_last_index_state_and_write_marked_retry_busy_errors_and_clean_up_temps() {
    let dir = TestDir::new("index-writers-busy");
    let last_state_path = dir.path().join("last-index-state");
    let marked_path = dir.path().join("skip-worktree");
    let tree = GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap();
    let marked: BTreeSet<Vec<u8>> = [b"a.txt".to_vec(), b"b.txt".to_vec()].into_iter().collect();

    // Transient busy errors succeed for both writers.
    let attempts = Rc::new(Cell::new(0usize));
    let attempts_hook = Rc::clone(&attempts);
    let guard = TestRenameHookGuard::install(move |from, to| {
        let n = attempts_hook.get() + 1;
        attempts_hook.set(n);
        if n <= 2 {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            fs::rename(from, to)
        }
    });
    write_last_index_state(&last_state_path, b"idx-bytes", &tree).unwrap();
    drop(guard);
    assert_eq!(attempts.get(), 3);
    assert!(last_state_path.is_file());

    attempts.set(0);
    let attempts_hook = Rc::clone(&attempts);
    let guard = TestRenameHookGuard::install(move |from, to| {
        let n = attempts_hook.get() + 1;
        attempts_hook.set(n);
        if n <= 2 {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            fs::rename(from, to)
        }
    });
    write_marked(&marked_path, &marked).unwrap();
    drop(guard);
    assert_eq!(attempts.get(), 3);
    assert_eq!(read_marked(&marked_path).unwrap(), marked);

    // Persistent busy errors fail cleanly and leave no temp files behind.
    let guard =
        TestRenameHookGuard::install(|_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)));
    assert!(write_last_index_state(&last_state_path, b"new-idx", &tree).is_err());
    assert!(write_marked(&marked_path, &BTreeSet::new()).is_err());
    drop(guard);
    assert_eq!(read_marked(&marked_path).unwrap(), marked);
    let leftover: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
}

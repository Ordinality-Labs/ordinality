use std::cell::Cell;
use std::io;
use std::rc::Rc;

use super::{
    empty_marker, fs, marker_path, store, write_marker, GitSyncRecord, HeadState, ObjectFormat,
    Scratch,
};
use pqvcs_cli_git::git::atomic_write::TestRenameHookGuard;

#[test]
#[allow(clippy::disallowed_methods)]
fn write_marker_retries_transient_busy_errors_and_cleans_up_temp_on_failure() {
    let scratch = Scratch::new();
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let sync_id = store(&scratch.fixture.repo, &sync).unwrap();
    let marker = empty_marker(sync_id);
    let path = marker_path(&scratch.fixture.repo);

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
    write_marker(&scratch.fixture.repo, &marker).unwrap();
    drop(guard);
    assert_eq!(attempts.get(), 3);
    let initial = fs::read(&path).unwrap();

    let guard =
        TestRenameHookGuard::install(|_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)));
    assert!(write_marker(&scratch.fixture.repo, &marker).is_err());
    drop(guard);
    assert_eq!(fs::read(&path).unwrap(), initial);
    let leftover: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
}

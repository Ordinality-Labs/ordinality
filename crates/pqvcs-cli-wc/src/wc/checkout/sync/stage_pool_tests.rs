use std::collections::{BTreeMap, HashMap};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::history::EntryKind;

use super::stage_pool::{run_scoped_stage, stage_worker_count, STAGE_WORKERS_MAX};
use super::{syncfs_hook, SYNC_INLINE_THRESHOLD};
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::checkout::{checkout, checkout_with_state};
use crate::wc::materialize::{materialize_tree_diff, materialize_tree_full};
use crate::wc::portable::NameFolding;
use crate::wc::state::{Entry, WcState};
use crate::wc::test_support::{
    assert_no_temp_files, blob, current_tree, file, read, record_restore, root, setup,
    snap_changed as snap,
};

fn exec_entry(f: &pqvcs_cli_core::ops::test_support::Fixture, data: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::Executable,
        target: blob(f, data),
    }
}

fn symlink_entry(f: &pqvcs_cli_core::ops::test_support::Fixture, target: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::Symlink,
        target: blob(f, target),
    }
}

fn multi_chunk_entry(f: &pqvcs_cli_core::ops::test_support::Fixture, len: usize) -> Entry {
    let mut data = vec![0u8; len];
    for (i, byte) in data.iter_mut().enumerate() {
        *byte = u8::try_from((i.wrapping_mul(31).wrapping_add(7)) % 251).unwrap_or(0);
    }
    let id = store_file(
        f.repo.store(),
        f.repo.config().hash,
        &data,
        &ChunkerParams::default(),
    )
    .unwrap();
    Entry {
        kind: EntryKind::File,
        target: id,
    }
}

#[test]
fn run_scoped_stage_inline_runs_on_calling_thread_and_stops_on_first_error() {
    let caller = std::thread::current().id();
    let tasks: Vec<usize> = (0..SYNC_INLINE_THRESHOLD).collect();
    let visited = AtomicUsize::new(0);
    let results = run_scoped_stage(&tasks, |&idx| {
        assert_eq!(std::thread::current().id(), caller);
        visited.fetch_add(1, Ordering::Relaxed);
        if idx == 1 {
            Err(idx)
        } else {
            Ok(idx.saturating_mul(10))
        }
    });
    assert_eq!(visited.load(Ordering::Relaxed), 2);
    assert_eq!(results.len(), SYNC_INLINE_THRESHOLD);
    assert_eq!(results.first().copied(), Some(Some(Ok(0))));
    assert_eq!(results.get(1).copied(), Some(Some(Err(1))));
    assert_eq!(results.get(2).copied(), Some(None));
}

#[test]
fn run_scoped_stage_parallel_preserves_order_and_bounded_worker_count() {
    assert!(stage_worker_count(100) <= STAGE_WORKERS_MAX);
    assert!(stage_worker_count(100) >= 1);

    let count = 48usize;
    let tasks: Vec<usize> = (0..count).collect();
    let results = run_scoped_stage(&tasks, |&idx| -> Result<usize, usize> {
        Ok(idx.saturating_mul(3).saturating_add(1))
    });
    assert_eq!(results.len(), count);
    for (idx, res) in results.into_iter().enumerate() {
        assert_eq!(res, Some(Ok(idx.saturating_mul(3).saturating_add(1))));
    }
}

#[test]
fn run_scoped_stage_parallel_reports_lowest_index_error() {
    let count = 32usize;
    let tasks: Vec<usize> = (0..count).collect();
    // Make index 5 fail slightly later than index 12 so out-of-order worker
    // completion still preserves index 5 as the lowest-index error.
    let results = run_scoped_stage(&tasks, |&idx| -> Result<usize, usize> {
        if idx == 5 {
            std::thread::sleep(Duration::from_millis(15));
            return Err(5);
        }
        if idx == 12 {
            return Err(12);
        }
        Ok(idx)
    });
    let first_err = results.iter().enumerate().find_map(|(i, r)| match r {
        Some(Err(e)) => Some((i, *e)),
        _ => None,
    });
    assert_eq!(first_err, Some((5, 5)));
}

#[test]
fn parallel_checkout_stages_mixed_regular_exec_symlink_and_multichunk_on_syncfs_and_fallback() {
    for force_fallback in [false, true] {
        let mut f = setup();
        let mut map = current_flat(&f);

        // Build > LINUX_SYNCFS_WRITE_THRESHOLD files across multiple dirs,
        // mixing regular files, executables, symlinks, and a multi-chunk file.
        for dir_idx in 0..4usize {
            for file_idx in 0..10usize {
                let path = format!("pkg{dir_idx}/file_{file_idx}.txt");
                let content = format!("content-{dir_idx}-{file_idx}-v1");
                let entry = if file_idx % 4 == 0 {
                    exec_entry(&f, content.as_bytes())
                } else {
                    file(&f, content.as_bytes())
                };
                map = with(map, &path, Some(entry));
            }
        }
        map = with(map, "pkg0/link_a", Some(symlink_entry(&f, b"file_0.txt")));
        let big = multi_chunk_entry(&f, 128 * 1024);
        map = with(map, "pkg1/large.bin", Some(big));

        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        #[cfg(target_os = "linux")]
        if force_fallback {
            syncfs_hook::reset();
            syncfs_hook::fail_on_call_errno(0, rustix::io::Errno::NOSYS.raw_os_error());
        } else {
            syncfs_hook::reset();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = force_fallback;

        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        assert_no_temp_files(&root(&f));

        for dir_idx in 0..4usize {
            for file_idx in 0..10usize {
                let path = format!("pkg{dir_idx}/file_{file_idx}.txt");
                let expected = format!("content-{dir_idx}-{file_idx}-v1");
                assert_eq!(read(&f, &path).unwrap(), expected.as_bytes());
                #[cfg(unix)]
                {
                    let mode = fs::symlink_metadata(root(&f).join(&path))
                        .unwrap()
                        .permissions()
                        .mode();
                    let is_exec = (mode & 0o100) != 0;
                    assert_eq!(is_exec, file_idx % 4 == 0, "exec bit mismatch for {path}");
                }
            }
        }
        assert_eq!(read(&f, "pkg1/large.bin").unwrap().len(), 128 * 1024);
        #[cfg(unix)]
        {
            let target = fs::read_link(root(&f).join("pkg0/link_a")).unwrap();
            assert_eq!(target.to_str(), Some("file_0.txt"));
        }
    }
}

#[cfg(unix)]
#[test]
fn parallel_checkout_worker_error_reports_lowest_index_and_cleans_up_all_temps() {
    let mut f = setup();
    // Create directories beforehand so we can make one directory read-only
    // to force an EACCES failure during parallel temp-file creation.
    fs::create_dir_all(root(&f).join("d0")).unwrap();
    fs::create_dir_all(root(&f).join("d1_ro")).unwrap();
    fs::create_dir_all(root(&f).join("d2")).unwrap();

    let mut map = current_flat(&f);
    for i in 0..12usize {
        map = with(map, &format!("d0/a_{i:02}.txt"), Some(file(&f, b"ok-0")));
    }
    for i in 0..12usize {
        map = with(
            map,
            &format!("d1_ro/b_{i:02}.txt"),
            Some(file(&f, b"fail-1")),
        );
    }
    for i in 0..12usize {
        map = with(map, &format!("d2/c_{i:02}.txt"), Some(file(&f, b"ok-2")));
    }
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    // Skip when running as root where chmod 0o555 does not block openat.
    let ro_dir = root(&f).join("d1_ro");
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let probe = fs::File::create(ro_dir.join(".probe_write"));
    if probe.is_ok() {
        let _ = fs::remove_file(ro_dir.join(".probe_write"));
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let err = checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap_err();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let msg = err.to_string();
    assert!(
        msg.contains("d1_ro/b_00.txt"),
        "expected lowest-index failing path d1_ro/b_00.txt, got: {msg}"
    );
    assert_no_temp_files(&root(&f));
}

#[test]
fn parallel_materialize_full_and_diff_handles_regular_exec_symlink_and_multichunk() {
    let f = setup();
    let mut map_v1: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    for dir_idx in 0..4usize {
        for file_idx in 0..10usize {
            let path = format!("m{dir_idx}/f_{file_idx:02}.txt");
            let payload = format!("v1-{dir_idx}-{file_idx}");
            let entry = if file_idx % 3 == 0 {
                exec_entry(&f, payload.as_bytes())
            } else {
                file(&f, payload.as_bytes())
            };
            map_v1.insert(path.into_bytes(), entry);
        }
    }
    map_v1.insert(b"m0/sym".to_vec(), symlink_entry(&f, b"f_00.txt"));
    map_v1.insert(b"m1/big.bin".to_vec(), multi_chunk_entry(&f, 100 * 1024));
    let tree_v1 = tree_of(&f, &map_v1);

    let out_dir = root(&f).join("mat_out");
    fs::create_dir_all(&out_dir).unwrap();
    materialize_tree_full(f.repo.store(), &out_dir, &tree_v1, NameFolding::default()).unwrap();

    for dir_idx in 0..4usize {
        for file_idx in 0..10usize {
            let rel = format!("m{dir_idx}/f_{file_idx:02}.txt");
            let expected = format!("v1-{dir_idx}-{file_idx}");
            assert_eq!(fs::read(out_dir.join(&rel)).unwrap(), expected.as_bytes());
            #[cfg(unix)]
            {
                let mode = fs::symlink_metadata(out_dir.join(&rel))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!((mode & 0o100) != 0, file_idx % 3 == 0);
            }
        }
    }
    assert_eq!(
        fs::read(out_dir.join("m1/big.bin")).unwrap().len(),
        100 * 1024
    );

    // Now diff-materialize v2 overwriting half the files and adding new ones.
    let mut map_v2 = map_v1;
    for dir_idx in 0..4usize {
        for file_idx in 0..10usize {
            if file_idx % 2 == 0 {
                let path = format!("m{dir_idx}/f_{file_idx:02}.txt");
                map_v2.insert(
                    path.into_bytes(),
                    file(&f, format!("v2-{dir_idx}-{file_idx}").as_bytes()),
                );
            }
        }
        for extra in 10..15usize {
            let path = format!("m{dir_idx}/f_{extra:02}.txt");
            map_v2.insert(
                path.into_bytes(),
                file(&f, format!("v2-new-{dir_idx}-{extra}").as_bytes()),
            );
        }
    }
    let tree_v2 = tree_of(&f, &map_v2);
    materialize_tree_diff(
        f.repo.store(),
        &out_dir,
        &tree_v1,
        &tree_v2,
        NameFolding::default(),
    )
    .unwrap();

    for dir_idx in 0..4usize {
        for file_idx in 0..10usize {
            let rel = format!("m{dir_idx}/f_{file_idx:02}.txt");
            let expected = if file_idx % 2 == 0 {
                format!("v2-{dir_idx}-{file_idx}")
            } else {
                format!("v1-{dir_idx}-{file_idx}")
            };
            assert_eq!(fs::read(out_dir.join(&rel)).unwrap(), expected.as_bytes());
        }
        for extra in 10..15usize {
            let rel = format!("m{dir_idx}/f_{extra:02}.txt");
            assert_eq!(
                fs::read(out_dir.join(&rel)).unwrap(),
                format!("v2-new-{dir_idx}-{extra}").as_bytes()
            );
        }
    }
}

#[test]
#[ignore = "manual multi-thousand-file checkout & materialization benchmark"]
fn benchmark_parallel_staging_checkout_and_materialize() {
    let mut f = setup();
    let num_dirs = 20usize;
    let files_per_dir = 150usize; // 3,000 files
    let mut map: BTreeMap<Vec<u8>, Entry> = current_flat(&f);
    let mut payloads: HashMap<usize, Vec<u8>> = HashMap::new();
    for i in 0..20usize {
        payloads.insert(i, vec![b'a' + u8::try_from(i).unwrap_or(0); 8 * 1024]);
    }
    let mut blob_ids = Vec::new();
    for i in 0..20usize {
        blob_ids.push(blob(&f, payloads.get(&i).map_or(&[], Vec::as_slice)));
    }
    for d in 0..num_dirs {
        for n in 0..files_per_dir {
            let p = format!("dir_{d:02}/file_{n:03}.dat");
            let id = blob_ids
                .get((d.saturating_add(n)) % blob_ids.len())
                .unwrap()
                .clone();
            map.insert(
                p.into_bytes(),
                Entry {
                    kind: EntryKind::File,
                    target: id,
                },
            );
        }
    }
    let empty_tree = current_tree(&f);
    let big_tree = tree_of(&f, &map);

    // Measure full checkout (empty -> 3,000 files)
    let from = record_restore(&mut f, &big_tree);
    let wc_state = WcState::load(&f.repo).unwrap();
    let t0 = Instant::now();
    let _ = checkout_with_state(
        &f.repo,
        &mut f.idx,
        &f.device,
        &from,
        &big_tree,
        Some(wc_state),
        None,
    )
    .unwrap();
    let checkout_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Measure materialize_tree_full (3,000 files)
    let mat_dir = root(&f).join("_bench_mat_out");
    fs::create_dir_all(&mat_dir).unwrap();
    let t1 = Instant::now();
    materialize_tree_full(f.repo.store(), &mat_dir, &big_tree, NameFolding::default()).unwrap();
    let materialize_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // Keep unused helper quiet in ignore test.
    let _ = (empty_tree, snap(&mut f));
    eprintln!(
        "BENCH 3000-file (8 KiB each): checkout={checkout_ms:.2} ms, materialize_tree_full={materialize_ms:.2} ms"
    );
}

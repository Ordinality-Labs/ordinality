use super::*;

struct MetadataLogGuard;

impl MetadataLogGuard {
    fn start() -> Self {
        SYMLINK_METADATA_LOG.with(|log| {
            *log.borrow_mut() = Some(Vec::new());
        });
        Self
    }

    fn take(&self) -> Vec<std::path::PathBuf> {
        SYMLINK_METADATA_LOG.with(|log| log.borrow_mut().take().unwrap_or_default())
    }
}

impl Drop for MetadataLogGuard {
    fn drop(&mut self) {
        SYMLINK_METADATA_LOG.with(|log| {
            *log.borrow_mut() = None;
        });
    }
}

/// Sets `mtime` 10s in the past on all regular files under `dir` (skipping
/// `.ord` and `.git`) and waits 5ms so both `FAST_PATH_MARGIN_NS` (2s, used on
/// Windows and coarse-timestamp filesystems) and `FINGERPRINT_FAST_PATH_MARGIN_NS`
/// (1ms, used on Unix with sub-second `ctime`) are satisfied immediately.
fn backdate_tree(dir: &std::path::Path) {
    fn walk(dir: &std::path::Path, past: std::time::SystemTime) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            if name == ".ord" || name == ".git" {
                continue;
            }
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                walk(&path, past);
            } else if ft.is_file() {
                fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_modified(past)
                    .unwrap();
            }
        }
    }
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    walk(dir, past);
    std::thread::sleep(std::time::Duration::from_millis(5));
}

#[test]
fn parallel_scan_preserves_deterministic_warning_and_too_large_ordering() {
    fn populate(f: &mut pqvcs_cli_core::ops::test_support::Fixture) {
        // Set a small max_new_file_size so we also exercise deterministic `too_large` ordering.
        let mut cfg = f.repo.config().clone();
        cfg.max_new_file_size = 64;
        f.repo.write_config(cfg).unwrap();

        // Populate tracked entries in nested-repo directories first so NestedRepository warnings fire.
        for dir in ["d01", "d05", "d11"] {
            write(f, &format!("{dir}/tracked.txt"), b"tracked");
        }
        let _ = snap(f);

        // Now add nested `.git` dirs, hyphenated/dotted sibling names (which sort
        // before `/` in ASCII, verifying depth-first pre-order vs flat byte sort),
        // oversized files, and HFS alias bad names across many subdirectories.
        for i in 0..12 {
            let dir = format!("d{i:02}");
            write(f, &format!("{dir}/a.txt"), b"ok");
            write(f, &format!("{dir}/big.bin"), &[b'B'; 128]);
            write(f, &format!("{dir}-sib/big.bin"), &[b'S'; 128]);
            write(f, &format!("{dir}.dot/big.bin"), &[b'D'; 128]);
            if i % 3 == 0 {
                // U+200C zero-width non-joiner inside `.git` triggers HFS alias BadName.
                write(f, &format!("{dir}/.g\u{200c}it"), b"alias");
            }
        }
        for dir in ["d01", "d05", "d11"] {
            fs::create_dir_all(root(f).join(dir).join(".git")).unwrap();
        }
    }

    // Run parallel scan on fixture A.
    let mut f_par = setup();
    populate(&mut f_par);
    let report_par = snap(&mut f_par);

    // Run forced single-threaded scan (via SYMLINK_METADATA_LOG fallback) on fixture B.
    let mut f_seq = setup();
    populate(&mut f_seq);
    let guard = MetadataLogGuard::start();
    let report_seq = snap(&mut f_seq);
    drop(guard);

    assert!(
        !report_par.warnings.is_empty(),
        "expected warnings to be emitted"
    );
    assert!(
        !report_par.too_large.is_empty(),
        "expected too_large entries to be recorded"
    );
    assert_eq!(
        report_par.warnings, report_seq.warnings,
        "parallel scan warnings must match single-threaded depth-first pre-order exactly"
    );
    assert_eq!(
        report_par.too_large, report_seq.too_large,
        "parallel scan too_large entries must match single-threaded order exactly"
    );
    assert_eq!(tree(&f_par), tree(&f_seq));
}

#[test]
fn parallel_scan_and_verify_isolate_nested_gitignore_scopes_across_threads() {
    let mut f = setup();
    write(&f, ".gitignore", b"*.bak\n");
    for i in 0..12 {
        let dir = format!("pkg_{i:02}");
        if i % 2 == 0 {
            write(&f, &format!("{dir}/.gitignore"), b"*.tmp\n!keep.tmp\n");
            write(&f, &format!("{dir}/sub/.gitignore"), b"*.sub\n");
        } else {
            write(&f, &format!("{dir}/.gitignore"), b"*.log\n!keep.log\n");
            write(&f, &format!("{dir}/sub/.gitignore"), b"!override.log\n");
        }
        write(&f, &format!("{dir}/drop.bak"), b"root-ignored");
        write(&f, &format!("{dir}/a.tmp"), b"tmp");
        write(&f, &format!("{dir}/keep.tmp"), b"keep-tmp");
        write(&f, &format!("{dir}/a.log"), b"log");
        write(&f, &format!("{dir}/keep.log"), b"keep-log");
        write(&f, &format!("{dir}/sub/x.sub"), b"sub");
        write(&f, &format!("{dir}/sub/override.log"), b"override");
        write(&f, &format!("{dir}/src.rs"), b"fn main() {}");
    }

    backdate_tree(&root(&f));
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    let t = tree(&f);
    for i in 0..12 {
        let dir = format!("pkg_{i:02}");
        assert!(!t.contains_key(&format!("{dir}/drop.bak")));
        assert!(t.contains_key(&format!("{dir}/src.rs")));
        assert!(t.contains_key(&format!("{dir}/keep.tmp")));
        assert!(t.contains_key(&format!("{dir}/keep.log")));
        if i % 2 == 0 {
            assert!(!t.contains_key(&format!("{dir}/a.tmp")));
            assert!(t.contains_key(&format!("{dir}/a.log")));
            assert!(!t.contains_key(&format!("{dir}/sub/x.sub")));
            assert!(t.contains_key(&format!("{dir}/sub/override.log")));
        } else {
            assert!(t.contains_key(&format!("{dir}/a.tmp")));
            assert!(!t.contains_key(&format!("{dir}/a.log")));
            assert!(t.contains_key(&format!("{dir}/sub/x.sub")));
            assert!(t.contains_key(&format!("{dir}/sub/override.log")));
        }
    }

    // Parallel verify_wc_matches_state must honor the exact same nested .gitignore scopes.
    let saved = state(&f);
    let rec = saved.records.get(&b"pkg_00/src.rs"[..]).unwrap();
    assert!(
        saved.is_fresh(rec, rec.size, rec.mtime_ns, None),
        "record must satisfy non-fingerprint FAST_PATH_MARGIN_NS (Windows path)"
    );
    assert!(verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // Adding an ignored file in a nested subdir still verifies as clean.
    write(&f, "pkg_00/extra.tmp", b"ignored");
    write(&f, "pkg_01/extra.log", b"ignored");
    assert!(verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // Adding an unignored file in a nested subdir triggers early-exit false.
    write(&f, "pkg_07/new.rs", b"untracked");
    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());
}

#[cfg(unix)]
#[test]
fn verify_wc_matches_state_skips_symlink_metadata_on_ignored_and_dir_entries() {
    let mut f = setup();
    write(&f, ".gitignore", b"*.ign\nignored_dir/\n");
    write(&f, "tracked.txt", b"hello");
    write(&f, "sub/nested/deep.txt", b"deep");
    write(&f, "skip1.ign", b"ignored-1");
    write(&f, "sub/skip2.ign", b"ignored-2");
    write(&f, "ignored_dir/inside.txt", b"ignored-dir-file");

    let meta = fs::symlink_metadata(root(&f).join("tracked.txt")).unwrap();
    if crate::wc::state::mtime_ns(&meta).is_multiple_of(1_000_000_000) {
        return;
    }

    std::thread::sleep(std::time::Duration::from_millis(5));
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let saved = state(&f);

    let guard = MetadataLogGuard::start();
    let matched = verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap();
    let stat_paths = guard.take();
    assert!(matched, "expected clean working copy to verify");

    for forbidden in [
        root(&f).join("skip1.ign"),
        root(&f).join("sub/skip2.ign"),
        root(&f).join("ignored_dir"),
        root(&f).join("ignored_dir/inside.txt"),
        root(&f).join("sub"),
        root(&f).join("sub/nested"),
    ] {
        assert!(
            !stat_paths.contains(&forbidden),
            "verify_wc_matches_state must not call symlink_metadata on {}, got {stat_paths:?}",
            forbidden.display()
        );
    }
}

#[test]
fn parallel_scan_and_verify_handle_large_flat_directory_and_dirty_edits() {
    let mut f = setup();
    for i in 0..300 {
        write(
            &f,
            &format!("file_{i:04}.txt"),
            format!("v1-{i}").as_bytes(),
        );
    }

    backdate_tree(&root(&f));
    reset_file_open_count();
    let r1 = snap(&mut f);
    assert!(r1.warnings.is_empty(), "{:?}", r1.warnings);
    assert!(r1.op.is_some());
    assert_eq!(
        file_open_count(),
        300,
        "FILE_OPEN_COUNT accounting must stay accurate on the main thread"
    );

    let saved = state(&f);
    let rec = saved.records.get(&b"file_0000.txt"[..]).unwrap();
    assert!(
        saved.is_fresh(rec, rec.size, rec.mtime_ns, None),
        "record must satisfy non-fingerprint FAST_PATH_MARGIN_NS (Windows path)"
    );
    reset_file_open_count();
    let r2 = snap(&mut f);
    assert!(r2.op.is_none());
    assert_eq!(file_open_count(), 0);
    assert!(verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    // Modify 2 files, delete 1, add 1.
    std::thread::sleep(std::time::Duration::from_millis(5));
    write(&f, "file_0010.txt", b"v2-modified-10");
    write(&f, "file_0250.txt", b"v2-modified-250");
    fs::remove_file(root(&f).join("file_0100.txt")).unwrap();
    write(&f, "file_0300.txt", b"v1-new-300");

    assert!(!verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

    reset_file_open_count();
    let r3 = snap(&mut f);
    assert!(r3.op.is_some());
    assert_eq!(file_open_count(), 3);
    let t = tree(&f);
    assert_eq!(t.len(), 300);
    assert_eq!(t["file_0010.txt"], file("v2-modified-10"));
    assert_eq!(t["file_0250.txt"], file("v2-modified-250"));
    assert!(!t.contains_key("file_0100.txt"));
    assert_eq!(t["file_0300.txt"], file("v1-new-300"));
}

#[test]
#[ignore = "benchmark harness; run with --release -- --ignored --nocapture"]
fn parallel_wc_scan_and_verify_latency_benchmark() {
    use std::time::Instant;

    fn median_ms(mut samples: Vec<f64>) -> f64 {
        samples.sort_by(|a, b| a.total_cmp(b));
        samples[samples.len() / 2]
    }

    fn bench_case(label: &str, populate: impl FnOnce(&pqvcs_cli_core::ops::test_support::Fixture)) {
        let mut f = setup();
        populate(&f);
        backdate_tree(&root(&f));
        let r = snap(&mut f);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let saved = state(&f);

        // Warm up.
        let _ = scan_revision_with_rules(
            &f.repo,
            &f.idx,
            &[],
            &[],
            GitWcRules::default(),
            Some(saved.clone()),
        )
        .unwrap();
        assert!(verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap());

        let mut scan_par_ms = Vec::new();
        let mut scan_seq_ms = Vec::new();
        let mut verify_par_ms = Vec::new();
        let mut verify_seq_ms = Vec::new();

        for _ in 0..7 {
            let t0 = Instant::now();
            let s = scan_revision_with_rules(
                &f.repo,
                &f.idx,
                &[],
                &[],
                GitWcRules::default(),
                Some(saved.clone()),
            )
            .unwrap();
            scan_par_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert!(s.changed.is_none());

            let t0 = Instant::now();
            let ok = verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap();
            verify_par_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert!(ok);

            // Compare against single-threaded fallback (with metadata log active).
            let guard = MetadataLogGuard::start();
            let t0 = Instant::now();
            let s = scan_revision_with_rules(
                &f.repo,
                &f.idx,
                &[],
                &[],
                GitWcRules::default(),
                Some(saved.clone()),
            )
            .unwrap();
            scan_seq_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert!(s.changed.is_none());
            drop(guard);

            let guard = MetadataLogGuard::start();
            let t0 = Instant::now();
            let ok = verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap();
            verify_seq_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert!(ok);
            drop(guard);
        }

        eprintln!(
            "{label}: scan par={:.2}ms seq={:.2}ms | verify par={:.2}ms seq={:.2}ms",
            median_ms(scan_par_ms),
            median_ms(scan_seq_ms),
            median_ms(verify_par_ms),
            median_ms(verify_seq_ms),
        );
    }

    bench_case("2000_clean_files_20x100", |f| {
        for d in 0..20 {
            for i in 0..100 {
                write(f, &format!("d{d:02}/f{i:03}.txt"), b"hello world\n");
            }
        }
    });

    bench_case("5000_clean_files_50x100", |f| {
        for d in 0..50 {
            for i in 0..100 {
                write(f, &format!("d{d:02}/f{i:03}.txt"), b"hello world\n");
            }
        }
    });

    bench_case("780_nested_dirs_3x5x52", |f| {
        for a in 0..3 {
            for b in 0..5 {
                for c in 0..52 {
                    write(f, &format!("a{a}/b{b}/c{c:02}/leaf.txt"), b"leaf\n");
                }
            }
        }
    });
}

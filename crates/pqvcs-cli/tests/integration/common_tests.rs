//! Unit tests for the shared `tests/common` helpers.
//!
//! Kept in `cli_core_integration` so they run once in default workspace runs rather
//! than being duplicated across `backend_integration` and `fault_integration`.

mod test_dir_tests {
    use std::ffi::OsStr;
    use std::num::NonZeroUsize;
    #[cfg(target_os = "linux")]
    use std::path::Path;

    use pqvcs_cli_test_support::{
        disk_tmp_disabled, disk_tmp_requested, shard_indices, shard_indices_with_offset,
        shard_offset, shard_range, shard_range_with_offset, shared_keys, workers_from, OrdHarness,
        TestDir, SHARDED_PROPERTY_SCHEDULE,
    };

    #[test]
    fn workers_from_defaults_to_one_under_nextest_and_respects_overrides() {
        let four = NonZeroUsize::new(4);
        let sixteen = NonZeroUsize::new(16);

        // Under NEXTEST with no valid ORD_TEST_WORKERS override, use 1 worker.
        assert_eq!(workers_from(None, Some(OsStr::new("1")), four), 1);
        assert_eq!(workers_from(None, Some(OsStr::new("1")), sixteen), 1);
        assert_eq!(workers_from(None, Some(OsStr::new("1")), None), 1);
        assert_eq!(
            workers_from(Some(OsStr::new("")), Some(OsStr::new("1")), four),
            1
        );
        assert_eq!(
            workers_from(Some(OsStr::new("0")), Some(OsStr::new("1")), four),
            1
        );
        assert_eq!(
            workers_from(Some(OsStr::new("invalid")), Some(OsStr::new("1")), four),
            1
        );

        // ORD_TEST_WORKERS overrides both nextest and non-nextest defaults,
        // including bounded fault-lane budgets (e.g. 2 under ci-fault or 4
        // for local single-shard debugging) regardless of CPU count.
        assert_eq!(
            workers_from(Some(OsStr::new("1")), Some(OsStr::new("1")), four),
            1
        );
        assert_eq!(
            workers_from(Some(OsStr::new("2")), Some(OsStr::new("1")), four),
            2
        );
        assert_eq!(
            workers_from(
                Some(OsStr::new("2")),
                Some(OsStr::new("1")),
                NonZeroUsize::new(1)
            ),
            2
        );
        assert_eq!(
            workers_from(Some(OsStr::new("2")), Some(OsStr::new("1")), sixteen),
            2
        );
        assert_eq!(
            workers_from(Some(OsStr::new("2")), Some(OsStr::new("1")), None),
            2
        );
        assert_eq!(
            workers_from(Some(OsStr::new("3")), Some(OsStr::new("1")), four),
            3
        );
        assert_eq!(
            workers_from(Some(OsStr::new("4")), Some(OsStr::new("1")), four),
            4
        );
        assert_eq!(
            workers_from(Some(OsStr::new(" 6 ")), Some(OsStr::new("1")), four),
            6
        );
        assert_eq!(workers_from(Some(OsStr::new("4")), None, four), 4);
        assert_eq!(workers_from(Some(OsStr::new("12")), None, four), 12);

        // Outside nextest (unset or empty NEXTEST), default to 1 worker when
        // ORD_TEST_WORKERS is unset or invalid so `cargo test` avoids inner
        // thread oversubscription.
        assert_eq!(workers_from(None, None, four), 1);
        assert_eq!(workers_from(None, Some(OsStr::new("")), four), 1);
        assert_eq!(workers_from(None, None, sixteen), 1);
        assert_eq!(workers_from(None, None, NonZeroUsize::new(1)), 1);
        assert_eq!(workers_from(None, None, None), 1);
        assert_eq!(workers_from(Some(OsStr::new("")), None, four), 1);
        assert_eq!(workers_from(Some(OsStr::new("0")), None, four), 1);
        assert_eq!(workers_from(Some(OsStr::new("invalid")), None, four), 1);
    }

    #[test]
    fn disk_tmp_override_parses_truthy_and_falsy_values() {
        assert!(!disk_tmp_disabled(None));
        assert!(!disk_tmp_disabled(Some(OsStr::new(""))));
        assert!(!disk_tmp_disabled(Some(OsStr::new("0"))));
        assert!(!disk_tmp_disabled(Some(OsStr::new(" 0 "))));
        assert!(disk_tmp_disabled(Some(OsStr::new("1"))));
        assert!(disk_tmp_disabled(Some(OsStr::new("true"))));
    }

    #[test]
    fn test_dir_new_on_disk_uses_temp_dir_and_cleans_up_on_drop() {
        let dir = TestDir::new_on_disk("disk-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(std::env::temp_dir()));
        assert!(path.is_dir());
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn executable_fixture_dirs_use_executable_root_and_clean_up_on_drop() {
        let expected_root = pqvcs_cli::test_tmp::executable_root();
        if disk_tmp_requested() {
            assert_eq!(expected_root, std::env::temp_dir());
        }

        let dir = TestDir::new_executable("executable-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(&expected_root));
        assert!(path.is_dir());
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());

        let ord = OrdHarness::new_executable("ord-executable-check");
        let ord_path = ord.dir().to_path_buf();
        assert!(ord_path.starts_with(&expected_root));
        drop(ord);
        assert!(!ord_path.exists());

        let shared_ord = OrdHarness::shared_executable("ord-shared-executable-check");
        let shared_path = shared_ord.dir().to_path_buf();
        assert!(shared_path.starts_with(&expected_root));
        assert!(shared_ord.work().is_dir());
        assert!(!shared_path.join("device-keys").exists());
        assert!(!shared_path.join("sign-keys").exists());
        assert_eq!(shared_ord.key_dir(), shared_keys().key_dir());
        assert_eq!(shared_ord.sign_key_dir(), shared_keys().sign_key_dir());
        drop(shared_ord);
        assert!(!shared_path.exists());
    }

    #[test]
    fn ord_harness_sharing_keys_skips_unused_key_dirs() {
        let holder = OrdHarness::new("sharing-keys-holder");
        assert!(holder.dir().join("device-keys").is_dir());
        assert!(holder.dir().join("sign-keys").is_dir());
        assert!(holder.work().is_dir());

        let ord = OrdHarness::sharing_keys("sharing-keys-case", &holder);
        assert!(ord.work().is_dir());
        assert!(!ord.dir().join("device-keys").exists());
        assert!(!ord.dir().join("sign-keys").exists());
        assert_eq!(ord.key_dir(), holder.key_dir());
        assert_eq!(ord.sign_key_dir(), holder.sign_key_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_dir_new_uses_dev_shm_when_available_and_cleans_up_on_drop() {
        let dir = TestDir::new("shm-check");
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        if disk_tmp_requested() {
            assert!(path.starts_with(std::env::temp_dir()));
        } else if Path::new("/dev/shm").is_dir() {
            assert!(
                path.starts_with(Path::new("/dev/shm")) || path.starts_with(std::env::temp_dir())
            );
        }
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn git_test_dir_routes_executable_to_executable_root_and_default_to_temp_root() {
        use pqvcs_cli_test_support::lib_fixture::{shared_device_signer, GitTestDir};

        let expected_exe_root = pqvcs_cli::test_tmp::executable_root();
        if disk_tmp_requested() {
            assert_eq!(expected_exe_root, std::env::temp_dir());
        }

        let exe = GitTestDir::new_executable("git-exe-check");
        let exe_path = exe.path().to_path_buf();
        assert!(exe_path.starts_with(&expected_exe_root));
        assert!(exe_path.is_dir());
        drop(exe);
        assert!(!exe_path.exists());

        let default = GitTestDir::new("git-default-check");
        let default_path = default.path().to_path_buf();
        assert!(default_path.is_dir());
        #[cfg(target_os = "linux")]
        if disk_tmp_requested() {
            assert!(default_path.starts_with(std::env::temp_dir()));
        } else if Path::new("/dev/shm").is_dir() {
            assert!(
                default_path.starts_with(Path::new("/dev/shm"))
                    || default_path.starts_with(std::env::temp_dir())
            );
        }
        drop(default);
        assert!(!default_path.exists());

        assert!(std::ptr::eq(shared_device_signer(), shared_device_signer()));
    }

    #[test]
    fn shard_indices_partitions_range_without_drops_or_duplicates() {
        for shards in [4usize, 8] {
            for total in [0u32, 1, 3, 4, 8, 10, 100, 256] {
                let mut combined = Vec::new();
                for shard in 0..shards {
                    let indices = shard_indices(total, shard, shards);
                    combined.extend(indices);
                }
                combined.sort_unstable();
                let expected: Vec<u64> = (0..u64::from(total)).collect();
                assert_eq!(combined, expected, "shards={shards}, total={total}");
            }
        }
        for shard in 0..4 {
            assert_eq!(shard_indices(100, shard, 4).len(), 25);
            assert_eq!(shard_indices(4, shard, 4).len(), 1);
        }
        for shard in 0..4 {
            assert_eq!(shard_indices(100, shard, 8).len(), 13);
        }
        for shard in 4..8 {
            assert_eq!(shard_indices(100, shard, 8).len(), 12);
        }
        for shard in 0..8 {
            assert_eq!(shard_indices(256, shard, 8).len(), 32);
        }
        assert_eq!(shard_indices(1, 0, 4), vec![0]);
        assert!(shard_indices(1, 1, 4).is_empty());
        assert!(shard_indices(1, 2, 4).is_empty());
        assert!(shard_indices(1, 3, 4).is_empty());
    }

    #[test]
    fn shard_indices_with_offset_rotates_remainder_without_drops_or_duplicates() {
        for shards in [4usize, 8] {
            for offset in [0usize, 1, 2, 4, 7, 11] {
                for total in [0u32, 1, 3, 8, 10, 100] {
                    let mut combined = Vec::new();
                    for shard in 0..shards {
                        combined.extend(shard_indices_with_offset(total, shard, shards, offset));
                    }
                    combined.sort_unstable();
                    let expected: Vec<u64> = (0..u64::from(total)).collect();
                    assert_eq!(
                        combined, expected,
                        "shards={shards}, offset={offset}, total={total}"
                    );
                }
            }
        }
        // Offsets 0, 2, and 4 distribute the 13-case remainder of 100 across 8
        // shards so every shard receives at most two 13-case suites.
        for shard in 0..8 {
            let export = shard_indices_with_offset(100, shard, 8, 0).len();
            let index = shard_indices_with_offset(100, shard, 8, 2).len();
            let import = shard_indices_with_offset(100, shard, 8, 4).len();
            let heavy_count = [export, index, import]
                .into_iter()
                .filter(|&n| n == 13)
                .count();
            assert!(
                (1..=2).contains(&heavy_count),
                "shard {shard} got {heavy_count} 13-case suites ({export}, {index}, {import})"
            );
        }
    }

    #[test]
    fn shard_range_partitions_range_and_mixes_seed_modes_across_shards() {
        for shards in [4usize, 8] {
            for total in [0u32, 1, 3, 4, 8, 10, 100, 256] {
                let mut combined = Vec::new();
                let mut prev_end = 0u64;
                for shard in 0..shards {
                    let range = shard_range(total, shard, shards);
                    assert_eq!(
                        range.start, prev_end,
                        "non-contiguous shard {shard} for shards={shards}, total={total}"
                    );
                    prev_end = range.end;
                    combined.extend(range);
                }
                let expected: Vec<u64> = (0..u64::from(total)).collect();
                assert_eq!(combined, expected, "shards={shards}, total={total}");
            }
        }
        for shard in 0..4 {
            assert_eq!(shard_range(100, shard, 8).count(), 13);
        }
        for shard in 4..8 {
            assert_eq!(shard_range(100, shard, 8).count(), 12);
        }
        for shard in 0..8 {
            let range = shard_range(100, shard, 8);
            let mut seen_mod8 = [false; 8];
            let mut seen_mod2 = [false; 2];
            for seed in range {
                seen_mod8[(seed % 8) as usize] = true;
                seen_mod2[(seed % 2) as usize] = true;
            }
            assert!(
                seen_mod8.into_iter().all(|seen| seen),
                "shard {shard} missed a seed % 8 mutation mode"
            );
            assert!(
                seen_mod2.into_iter().all(|seen| seen),
                "shard {shard} missed a seed % 2 mode"
            );
        }
        assert_eq!(shard_range(1, 0, 4), 0..1);
        assert!(shard_range(1, 1, 4).is_empty());
        assert!(shard_range(1, 2, 4).is_empty());
        assert!(shard_range(1, 3, 4).is_empty());
    }

    #[test]
    fn shard_range_with_offset_rotates_remainder_and_preserves_contiguous_seed_modes() {
        for shards in [4usize, 8] {
            for offset in [0usize, 1, 2, 4, 5, 6, 7, 11] {
                for total in [0u32, 1, 3, 4, 8, 10, 100, 256] {
                    let mut combined = Vec::new();
                    let mut prev_end = 0u64;
                    for step in 0..shards {
                        let shard = (offset + step) % shards;
                        let range = shard_range_with_offset(total, shard, shards, offset);
                        assert_eq!(
                            range.start, prev_end,
                            "non-contiguous shard {shard} (step {step}) for shards={shards}, offset={offset}, total={total}"
                        );
                        prev_end = range.end;
                        combined.extend(range);
                    }
                    let expected: Vec<u64> = (0..u64::from(total)).collect();
                    assert_eq!(
                        combined, expected,
                        "shards={shards}, offset={offset}, total={total}"
                    );
                }
            }
        }
        // Verify remainder rotation and contiguous seed residues for 100 cases across 8 shards.
        for offset in [0usize, 2, 4, 6] {
            for shard in 0..8 {
                let range = shard_range_with_offset(100, shard, 8, offset);
                let rotated = (shard + 8 - (offset % 8)) % 8;
                let expected_len = if rotated < 4 { 13 } else { 12 };
                assert_eq!(
                    range.clone().count(),
                    expected_len,
                    "offset={offset}, shard={shard}"
                );
                let mut seen_mod8 = [false; 8];
                let mut seen_mod2 = [false; 2];
                for seed in range {
                    seen_mod8[(seed % 8) as usize] = true;
                    seen_mod2[(seed % 2) as usize] = true;
                }
                assert!(
                    seen_mod8.into_iter().all(|seen| seen),
                    "offset={offset}, shard={shard} missed a seed % 8 mutation mode"
                );
                assert!(
                    seen_mod2.into_iter().all(|seen| seen),
                    "offset={offset}, shard={shard} missed a seed % 2 mode"
                );
            }
        }
    }

    #[test]
    fn all_22_sharded_property_modules_distribute_remainders_evenly_without_drops_or_duplicates() {
        assert_eq!(SHARDED_PROPERTY_SCHEDULE.len(), 22);
        let mut seen_modules = std::collections::BTreeSet::new();
        let mut total_cases_per_shard = [0usize; 8];
        let mut windows_shard_cases_per_shard = [0usize; 8];
        let mut priority_100_cases_per_shard = [0usize; 8];

        for &(module, default_cases, offset, is_range) in SHARDED_PROPERTY_SCHEDULE {
            assert!(
                seen_modules.insert(module),
                "duplicate module in SHARDED_PROPERTY_SCHEDULE: {module}"
            );
            assert_eq!(shard_offset(module), offset, "module={module}");

            let mut combined = Vec::new();
            for shard in 0..8 {
                let count = if is_range {
                    let range = shard_range_with_offset(default_cases, shard, 8, offset);
                    let len = range.clone().count();
                    combined.extend(range);
                    len
                } else {
                    let indices = shard_indices_with_offset(default_cases, shard, 8, offset);
                    let len = indices.len();
                    combined.extend(indices);
                    len
                };
                total_cases_per_shard[shard] += count;
                if !matches!(module, "backend_prop_git_crash" | "prop_checkout_safety") {
                    windows_shard_cases_per_shard[shard] += count;
                }
                if matches!(
                    module,
                    "prop_git_export" | "prop_git_import" | "prop_git_no_panic" | "prop_git_smudge"
                ) {
                    priority_100_cases_per_shard[shard] += count;
                }
            }
            combined.sort_unstable();
            let expected: Vec<u64> = (0..u64::from(default_cases)).collect();
            assert_eq!(
                combined, expected,
                "module {module} dropped or duplicated cases"
            );
        }

        let total_min = *total_cases_per_shard.iter().min().unwrap();
        let total_max = *total_cases_per_shard.iter().max().unwrap();
        assert!(
            total_max - total_min <= 1,
            "all-22 shard case totals unbalanced: {total_cases_per_shard:?}"
        );

        let win_min = *windows_shard_cases_per_shard.iter().min().unwrap();
        let win_max = *windows_shard_cases_per_shard.iter().max().unwrap();
        assert!(
            win_max - win_min <= 1,
            "windows_shard case totals unbalanced: {windows_shard_cases_per_shard:?}"
        );

        let p100_min = *priority_100_cases_per_shard.iter().min().unwrap();
        let p100_max = *priority_100_cases_per_shard.iter().max().unwrap();
        assert_eq!(
            p100_min, p100_max,
            "priority-100 Git modules should give every shard identical case counts: {priority_100_cases_per_shard:?}"
        );
    }
}

mod helper_tests {
    use std::panic::catch_unwind;
    use std::process::{ExitStatus, Output};

    use pqvcs_cli_test_support::{
        assert_checked_action, checked, checked_action, checked_args, join, panic_text, Rng,
    };

    fn fake_output(code: i32, stdout: &[u8], stderr: &[u8]) -> Output {
        #[cfg(unix)]
        let status = {
            use std::os::unix::process::ExitStatusExt;
            ExitStatus::from_raw(code << 8)
        };
        #[cfg(windows)]
        let status = {
            use std::os::windows::process::ExitStatusExt;
            ExitStatus::from_raw(code as u32)
        };
        Output {
            status,
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        }
    }

    #[test]
    fn join_handles_empty_and_non_empty_prefixes() {
        assert_eq!(join(b"", b"file.txt"), b"file.txt");
        assert_eq!(join(b"dir", b"file.txt"), b"dir/file.txt");
        assert_eq!(join(b"a/b", b"c.bin"), b"a/b/c.bin");
        assert_eq!(join(b"", b""), b"");
        assert_eq!(join(b"dir", b""), b"dir/");
    }

    #[test]
    fn rng_new_and_from_raw_seed_produce_deterministic_splitmix64_vectors() {
        // Unmixed seed 0 matches standard SplitMix64(0).
        let mut raw = Rng::from_raw_seed(0);
        assert_eq!(raw.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(raw.next_u64(), 0x6e78_9e6a_a1b9_65f4);

        // Mixed seed 0 starts at 0xD1B5_4A32_D192_ED03 before the first step.
        let mut mixed = Rng::new(0);
        let mut equiv = Rng::from_raw_seed(0xD1B5_4A32_D192_ED03);
        assert_eq!(mixed.next_u64(), equiv.next_u64());
        assert_eq!(mixed.next_u64(), equiv.next_u64());

        // Mixed seed 7 matches the explicit mixing formula.
        let mut mixed7 = Rng::new(7);
        let mut equiv7 =
            Rng::from_raw_seed(7u64.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03);
        assert_eq!(mixed7.next_u64(), equiv7.next_u64());

        // Zero bounds return 0 without panicking or advancing unexpectedly.
        assert_eq!(raw.below(0), 0);
        assert_eq!(raw.below_u64(0), 0);

        // Derived helpers stay in range and are deterministic across copies.
        let mut copy = mixed7;
        for _ in 0..16 {
            assert_eq!(mixed7.range(3, 7), copy.range(3, 7));
            assert_eq!(mixed7.chance(1, 3), copy.chance(1, 3));
            assert_eq!(mixed7.byte(), copy.byte());
            assert_eq!(mixed7.pick(&["a", "b", "c"]), copy.pick(&["a", "b", "c"]));
        }
    }

    #[test]
    fn checked_helpers_return_stdout_on_success() {
        assert_eq!(
            checked(fake_output(0, b"hello", b""), "git", &["status"]),
            b"hello"
        );
        assert_eq!(
            checked(
                fake_output(0, b"owned", b""),
                "ord",
                &[String::from("save")]
            ),
            b"owned"
        );
        assert_eq!(
            checked_args(fake_output(0, b"args-ok", b""), &["status"]),
            b"args-ok"
        );
        assert_eq!(
            checked_action(fake_output(0, b"action-ok", b""), "git checkout"),
            b"action-ok"
        );
        assert_checked_action(&fake_output(0, b"ignored", b""), "git add");
    }

    #[test]
    fn checked_helpers_preserve_exact_panic_formats() {
        let failed = fake_output(1, b"out-bytes", b"err-bytes");
        let status_dbg = format!("{:?}", failed.status);

        let err = catch_unwind(|| {
            checked(
                fake_output(1, b"out-bytes", b"err-bytes"),
                "git",
                &["rev-parse"],
            );
        })
        .unwrap_err();
        assert_eq!(
            panic_text(&*err),
            format!("git [\"rev-parse\"]: {status_dbg}; stdout: out-bytes; stderr: err-bytes")
        );

        let err = catch_unwind(|| {
            checked_args(fake_output(1, b"out-bytes", b"err-bytes"), &["status"]);
        })
        .unwrap_err();
        assert_eq!(
            panic_text(&*err),
            format!("[\"status\"] failed: {status_dbg}\nstdout: out-bytes\nstderr: err-bytes")
        );

        let err = catch_unwind(|| {
            checked_action(fake_output(1, b"out-bytes", b"err-bytes"), "git worktree");
        })
        .unwrap_err();
        assert_eq!(
            panic_text(&*err),
            format!("git worktree: status {status_dbg}\nstdout: out-bytes\nstderr: err-bytes")
        );

        let err = catch_unwind(|| {
            assert_checked_action(&fake_output(1, b"out-bytes", b"err-bytes"), "git add");
        })
        .unwrap_err();
        assert_eq!(
            panic_text(&*err),
            format!("git add: status {status_dbg}, stderr err-bytes")
        );
    }
}

mod in_process_guardrail_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};

    const FORBIDDEN_PATTERNS: &[&str] = &["ord_command(", ".command(", ".command_in(", ".run("];

    /// Explicit allowlist of `cli_core_integration` module files permitted to
    /// spawn the `ord` binary as a subprocess, with a one-line reason for each.
    const SUBPROCESS_ALLOWLIST: &[(&str, &str)] = &[
        (
            "cli_auto_pack_counter.rs",
            "`ord agent -- ...` child run for bulk save `preserve_loose` warrant verification",
        ),
        (
            "cli_daily_vcs.rs",
            "`ord agent -- ...` child runs (calls process::exit / inherits child stdio)",
        ),
        (
            "cli_diff.rs",
            "PTY (python3 pty) subprocess checks for TTY color and pager sanitization",
        ),
        (
            "cli_doctor_lock.rs",
            "cross-process OS flock contention test (`doctor --fix` against held lock)",
        ),
        (
            "cli_ergonomics.rs",
            "single end-to-end binary smoke test (`ord completions bash`)",
        ),
        (
            "cli_hooks.rs",
            "inherited hook stdout/stderr capture and `ord agent -- ...` child runs",
        ),
        (
            "cli_hosted.rs",
            "piped child process with kill timeout for FIFO/symlink non-hanging check",
        ),
        (
            "cli_json_early_errors.rs",
            "binary vs in-process parity checks for early `--json` error envelopes",
        ),
        (
            "cli_lock_timeout.rs",
            "cross-process OS flock contention test (`--lock-timeout`)",
        ),
        (
            "cli_preferences.rs",
            "`ord agent -- ...` child runs for policy, scope, and deny-path enforcement",
        ),
        (
            "cli_presentation.rs",
            "OS BrokenPipe (SIGPIPE) and pager subprocess handling",
        ),
        (
            "cli_workspace.rs",
            "concurrent `ord agent -- ...` child processes across separate workspaces",
        ),
    ];

    fn find_subprocess_hits(source: &str) -> Vec<(usize, &'static str)> {
        let mut hits = Vec::new();
        for (idx, line) in source.lines().enumerate() {
            let code = line.split("//").next().unwrap_or(line);
            for &pattern in FORBIDDEN_PATTERNS {
                if code.contains(pattern) {
                    hits.push((idx + 1, pattern));
                }
            }
        }
        hits
    }

    fn check_sources(
        sources: &BTreeMap<String, String>,
        allowlist: &[(&str, &str)],
    ) -> Result<(), String> {
        let allowed: BTreeSet<&str> = allowlist.iter().map(|(file, _)| *file).collect();
        let mut violations = Vec::new();
        let mut files_with_hits = BTreeSet::new();

        for (rel_path, content) in sources {
            let hits = find_subprocess_hits(content);
            if hits.is_empty() {
                continue;
            }
            files_with_hits.insert(rel_path.as_str());
            if !allowed.contains(rel_path.as_str()) {
                for (line, pattern) in hits {
                    violations.push(format!("{rel_path}:{line}: forbidden `{pattern}`"));
                }
            }
        }

        let mut stale = Vec::new();
        for &(file, _) in allowlist {
            if !files_with_hits.contains(file) {
                stale.push(file.to_owned());
            }
        }

        if violations.is_empty() && stale.is_empty() {
            return Ok(());
        }

        let mut msg = String::new();
        if !violations.is_empty() {
            msg.push_str("Unallowlisted subprocess helper calls in cli_core_integration:\n");
            for v in &violations {
                msg.push_str("  - ");
                msg.push_str(v);
                msg.push('\n');
            }
            msg.push_str(
                "Use `run_in_process` / `run_ord_in_process_in`, or add a justified entry to SUBPROCESS_ALLOWLIST.\n",
            );
        }
        if !stale.is_empty() {
            msg.push_str(
                "Stale SUBPROCESS_ALLOWLIST entries with no remaining subprocess calls:\n",
            );
            for s in &stale {
                msg.push_str("  - ");
                msg.push_str(s);
                msg.push('\n');
            }
        }
        Err(msg)
    }

    fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    fn discover_cli_core_sources(integration_dir: &Path) -> BTreeMap<String, String> {
        let entry = fs::read_to_string(integration_dir.join("cli_core_integration.rs"))
            .expect("read cli_core_integration.rs");
        let mut files = Vec::new();
        for line in entry.lines() {
            let trimmed = line.split("//").next().unwrap_or(line).trim();
            if let Some(rest) = trimmed.strip_prefix("mod ")
                && let Some(mod_name) = rest.strip_suffix(';')
            {
                let mod_name = mod_name.trim();
                if mod_name == "common_tests" {
                    continue;
                }
                let rs_file = integration_dir.join(format!("{mod_name}.rs"));
                if rs_file.is_file() {
                    files.push(rs_file);
                }
                let mod_dir = integration_dir.join(mod_name);
                if mod_dir.is_dir() {
                    collect_rs_files(&mod_dir, &mut files);
                }
            }
        }
        let mut sources = BTreeMap::new();
        for file in files {
            let rel = file
                .strip_prefix(integration_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let content = fs::read_to_string(&file)
                .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
            sources.insert(rel, content);
        }
        sources
    }

    #[test]
    fn cli_core_integration_subprocess_calls_are_explicitly_allowlisted() {
        let integration_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
        let sources = discover_cli_core_sources(&integration_dir);
        assert!(
            sources.len() >= 30,
            "expected at least 30 cli_core_integration module files, found {}",
            sources.len()
        );
        if let Err(err) = check_sources(&sources, SUBPROCESS_ALLOWLIST) {
            panic!("{err}");
        }
    }

    #[test]
    fn guardrail_rejects_unallowlisted_subprocess_calls() {
        let mut sources = BTreeMap::new();
        sources.insert(
            "cli_clean.rs".to_owned(),
            "// ord.run([\"status\"])\nlet out = ord.run_in_process([\"status\"]);\n".to_owned(),
        );
        sources.insert(
            "cli_bad_run.rs".to_owned(),
            "let out = ord.run([\"status\"]);\n".to_owned(),
        );
        sources.insert(
            "cli_bad_cmd.rs".to_owned(),
            "let mut cmd = ord_command(&ord, &[\"status\"]);\n".to_owned(),
        );
        sources.insert(
            "cli_allowed.rs".to_owned(),
            "let mut cmd = ord.command_in(dir, [\"status\"]);\n".to_owned(),
        );

        let err = check_sources(&sources, &[("cli_allowed.rs", "justified process test")])
            .expect_err("expected unallowlisted subprocess calls to fail guardrail");
        assert!(err.contains("cli_bad_run.rs:1: forbidden `.run(`"), "{err}");
        assert!(
            err.contains("cli_bad_cmd.rs:1: forbidden `ord_command(`"),
            "{err}"
        );
        assert!(!err.contains("cli_clean.rs"), "{err}");
        assert!(!err.contains("cli_allowed.rs"), "{err}");
    }
}

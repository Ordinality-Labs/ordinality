//! Unit tests for the shared `tests/common` helpers.
//!
//! Kept in `cli_integration` so they run once in default workspace runs rather
//! than being duplicated across `backend_integration` and `fault_integration`.

mod test_dir_tests {
    use std::ffi::OsStr;
    #[cfg(target_os = "linux")]
    use std::path::Path;

    #[cfg(target_os = "linux")]
    use crate::common::disk_tmp_requested;
    use crate::common::{
        disk_tmp_disabled, shard_indices, shard_indices_with_offset, shard_range, Sor, TestDir,
    };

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
    fn executable_fixture_dirs_use_temp_dir_and_clean_up_on_drop() {
        let dir = TestDir::new_executable("executable-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(std::env::temp_dir()));
        assert!(path.is_dir());
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());

        let sor = Sor::new_executable("sor-executable-check");
        let sor_path = sor.dir().to_path_buf();
        assert!(sor_path.starts_with(std::env::temp_dir()));
        drop(sor);
        assert!(!sor_path.exists());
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
}

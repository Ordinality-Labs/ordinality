"""Stale `--expected-head` grace-window and high-water fallback tests for scripts/prune-gha-target-caches.py."""

from __future__ import annotations

from scripts import prune_gha_target_caches as _prune_gha_target_caches


class PruneGhaStaleHeadMixin:
    def test_stale_expected_head_prunes_old_superseded_and_protects_recent_and_newest(self) -> None:
        head_old = "a" * 40
        head_new = "b" * 40
        now_iso = "2026-12-31T12:00:00Z"
        mib = 1024 * 1024
        caches = [
            # Superseded -r<run_id>-1 cache strictly older than 10m grace window (11m old -> DELETE)
            self._cache_entry(9501, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-31-r52960000001-1", "2026-12-31T11:49:00Z", "2026-12-31T11:58:00Z", 550 * mib),
            # Superseded cache at exact 10m boundary -> PROTECTED by grace window
            self._cache_entry(9502, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-31-r52960000002-1", "2026-12-31T11:50:00Z", "2026-12-31T11:50:00Z", 560 * mib),
            # Superseded cache within 10m grace window (4m old) -> PROTECTED
            self._cache_entry(9503, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-31-r52960000003-1", "2026-12-31T11:56:00Z", "2026-12-31T11:56:00Z", 570 * mib),
            # Newest --keep 1 entry for this lane -> NEVER deleted
            self._cache_entry(9504, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-31-r52960000004-1", "2026-12-31T11:59:00Z", "2026-12-31T11:59:00Z", 580 * mib),
            # Single old entry (>5d) on another lane: would be age-expired on matching head,
            # but must NOT be deleted during stale-head superseded-only pruning.
            self._cache_entry(9505, "refs/heads/main", "rust-target-static-Linux-X64-tc1-lock1-2026-12-20", "2026-12-20T00:00:00Z", "2026-12-20T00:00:00Z", 500 * mib),
            # BuildKit cache (would be purged on matching head, must NOT be deleted on stale head)
            self._cache_entry(9506, "refs/heads/main", "buildkit-layer-1", "2026-12-30T00:00:00Z", "2026-12-30T00:00:00Z", 100 * mib),
            # Closed PR cache (must NOT be deleted or queried on stale head)
            self._cache_entry(9507, "refs/pull/777/merge", "mold-Linux-X64-3.0.0", "2026-12-20T00:00:00Z", "2026-12-20T00:00:00Z", 20 * mib),
            # Superseded entry with missing created_at/last_accessed_at -> fail-safe PROTECTED
            {"id": 9508, "ref": "refs/heads/main", "key": "rust-target-clippy-macOS-ARM64-tc1-lock1-old", "created_at": "", "last_accessed_at": "", "size_in_bytes": 100 * mib},
            self._cache_entry(9509, "refs/heads/main", "rust-target-clippy-macOS-ARM64-tc1-lock1-new", "2026-12-31T11:58:00Z", "2026-12-31T11:58:00Z", 100 * mib),
        ]

        # Dry-run reports only id=9501 and does not call DELETE or /pulls
        dry_cfg, dry_deleted = self.make_gh_stub(caches, pr_states={777: "closed"}, git_ref_response=(0, head_new + "\n", ""))
        dry_proc = self.run_script(
            dry_cfg, "--ref", "refs/heads/main", "--keep", "1",
            "--expected-head", head_old, "--buildkit-max-mib", "0",
            "--dry-run", "--now", now_iso,
        )
        self.assertEqual(dry_proc.returncode, 0, dry_proc.stdout + dry_proc.stderr)
        self.assertIn("restricting pruning to superseded caches", dry_proc.stdout)
        self.assertIn("protected 3 recent superseded cache(s)", dry_proc.stdout)
        self.assertIn("[dry-run] would delete id=9501", dry_proc.stdout)
        for protected_id in (9502, 9503, 9504, 9505, 9506, 9507, 9508, 9509):
            self.assertNotIn(f"id={protected_id}", dry_proc.stdout)
        self.assertEqual(dry_deleted.read_text(encoding="utf-8").strip(), "")
        dry_calls: list[list[str]] = dry_cfg["calls"]  # type: ignore[assignment]
        self.assertEqual([cmd for cmd in dry_calls if any("/pulls" in arg for arg in cmd)], [])

        # Live run deletes only id=9501
        live_cfg, live_deleted = self.make_gh_stub(caches, pr_states={777: "closed"}, git_ref_response=(0, head_new + "\n", ""))
        live_proc = self.run_script(
            live_cfg, "--ref", "refs/heads/main", "--keep", "1",
            "--expected-head", head_old, "--buildkit-max-mib", "0",
            "--now", now_iso,
        )
        self.assertEqual(live_proc.returncode, 0, live_proc.stdout + live_proc.stderr)
        self.assertEqual(live_deleted.read_text(encoding="utf-8").splitlines(), ["9501"])

    def test_stale_expected_head_high_water_fallback_prunes_recent_superseded_but_keeps_newest(self) -> None:
        head_old = "a" * 40
        head_new = "b" * 40
        now_iso = "2026-12-31T12:00:00Z"
        mib = 1024 * 1024
        # Total repo cache footprint = 9,000 MiB (> default 8,704 MiB high-water threshold)
        caches = [
            # Superseded recent entry (3m old, within 10m grace window) -> pruned due to high-water
            self._cache_entry(9601, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-31-r52960000010-1", "2026-12-31T11:57:00Z", "2026-12-31T11:57:00Z", 700 * mib),
            # Newest --keep 1 entry for Linux build -> NEVER deleted even above high-water
            self._cache_entry(9602, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-31-r52960000011-1", "2026-12-31T11:59:00Z", "2026-12-31T11:59:00Z", 700 * mib),
            # Superseded recent entry on static lane (1m old) -> pruned due to high-water
            self._cache_entry(9603, "refs/heads/main", "rust-target-static-Linux-X64-tc1-lock1-2026-12-31-r52960000010-1", "2026-12-31T11:59:00Z", "2026-12-31T11:59:00Z", 600 * mib),
            # Newest --keep 1 entry for Linux static -> NEVER deleted
            self._cache_entry(9604, "refs/heads/main", "rust-target-static-Linux-X64-tc1-lock1-2026-12-31-r52960000011-1", "2026-12-31T11:59:30Z", "2026-12-31T11:59:30Z", 600 * mib),
            # Unmanaged / other active caches pushing total footprint past 8,704 MiB
            self._cache_entry(9605, "refs/heads/main", "rust-toolchain-Linux-X64-1.100.1", "2026-12-01T00:00:00Z", "2026-12-31T11:00:00Z", 6400 * mib),
        ]

        hw_cfg, hw_deleted = self.make_gh_stub(caches, git_ref_response=(0, head_new + "\n", ""))
        hw_proc = self.run_script(
            hw_cfg, "--ref", "refs/heads/main", "--keep", "1",
            "--expected-head", head_old, "--now", now_iso,
        )
        self.assertEqual(hw_proc.returncode, 0, hw_proc.stdout + hw_proc.stderr)
        self.assertIn("high-water threshold exceeded", hw_proc.stdout)
        self.assertEqual(set(hw_deleted.read_text(encoding="utf-8").splitlines()), {"9601", "9603"})

        # Disabling high-water fallback (--stale-head-high-water-mib 0) restores grace-window protection
        no_hw_cfg, no_hw_deleted = self.make_gh_stub(caches, git_ref_response=(0, head_new + "\n", ""))
        no_hw_proc = self.run_script(
            no_hw_cfg, "--ref", "refs/heads/main", "--keep", "1",
            "--expected-head", head_old, "--stale-head-high-water-mib", "0", "--now", now_iso,
        )
        self.assertEqual(no_hw_proc.returncode, 0, no_hw_proc.stdout + no_hw_proc.stderr)
        self.assertIn("protected 2 recent superseded cache(s)", no_hw_proc.stdout)
        self.assertEqual(no_hw_deleted.read_text(encoding="utf-8").strip(), "")

        # Unit check on filter_stale_head_plan family_stats consistency
        mod = _prune_gha_target_caches
        now_dt = mod.parse_iso_timestamp(now_iso)
        raw_plan = mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=1, prune_stale_prs=False, now=now_dt)
        filtered_hw, hw_flag, protected = mod.filter_stale_head_plan(raw_plan, caches, now=now_dt)
        self.assertTrue(hw_flag)
        self.assertEqual(protected, 0)
        self.assertEqual({e["id"] for e in filtered_hw.kept}, {9602, 9604, 9605})
        self.assertEqual({a.entry["id"] for a in filtered_hw.to_delete}, {9601, 9603})
        self.assertEqual(
            filtered_hw.family_stats["rust-target"],
            mod.FamilyStats(kept_count=2, kept_bytes=1300 * mib, delete_count=2, delete_bytes=1300 * mib),
        )

    def test_stale_expected_head_below_default_high_water_protects_recent_superseded(self) -> None:
        head_old = "a" * 40
        head_new = "b" * 40
        now_iso = "2026-12-31T12:00:00Z"
        mib = 1024 * 1024
        # Total repo cache footprint = 7,000 MiB (above steady-state ~6,572 MiB, below 8,704 MiB default)
        caches = [
            self._cache_entry(9701, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-31-r52960000020-1", "2026-12-31T11:57:00Z", "2026-12-31T11:57:00Z", 700 * mib),
            self._cache_entry(9702, "refs/heads/main", "rust-target-build-Linux-X64-tc1-lock1-2026-12-31-r52960000021-1", "2026-12-31T11:59:00Z", "2026-12-31T11:59:00Z", 700 * mib),
            self._cache_entry(9703, "refs/heads/main", "rust-target-static-Linux-X64-tc1-lock1-2026-12-31-r52960000020-1", "2026-12-31T11:59:00Z", "2026-12-31T11:59:00Z", 600 * mib),
            self._cache_entry(9704, "refs/heads/main", "rust-target-static-Linux-X64-tc1-lock1-2026-12-31-r52960000021-1", "2026-12-31T11:59:30Z", "2026-12-31T11:59:30Z", 600 * mib),
            self._cache_entry(9705, "refs/heads/main", "rust-toolchain-Linux-X64-1.100.1", "2026-12-01T00:00:00Z", "2026-12-31T11:00:00Z", 4400 * mib),
        ]

        cfg, deleted = self.make_gh_stub(caches, git_ref_response=(0, head_new + "\n", ""))
        proc = self.run_script(
            cfg, "--ref", "refs/heads/main", "--keep", "1",
            "--expected-head", head_old, "--now", now_iso,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("high-water threshold exceeded", proc.stdout)
        self.assertIn("high-water=8704 MiB", proc.stdout)
        self.assertIn("protected 2 recent superseded cache(s)", proc.stdout)
        self.assertEqual(deleted.read_text(encoding="utf-8").strip(), "")

        # Explicit CLI override below 7,000 MiB still triggers the high-water bypass
        override_cfg, override_deleted = self.make_gh_stub(caches, git_ref_response=(0, head_new + "\n", ""))
        override_proc = self.run_script(
            override_cfg, "--ref", "refs/heads/main", "--keep", "1",
            "--expected-head", head_old, "--stale-head-high-water-mib", "6144", "--now", now_iso,
        )
        self.assertEqual(override_proc.returncode, 0, override_proc.stdout + override_proc.stderr)
        self.assertIn("high-water threshold exceeded", override_proc.stdout)
        self.assertEqual(set(override_deleted.read_text(encoding="utf-8").splitlines()), {"9701", "9703"})

        # Unit check on filter_stale_head_plan with default 8,704 MiB threshold
        mod = _prune_gha_target_caches
        now_dt = mod.parse_iso_timestamp(now_iso)
        raw_plan = mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=1, prune_stale_prs=False, now=now_dt)
        filtered, hw_flag, protected = mod.filter_stale_head_plan(raw_plan, caches, now=now_dt)
        self.assertFalse(hw_flag)
        self.assertEqual(protected, 2)
        self.assertEqual({e["id"] for e in filtered.kept}, {9701, 9702, 9703, 9704, 9705})
        self.assertEqual(filtered.to_delete, [])
        self.assertEqual(
            filtered.family_stats["rust-target"],
            mod.FamilyStats(kept_count=4, kept_bytes=2600 * mib, delete_count=0, delete_bytes=0),
        )

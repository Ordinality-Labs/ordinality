"""sccache-gha entry-count cap, never-reused eviction priority, and burst deletion tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from scripts import prune_gha_target_caches as _prune_gha_target_caches


class PruneGhaSccacheMixin:
    def test_sccache_2026_12_30_inventory_fixture_enforces_caps_and_evicts_unused_first(self) -> None:
        mod = _prune_gha_target_caches
        self.assertEqual(mod.DEFAULT_SCCACHE_MAX_MIB, 256)
        self.assertEqual(mod.DEFAULT_SCCACHE_MAX_ENTRIES, 150)
        self.assertEqual(mod.DEFAULT_MAX_DELETES, 500)

        now = datetime(2026, 12, 30, 1, 45, tzinfo=timezone.utc)
        base = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)
        obj_size = 591_000  # ~577 KiB each -> 906 entries ~= 510.6 MiB

        caches: list[dict[str, object]] = []
        never_reused_ids: set[int] = set()
        reused_ids: set[int] = set()

        # 564 never-reused entries (some with missing last_accessed_at, rest with last_accessed_at == created_at)
        for i in range(564):
            cid = 10_000 + i
            created = (base + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            accessed = None if i < 20 else created
            caches.append(
                {
                    "id": cid,
                    "ref": "refs/heads/main",
                    "key": f"sccache/unused/{i:04d}",
                    "created_at": created,
                    "last_accessed_at": accessed,
                    "size_in_bytes": obj_size,
                }
            )
            never_reused_ids.add(cid)

        # 342 reused entries (last_accessed_at strictly after created_at, even if created earlier)
        for i in range(342):
            cid = 20_000 + i
            created = (base + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            accessed = (base + timedelta(hours=12, minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            caches.append(
                {
                    "id": cid,
                    "ref": "refs/heads/main",
                    "key": f"sccache/reused/{i:04d}",
                    "created_at": created,
                    "last_accessed_at": accessed,
                    "size_in_bytes": obj_size,
                }
            )
            reused_ids.add(cid)

        # Pinned sccache tool caches on main (must remain protected) and PR-scoped sccache/ (must purge)
        caches.extend(
            [
                self._cache_entry(30_001, "refs/heads/main", "sccache-Linux-X64-0.21.0", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 20 * 1024 * 1024),
                self._cache_entry(30_002, "refs/heads/main", "sccache-Windows-X64-0.21.0", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 20 * 1024 * 1024),
                self._cache_entry(30_003, "refs/heads/main", "sccache-macOS-ARM64-0.21.0", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 20 * 1024 * 1024),
                self._cache_entry(30_004, "refs/pull/4435/merge", "sccache/pr/0001", "2026-12-30T01:00:00Z", "2026-12-30T01:40:00Z", obj_size),
            ]
        )

        plan = mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=1, now=now)
        sccache_kept = [e for e in plan.kept if str(e.get("key", "")).startswith("sccache/")]
        sccache_deleted = [a for a in plan.to_delete if a.family == "sccache-gha"]

        self.assertEqual(len(sccache_kept), 150)
        self.assertLessEqual(sum(int(e["size_in_bytes"]) for e in sccache_kept), 256 * 1024 * 1024)
        self.assertEqual(len(sccache_deleted), 906 - 150)

        # Every never-reused entry is evicted before any reused entry is touched.
        deleted_order = [int(a.entry["id"]) for a in sccache_deleted]
        self.assertEqual(set(deleted_order[:564]), never_reused_ids)
        self.assertTrue(set(deleted_order[564:]).issubset(reused_ids))
        # The 150 most-recently-used reused entries are the ones retained.
        expected_kept_ids = {20_000 + i for i in range(342 - 150, 342)}
        self.assertEqual({int(e["id"]) for e in sccache_kept}, expected_kept_ids)

        # Reasons distinguish combined entry+byte excess from entry-cap-only excess.
        reasons = [a.reason for a in sccache_deleted]
        self.assertTrue(any("entry and byte budget exceeded" in r and "> 150 entries" in r and "> 256 MiB" in r for r in reasons))
        self.assertTrue(any("entry cap exceeded" in r and "> 150 entries" in r for r in reasons))

        # Pinned tool caches are untouched; PR sccache/ entry is purged under stale-pr.
        all_deleted_ids = {int(a.entry["id"]) for a in plan.to_delete}
        for pinned_id in (30_001, 30_002, 30_003):
            self.assertNotIn(pinned_id, all_deleted_ids)
        self.assertIn(30_004, all_deleted_ids)

    def test_sccache_eviction_orders_never_reused_oldest_first_then_reused_lru(self) -> None:
        mod, mib = _prune_gha_target_caches, 1024 * 1024
        now = mod.parse_iso_timestamp("2026-12-30T12:00:00Z")
        caches = [
            # Never-reused with missing last_accessed_at (oldest created -> evict #1)
            {"id": 1, "ref": "refs/heads/main", "key": "sccache/missing-access", "created_at": "2026-12-29T01:00:00Z", "last_accessed_at": None, "size_in_bytes": mib},
            # Never-reused with last_accessed_at == created_at (older -> evict #2)
            self._cache_entry(2, "refs/heads/main", "sccache/unused-older", "2026-12-29T02:00:00Z", "2026-12-29T02:00:00Z", mib),
            # Never-reused created VERY recently (still evicted #3 ahead of older reused entries!)
            self._cache_entry(3, "refs/heads/main", "sccache/unused-newest", "2026-12-30T11:59:00Z", "2026-12-30T11:59:00Z", mib),
            # Reused entry with older last_accessed_at -> evict #4
            self._cache_entry(4, "refs/heads/main", "sccache/reused-lru", "2026-12-28T01:00:00Z", "2026-12-29T03:00:00Z", mib),
            # Reused entry with newer last_accessed_at -> retained
            self._cache_entry(5, "refs/heads/main", "sccache/reused-mru", "2026-12-28T01:00:00Z", "2026-12-29T05:00:00Z", mib),
        ]

        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            sccache_max_mib=0,
            sccache_max_entries=1,
            now=now,
        )
        self.assertEqual([int(a.entry["id"]) for a in plan.to_delete], [1, 2, 3, 4])
        self.assertEqual([int(e["id"]) for e in plan.kept], [5])
        self.assertTrue(all(a.reason == "sccache entry cap exceeded in sccache/ (> 1 entries)" for a in plan.to_delete))

    def test_sccache_max_entries_cli_validation_zero_opt_out_and_dry_run_reasons(self) -> None:
        mib = 1024 * 1024
        now_iso = "2026-12-30T12:00:00Z"
        caches = [
            self._cache_entry(4001, "refs/heads/main", "sccache/u1", "2026-12-29T01:00:00Z", "2026-12-29T01:00:00Z", 2 * mib),
            self._cache_entry(4002, "refs/heads/main", "sccache/u2", "2026-12-29T02:00:00Z", "2026-12-29T02:00:00Z", 2 * mib),
            self._cache_entry(4003, "refs/heads/main", "sccache/r1", "2026-12-29T01:00:00Z", "2026-12-29T05:00:00Z", 2 * mib),
            self._cache_entry(4004, "refs/heads/main", "sccache/r2", "2026-12-29T01:00:00Z", "2026-12-29T06:00:00Z", 2 * mib),
        ]
        cfg, deleted_log = self.make_gh_stub(caches)

        # Negative --sccache-max-entries exits 2 without calling gh.
        bad = self.run_script(cfg, "--sccache-max-entries", "-1")
        self.assertEqual(bad.returncode, 2)
        self.assertIn("--sccache-max-entries must be >= 0", bad.stderr)

        # --sccache-max-entries 0 disables only the count cap; byte cap (5 MiB) still evicts u1 and u2.
        count_off = self.run_script(cfg, "--sccache-max-entries", "0", "--sccache-max-mib", "5", "--now", now_iso)
        self.assertEqual(count_off.returncode, 0, count_off.stdout + count_off.stderr)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"4001", "4002"})
        self.assertIn("sccache budget exceeded in sccache/ (> 5 MiB)", count_off.stdout)

        # --sccache-max-mib 0 disables only the byte cap; entry cap (2) still evicts u1 and u2.
        deleted_log.write_text("", encoding="utf-8")
        bytes_off = self.run_script(cfg, "--sccache-max-entries", "2", "--sccache-max-mib", "0", "--now", now_iso)
        self.assertEqual(bytes_off.returncode, 0, bytes_off.stdout + bytes_off.stderr)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"4001", "4002"})
        self.assertIn("sccache entry cap exceeded in sccache/ (> 2 entries)", bytes_off.stdout)

        # Dry-run matching the workflow command reports both combined and entry-cap reasons with zero deletes.
        deleted_log.write_text("", encoding="utf-8")
        dry = self.run_script(
            cfg,
            "--ref",
            "refs/heads/main",
            "--keep",
            "1",
            "--dry-run",
            "--buildkit-max-mib",
            "1024",
            "--sccache-max-mib",
            "6",
            "--sccache-max-entries",
            "2",
            "--now",
            now_iso,
        )
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")
        self.assertIn("sccache entry and byte budget exceeded in sccache/ (> 2 entries, > 6 MiB)", dry.stdout)
        self.assertIn("sccache entry cap exceeded in sccache/ (> 2 entries)", dry.stdout)

    def test_sccache_burst_deletion_capacity_clears_500_entries_in_single_run(self) -> None:
        base = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)
        now_iso = "2026-12-30T01:45:00Z"
        # 650 entries: 500 never-reused + 150 reused -> default cap (150) schedules exactly 500 deletions.
        caches = [
            self._cache_entry(
                50_000 + i,
                "refs/heads/main",
                f"sccache/burst/{i:04d}",
                (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                100_000,
            )
            for i in range(500)
        ] + [
            self._cache_entry(
                60_000 + i,
                "refs/heads/main",
                f"sccache/warm/{i:04d}",
                (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                (base + timedelta(hours=6, seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                100_000,
            )
            for i in range(150)
        ]

        cfg, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(cfg, "--ref", "refs/heads/main", "--keep", "1", "--delete-delay-ms", "0", "--now", now_iso)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(deleted_ids), 500)
        self.assertNotIn("deferring", proc.stdout)
        self.assertIn("deleted 500 cache(s).", proc.stdout)

        # Adding 5 more never-reused entries defers only the 5 excess deletions beyond DEFAULT_MAX_DELETES=500.
        extra_caches = caches + [
            self._cache_entry(
                70_000 + i,
                "refs/heads/main",
                f"sccache/extra/{i:04d}",
                (base + timedelta(hours=1, seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                (base + timedelta(hours=1, seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                100_000,
            )
            for i in range(5)
        ]
        over_cfg, over_deleted = self.make_gh_stub(extra_caches)
        over_proc = self.run_script(over_cfg, "--ref", "refs/heads/main", "--keep", "1", "--delete-delay-ms", "0", "--now", now_iso)
        self.assertEqual(over_proc.returncode, 0, over_proc.stdout + over_proc.stderr)
        over_ids = [line.strip() for line in over_deleted.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(over_ids), 500)
        self.assertIn("deferring 5 planned deletion(s)", over_proc.stdout)
        self.assertIn("(--max-deletes=500)", over_proc.stdout)

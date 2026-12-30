"""sccache-gha entry-count cap, never-reused eviction priority, and burst deletion tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from scripts import prune_gha_target_caches as _prune_gha_target_caches


class PruneGhaSccacheMixin:
    def test_sccache_classification_budget_eviction_and_pr_cleanup(self) -> None:
        mod, mib = _prune_gha_target_caches, 1024 * 1024
        self.assertEqual(mod.classify_cache_key("sccache/a/b/obj1"), ("sccache-gha", "sccache/"))
        for tool in ("sccache-Linux-X64-0.21.0", "sccache-Windows-X64-0.21.0", "sccache-macOS-ARM64-0.21.0"):
            self.assertIsNone(mod.classify_cache_key(tool), tool)
        caches = [
            self._cache_entry(9001, "refs/heads/main", "sccache/expired", "2026-12-10T00:00:00Z", "2026-12-10T00:00:00Z", 4 * mib),
            self._cache_entry(9002, "refs/heads/main", "sccache/lru", "2026-12-22T00:00:00Z", "2026-12-22T01:00:00Z", 4 * mib),
            self._cache_entry(9003, "refs/heads/main", "sccache/mru", "2026-12-21T00:00:00Z", "2026-12-23T06:00:00Z", 4 * mib),
            self._cache_entry(9004, "refs/heads/main", "sccache-macOS-ARM64-0.21.0", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 20 * mib),
            self._cache_entry(9005, "refs/pull/1885/merge", "sccache/pr-closed", "2026-12-23T11:00:00Z", "2026-12-23T11:00:00Z", 4 * mib),
            self._cache_entry(9006, "refs/pull/1887/merge", "sccache/pr-open", "2026-12-23T11:55:00Z", "2026-12-23T11:55:00Z", 4 * mib),
            self._cache_entry(9007, "refs/pull/1887/merge", "cargo-nextest-Linux-X64-0.9.152", "2026-12-23T11:55:00Z", "2026-12-23T11:55:00Z", 10 * mib),
        ]
        env, deleted_log = self.make_gh_stub(caches, pr_states={1885: "closed", 1887: "open"})
        self.assertEqual(self.run_script(env, "--sccache-max-mib", "-1").returncode, 2)
        bad_entries = self.run_script(env, "--sccache-max-entries", "-1")
        self.assertEqual(bad_entries.returncode, 2)
        self.assertIn("--sccache-max-entries must be >= 0", bad_entries.stderr)
        self.assertEqual(
            (
                self.run_script(env, "--sccache-max-mib", "0", "--sccache-max-entries", "0", "--now", "2026-12-23T12:00:00Z").returncode,
                set(deleted_log.read_text(encoding="utf-8").splitlines()),
            ),
            (0, {"9001", "9005", "9006"}),
        )
        deleted_log.write_text("", encoding="utf-8")
        proc = self.run_script(env, "--sccache-max-mib", "5", "--now", "2026-12-23T12:00:00Z")
        self.assertEqual(
            (proc.returncode, set(deleted_log.read_text(encoding="utf-8").splitlines())),
            (0, {"9001", "9002", "9005", "9006"}),
            proc.stdout + proc.stderr,
        )
        # Default --sccache-max-mib is 256: two 150 MiB entries (300 MiB) evict older 9101 and retain 9102.
        default_env, default_deleted = self.make_gh_stub(
            [
                self._cache_entry(9101, "refs/heads/main", "sccache/old", "2026-12-22T00:00:00Z", "2026-12-22T01:00:00Z", 150 * mib),
                self._cache_entry(9102, "refs/heads/main", "sccache/new", "2026-12-22T02:00:00Z", "2026-12-23T06:00:00Z", 150 * mib),
            ]
        )
        self.assertEqual(
            (
                self.run_script(default_env, "--now", "2026-12-23T12:00:00Z").returncode,
                set(default_deleted.read_text(encoding="utf-8").splitlines()),
            ),
            (0, {"9101"}),
        )

    def test_sccache_evicts_never_reused_oldest_first_before_reused_lru(self) -> None:
        mod, mib = _prune_gha_target_caches, 1024 * 1024
        now = mod.parse_iso_timestamp("2026-12-30T02:00:00Z")
        # Reused entries have older created_at than never-reused entries, yet must be retained ahead of them.
        caches = [
            # Never reused (last_accessed_at == created_at), oldest
            self._cache_entry(1, "refs/heads/main", "sccache/unused-old", "2026-12-29T18:00:00Z", "2026-12-29T18:00:00Z", 1 * mib),
            # Never reused (last_accessed_at missing), middle
            {
                "id": 2,
                "ref": "refs/heads/main",
                "key": "sccache/unused-missing-accessed",
                "created_at": "2026-12-29T20:00:00Z",
                "size_in_bytes": 1 * mib,
            },
            # Never reused (last_accessed_at == created_at), newest
            self._cache_entry(3, "refs/heads/main", "sccache/unused-new", "2026-12-30T00:00:00Z", "2026-12-30T00:00:00Z", 1 * mib),
            # Reused, older LRU
            self._cache_entry(4, "refs/heads/main", "sccache/reused-lru", "2026-12-28T01:00:00Z", "2026-12-29T01:00:00Z", 1 * mib),
            # Reused, newer MRU
            self._cache_entry(5, "refs/heads/main", "sccache/reused-mru", "2026-12-27T01:00:00Z", "2026-12-30T01:00:00Z", 1 * mib),
        ]

        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            sccache_max_entries=1,
            sccache_max_mib=256,
            now=now,
        )
        self.assertEqual([e["id"] for e in plan.kept], [5])
        # Exact eviction order: unused oldest -> unused missing -> unused newest -> reused LRU
        self.assertEqual([a.entry["id"] for a in plan.to_delete], [1, 2, 3, 4])
        self.assertTrue(all("entry cap exceeded" in a.reason for a in plan.to_delete))

    def test_sccache_2026_12_30_inventory_fixture_retains_reused_under_default_caps(self) -> None:
        mod = _prune_gha_target_caches
        mib = 1024 * 1024
        now = datetime(2026, 12, 30, 1, 45, 0, tzinfo=timezone.utc)
        base_created = datetime(2026, 12, 29, 10, 0, 0, tzinfo=timezone.utc)

        # Fixture matching 2026-12-30 live inventory: 906 sccache/ entries (564 never reused, 342 reused)
        # totaling ~511 MiB (~577.5 KiB average), plus pinned tool caches.
        caches: list[dict[str, object]] = []
        unused_ids: set[int] = set()
        reused_ids: set[int] = set()
        entry_size = int(577.5 * 1024)

        for idx in range(564):
            cid = 10_000 + idx
            ts = (base_created + timedelta(seconds=idx * 60)).strftime("%Y-%m-%dT%H:%M:%SZ")
            caches.append(self._cache_entry(cid, "refs/heads/main", f"sccache/unused/{idx:04d}", ts, ts, entry_size))
            unused_ids.add(cid)

        for idx in range(342):
            cid = 20_000 + idx
            created_ts = (base_created - timedelta(hours=12) + timedelta(seconds=idx * 30)).strftime("%Y-%m-%dT%H:%M:%SZ")
            accessed_ts = (base_created + timedelta(seconds=idx * 90)).strftime("%Y-%m-%dT%H:%M:%SZ")
            caches.append(self._cache_entry(cid, "refs/heads/main", f"sccache/reused/{idx:04d}", created_ts, accessed_ts, entry_size))
            reused_ids.add(cid)

        # Pinned tool caches on main must remain untouched.
        for tool_id, tool_key in (
            (99_001, "sccache-Linux-X64-0.21.0"),
            (99_002, "sccache-Windows-X64-0.21.0"),
            (99_003, "sccache-macOS-ARM64-0.21.0"),
        ):
            caches.append(self._cache_entry(tool_id, "refs/heads/main", tool_key, "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 20 * mib))

        plan = mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=1, now=now)
        sccache_kept = [e for e in plan.kept if str(e["key"]).startswith("sccache/")]
        kept_bytes = sum(int(e["size_in_bytes"]) for e in sccache_kept)
        self.assertLessEqual(len(sccache_kept), 150)
        self.assertEqual(len(sccache_kept), 150)
        self.assertLessEqual(kept_bytes, 256 * mib)

        # All kept sccache entries are the 150 most-recently-accessed reused entries.
        kept_ids = {int(e["id"]) for e in sccache_kept}
        expected_kept_ids = {20_000 + idx for idx in range(342 - 150, 342)}
        self.assertEqual(kept_ids, expected_kept_ids)

        # Never-reused entries are evicted strictly before any reused entry.
        deleted_ids = [int(a.entry["id"]) for a in plan.to_delete]
        self.assertEqual(len(deleted_ids), 906 - 150)
        self.assertEqual(set(deleted_ids[:564]), unused_ids)
        self.assertTrue(set(deleted_ids[564:]).issubset(reused_ids))
        self.assertEqual(set(deleted_ids) & {99_001, 99_002, 99_003}, set())

        # Both combined (entry cap + byte budget) and entry-cap-only reasons appear.
        reasons = [a.reason for a in plan.to_delete]
        self.assertTrue(any("entry cap and budget exceeded" in r for r in reasons))
        self.assertTrue(any("entry cap exceeded in sccache/ (> 150 entries)" in r for r in reasons))

    def test_sccache_distinct_reasons_zero_disables_and_dry_run_output(self) -> None:
        mod, mib = _prune_gha_target_caches, 1024 * 1024
        now_iso = "2026-12-30T02:00:00Z"
        now = mod.parse_iso_timestamp(now_iso)

        # 4 entries of 2 MiB each (8 MiB total): cap 2 entries, 5 MiB budget.
        # Eviction 1: count=4>2 and bytes=8>5 -> both exceeded.
        # Eviction 2: count=3>2 and bytes=6>5 -> both exceeded.
        # After 2 evictions: count=2<=2, bytes=4<=5 -> stops.
        caches = [
            self._cache_entry(301, "refs/heads/main", "sccache/u1", "2026-12-29T10:00:00Z", "2026-12-29T10:00:00Z", 2 * mib),
            self._cache_entry(302, "refs/heads/main", "sccache/u2", "2026-12-29T11:00:00Z", "2026-12-29T11:00:00Z", 2 * mib),
            self._cache_entry(303, "refs/heads/main", "sccache/r1", "2026-12-29T08:00:00Z", "2026-12-29T12:00:00Z", 2 * mib),
            self._cache_entry(304, "refs/heads/main", "sccache/r2", "2026-12-29T09:00:00Z", "2026-12-30T01:00:00Z", 2 * mib),
        ]

        # --sccache-max-entries 0 disables only the count cap (byte budget 5 MiB still evicts 301 & 302).
        count_disabled = mod.plan_cache_pruning(caches, sccache_max_entries=0, sccache_max_mib=5, now=now)
        self.assertEqual([a.entry["id"] for a in count_disabled.to_delete], [301, 302])
        self.assertTrue(all(a.reason == "sccache budget exceeded in sccache/ (> 5 MiB)" for a in count_disabled.to_delete))

        # --sccache-max-mib 0 disables only the byte cap (count cap 2 still evicts 301 & 302).
        bytes_disabled = mod.plan_cache_pruning(caches, sccache_max_entries=2, sccache_max_mib=0, now=now)
        self.assertEqual([a.entry["id"] for a in bytes_disabled.to_delete], [301, 302])
        self.assertTrue(all(a.reason == "sccache entry cap exceeded in sccache/ (> 2 entries)" for a in bytes_disabled.to_delete))

        # Dry-run CLI with --buildkit-max-mib 1024 reports clear entry-count and byte-budget reasons.
        dry_caches = [
            self._cache_entry(401, "refs/heads/main", "sccache/big-unused", "2026-12-29T10:00:00Z", "2026-12-29T10:00:00Z", 200 * mib),
            self._cache_entry(402, "refs/heads/main", "sccache/small-unused", "2026-12-29T11:00:00Z", "2026-12-29T11:00:00Z", 10 * mib),
            self._cache_entry(403, "refs/heads/main", "sccache/reused1", "2026-12-29T08:00:00Z", "2026-12-29T12:00:00Z", 100 * mib),
            self._cache_entry(404, "refs/heads/main", "sccache/reused2", "2026-12-29T09:00:00Z", "2026-12-30T01:00:00Z", 100 * mib),
        ]
        cfg, deleted_log = self.make_gh_stub(dry_caches)
        dry = self.run_script(
            cfg,
            "--ref", "refs/heads/main",
            "--keep", "1",
            "--dry-run",
            "--buildkit-max-mib", "1024",
            "--sccache-max-entries", "2",
            "--now", now_iso,
        )
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("sccache entry cap and budget exceeded in sccache/ (> 2 entries, > 256 MiB)", dry.stdout)
        self.assertIn("sccache entry cap exceeded in sccache/ (> 2 entries)", dry.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

    def test_sccache_burst_500_deletes_in_single_run_and_defers_overflow(self) -> None:
        mod = _prune_gha_target_caches
        self.assertEqual(mod.DEFAULT_MAX_DELETES, 500)
        now_iso = "2026-12-30T02:00:00Z"
        base = datetime(2026, 12, 29, 10, 0, 0, tzinfo=timezone.utc)

        def build_burst(unused_count: int) -> list[dict[str, object]]:
            entries: list[dict[str, object]] = []
            for idx in range(unused_count):
                ts = (base + timedelta(seconds=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
                entries.append(self._cache_entry(50_000 + idx, "refs/heads/main", f"sccache/b/{idx:04d}", ts, ts, 200_000))
            for idx in range(150):
                c_ts = (base - timedelta(hours=2) + timedelta(seconds=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
                a_ts = (base + timedelta(hours=1, seconds=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
                entries.append(self._cache_entry(60_000 + idx, "refs/heads/main", f"sccache/r/{idx:04d}", c_ts, a_ts, 200_000))
            return entries

        # 500-entry burst completes in one run with zero deferred deletions.
        cfg_500, log_500 = self.make_gh_stub(build_burst(500))
        proc_500 = self.run_script(cfg_500, "--delete-delay-ms", "0", "--now", now_iso)
        self.assertEqual(proc_500.returncode, 0, proc_500.stdout + proc_500.stderr)
        deleted_500 = [x.strip() for x in log_500.read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertEqual(len(deleted_500), 500)
        self.assertNotIn("deferred", proc_500.stdout)

        # 550-entry burst deletes 500 and defers 50 with exit code 0.
        cfg_550, log_550 = self.make_gh_stub(build_burst(550))
        proc_550 = self.run_script(cfg_550, "--delete-delay-ms", "0", "--now", now_iso)
        self.assertEqual(proc_550.returncode, 0, proc_550.stdout + proc_550.stderr)
        deleted_550 = [x.strip() for x in log_550.read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertEqual(len(deleted_550), 500)
        self.assertIn("deferring 50 planned deletion(s)", proc_550.stdout)
        self.assertIn("deferred 50 to next run", proc_550.stdout)

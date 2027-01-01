"""BuildKit GHA index classification and LRU budget tests for scripts/prune-gha-target-caches.py."""

from __future__ import annotations

from scripts import prune_gha_target_caches as _prune_gha_target_caches


class PruneGhaBuildkitMixin:
    def test_buildkit_index_classification_and_keep_one_deduplication(self) -> None:
        mod = _prune_gha_target_caches
        self.assertIn("buildkit-index", mod.FAMILY_ORDER)
        self.assertIn("buildkit-gha", mod.FAMILY_ORDER)
        self.assertNotIn("buildkit-index", mod.AGE_ONLY_FAMILIES)
        self.assertIn("buildkit-gha", mod.AGE_ONLY_FAMILIES)

        digest_a = "a" * 64
        digest_b = "b" * 64
        digest_384 = "c" * 96
        for key, expected in (
            ("index-appliance-container-1-f921bd05#1", ("buildkit-index", "index-appliance-container")),
            ("index-appliance-container-1-f921bd05#4", ("buildkit-index", "index-appliance-container")),
            ("index-appliance-container-1", ("buildkit-index", "index-appliance-container")),
            ("index-appliance-container-v2-f921bd05#4", ("buildkit-index", "index-appliance-container")),
            ("index-appliance-container-v2", ("buildkit-index", "index-appliance-container")),
            ("index-appliance-container-f921bd05#4", ("buildkit-index", "index-appliance-container")),
            ("index-appliance-container#4", ("buildkit-index", "index-appliance-container")),
            ("index-appliance-container-f921bd05", ("buildkit-index", "index-appliance-container")),
            ("index-appliance-container", ("buildkit-index", "index-appliance-container")),
            ("index-buildkit-1-abcdef01#2", ("buildkit-index", "index-buildkit")),
            ("index-buildkit", ("buildkit-index", "index-buildkit")),
            ("index-my-scope-2-1-deadbeef#3", ("buildkit-index", "index-my-scope-2")),
            ("buildkit-blob-1-sha256:abcdef0123456789", ("buildkit-gha", "buildkit-")),
            (f"sha256:{digest_a}", ("buildkit-gha", "buildkit-")),
            (f"sha384:{digest_384}", ("buildkit-gha", "buildkit-")),
            (f"blob-1-sha256:{digest_b}", ("buildkit-gha", "buildkit-")),
            (f"blob-appliance-container-sha256:{digest_b}", ("buildkit-gha", "buildkit-")),
            (f"appliance-container-sha256:{digest_a}", ("buildkit-gha", "buildkit-")),
        ):
            self.assertEqual(mod.classify_cache_key(key), expected, key)

        for unmanaged in (
            "index-",
            "index-foo-bar",
            "buildkit-",
            "blob-",
            "sha256:short",
            "appliance-container",
            "ord-verify-proof-toolchain-Linux-X64-tc1",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)

        caches = [
            self._cache_entry(9401, "refs/heads/main", "index-appliance-container-1-f921bd05#1", "2026-12-27T17:00:00Z", "2026-12-27T17:05:00Z", 10_400),
            self._cache_entry(9402, "refs/heads/main", "index-appliance-container-1-f921bd05#2", "2026-12-27T17:08:00Z", "2026-12-27T17:10:00Z", 10_400),
            self._cache_entry(9403, "refs/heads/main", "index-appliance-container-1-f921bd05#3", "2026-12-27T17:16:00Z", "2026-12-27T17:18:00Z", 10_400),
            self._cache_entry(9404, "refs/heads/main", "index-appliance-container-1-f921bd05#4", "2026-12-27T17:24:00Z", "2026-12-27T17:24:00Z", 10_550),
            # Separate scope keeps its own newest manifest independently.
            self._cache_entry(9411, "refs/heads/main", "index-other-scope-1-00112233#1", "2026-12-27T17:01:00Z", "2026-12-27T17:01:00Z", 8_000),
            self._cache_entry(9412, "refs/heads/main", "index-other-scope-1-00112233#2", "2026-12-27T17:20:00Z", "2026-12-27T17:20:00Z", 8_200),
        ]
        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            keep=1,
            buildkit_max_mib=1024,
            now=mod.parse_iso_timestamp("2026-12-27T17:37:00Z"),
        )
        self.assertEqual({e["id"] for e in plan.kept}, {9404, 9412})
        self.assertEqual({a.entry["id"] for a in plan.to_delete}, {9401, 9402, 9403, 9411})
        self.assertTrue(all(a.family == "buildkit-index" for a in plan.to_delete))
        reasons = {a.entry["id"]: a.reason for a in plan.to_delete}
        self.assertEqual(reasons[9401], "superseded in index-appliance-container")
        self.assertEqual(reasons[9411], "superseded in index-other-scope")

        default_plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            keep=1,
            now=mod.parse_iso_timestamp("2026-12-27T17:37:00Z"),
        )
        self.assertEqual(default_plan.kept, [])
        self.assertEqual(
            {a.entry["id"] for a in default_plan.to_delete},
            {9401, 9402, 9403, 9404, 9411, 9412},
        )
        self.assertTrue(
            all(a.reason == "retired buildkit cache family (buildkit_max_mib=0)" for a in default_plan.to_delete)
        )

    def test_buildkit_max_mib_zero_purge_lru_eviction_and_validation(self) -> None:
        mod, mib = _prune_gha_target_caches, 1024 * 1024
        now_iso = "2026-12-27T17:37:00Z"
        caches = [
            # Expired by --main-max-age-days (6 days old) -> deleted before LRU budget runs.
            self._cache_entry(9501, "refs/heads/main", "buildkit-blob-1-sha256:expired", "2026-12-20T00:00:00Z", "2026-12-21T00:00:00Z", 100 * mib),
            # Least recently used active blob -> evicted when cap is 250 MiB.
            self._cache_entry(9502, "refs/heads/main", "buildkit-blob-1-sha256:lru1", "2026-12-27T17:00:00Z", "2026-12-27T17:01:00Z", 120 * mib),
            # Second least recently used -> also evicted to fit within 250 MiB (leaving 200 MiB).
            self._cache_entry(9503, "refs/heads/main", "buildkit-blob-1-sha256:lru2", "2026-12-27T17:05:00Z", "2026-12-27T17:06:00Z", 100 * mib),
            # Recently accessed active blobs -> kept when cap is 250 MiB, purged when cap is 0.
            self._cache_entry(9504, "refs/heads/main", "buildkit-blob-1-sha256:mru1", "2026-12-27T17:00:00Z", "2026-12-27T17:24:00Z", 100 * mib),
            self._cache_entry(9505, "refs/heads/main", "buildkit-blob-1-sha256:mru2", "2026-12-27T17:24:00Z", "2026-12-27T17:25:00Z", 100 * mib),
            # Fresh buildkit-index manifest -> kept when cap is positive, purged when cap is 0.
            self._cache_entry(9507, "refs/heads/main", "index-appliance-container-1-f921bd05#52", "2026-12-27T17:25:00Z", "2026-12-27T17:25:00Z", 19_280),
            # Pinned toolchain cache on main -> untouched regardless of age, size, or BuildKit budget.
            self._cache_entry(9506, "refs/heads/main", "rust-toolchain-Linux-X64-1.100.1", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 200 * mib),
        ]
        env, deleted_log = self.make_gh_stub(caches)

        # Negative --buildkit-max-mib exits with code 2.
        bad = self.run_script(env, "--buildkit-max-mib", "-1")
        self.assertEqual(bad.returncode, 2)
        self.assertIn("--buildkit-max-mib must be >= 0", bad.stderr)

        # Default invocation (--buildkit-max-mib 0) purges all buildkit-gha and buildkit-index
        # entries immediately while leaving pinned toolchains untouched.
        default_run = self.run_script(env, "--now", now_iso)
        self.assertEqual(default_run.returncode, 0, default_run.stdout + default_run.stderr)
        self.assertEqual(
            set(deleted_log.read_text(encoding="utf-8").splitlines()),
            {"9501", "9502", "9503", "9504", "9505", "9507"},
        )
        self.assertIn("family=buildkit-index: keeping 0 (0.0 MiB), pruning 1 (0.0 MiB)", default_run.stdout)
        self.assertIn("family=buildkit-gha: keeping 0 (0.0 MiB), pruning 5 (520.0 MiB)", default_run.stdout)
        self.assertIn("retired buildkit cache family (buildkit_max_mib=0)", default_run.stdout)

        # Dry-run with default budget reports the same retired-family purge without deleting.
        deleted_log.write_text("", encoding="utf-8")
        dry_run = self.run_script(env, "--dry-run", "--now", now_iso)
        self.assertEqual(dry_run.returncode, 0, dry_run.stdout + dry_run.stderr)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").splitlines(), [])
        self.assertIn("family=buildkit-index: keeping 0 (0.0 MiB), pruning 1 (0.0 MiB)", dry_run.stdout)
        self.assertIn("family=buildkit-gha: keeping 0 (0.0 MiB), pruning 5 (520.0 MiB)", dry_run.stdout)
        self.assertIn("retired buildkit cache family (buildkit_max_mib=0)", dry_run.stdout)

        # Explicit positive --buildkit-max-mib 1024 expires only >5d stale blob 9501,
        # retains all fresh BuildKit blobs (420 MiB <= 1024 MiB) and fresh index 9507,
        # never labels them retired, and leaves pinned toolchains untouched.
        deleted_log.write_text("", encoding="utf-8")
        positive_cap = self.run_script(env, "--buildkit-max-mib", "1024", "--now", now_iso)
        self.assertEqual(positive_cap.returncode, 0, positive_cap.stdout + positive_cap.stderr)
        self.assertEqual(
            set(deleted_log.read_text(encoding="utf-8").splitlines()),
            {"9501"},
        )
        self.assertIn("family=buildkit-index: keeping 1 (0.0 MiB), pruning 0 (0.0 MiB)", positive_cap.stdout)
        self.assertIn("family=buildkit-gha: keeping 4 (420.0 MiB), pruning 1 (100.0 MiB)", positive_cap.stdout)
        self.assertNotIn("retired buildkit cache family (buildkit_max_mib=0)", positive_cap.stdout)

        # --buildkit-max-mib 250 expires 9501 and LRU-evicts 9502 and 9503, keeping 9504, 9505, and 9507.
        deleted_log.write_text("", encoding="utf-8")
        capped = self.run_script(env, "--buildkit-max-mib", "250", "--now", now_iso)
        self.assertEqual(capped.returncode, 0, capped.stdout + capped.stderr)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"9501", "9502", "9503"})
        self.assertIn("family=buildkit-index: keeping 1 (0.0 MiB), pruning 0 (0.0 MiB)", capped.stdout)
        self.assertIn("family=buildkit-gha: keeping 2 (200.0 MiB), pruning 3 (320.0 MiB)", capped.stdout)
        self.assertIn("buildkit budget exceeded in buildkit- (> 250 MiB)", capped.stdout)

    def test_live_inventory_fixture_2026_12_27_prunes_superseded_indexes_and_caps_buildkit_blobs(self) -> None:
        mib = 1024 * 1024
        now_iso = "2026-12-27T17:37:00Z"
        # Model the 2026-12-27 live inventory: 4 index-appliance-container-1-f921bd05#1..#4
        # manifests plus 39 buildkit-blob-1-sha256:* blobs (~842.8 MiB total, with 24 older
        # unreferenced blobs totaling ~177.4 MiB and 15 recently read active blobs totaling ~665.4 MiB),
        # alongside pinned tool/toolchain caches on main.
        caches: list[dict[str, object]] = [
            self._cache_entry(9601, "refs/heads/main", "index-appliance-container-1-f921bd05#1", "2026-12-27T17:00:00Z", "2026-12-27T17:00:00Z", 10_400),
            self._cache_entry(9602, "refs/heads/main", "index-appliance-container-1-f921bd05#2", "2026-12-27T17:08:00Z", "2026-12-27T17:08:00Z", 10_400),
            self._cache_entry(9603, "refs/heads/main", "index-appliance-container-1-f921bd05#3", "2026-12-27T17:16:00Z", "2026-12-27T17:16:00Z", 10_400),
            self._cache_entry(9604, "refs/heads/main", "index-appliance-container-1-f921bd05#4", "2026-12-27T17:24:00Z", "2026-12-27T17:24:00Z", 10_550),
        ]
        # 24 older unreferenced blobs (7.4 MiB each -> 177.6 MiB)
        for idx in range(24):
            minute = idx % 15
            caches.append(
                self._cache_entry(
                    9700 + idx,
                    "refs/heads/main",
                    f"buildkit-blob-1-sha256:orphan{idx:02d}",
                    f"2026-12-27T17:{minute:02d}:00Z",
                    f"2026-12-27T17:{minute:02d}:00Z",
                    int(7.4 * mib),
                )
            )
        # 15 recently read active blobs (44.36 MiB each -> ~665.4 MiB)
        for idx in range(15):
            caches.append(
                self._cache_entry(
                    9800 + idx,
                    "refs/heads/main",
                    f"buildkit-blob-1-sha256:active{idx:02d}",
                    "2026-12-27T17:00:00Z",
                    f"2026-12-27T17:24:{idx:02d}Z",
                    int(44.36 * mib),
                )
            )
        # Pinned tool/toolchain caches on main must remain untouched.
        for cid, key in (
            (9901, "rust-toolchain-Linux-X64-1.100.1"),
            (9902, "mold-Linux-X64-3.0.0"),
            (9903, "cargo-deny-Linux-X64-0.22.3"),
            (9904, "gitleaks-cache-Linux-X64-8.24.3"),
            (9905, "cargo-nextest-Linux-X64-0.9.152"),
            (9906, "ord-verify-proof-toolchain-Linux-X64-tc1"),
        ):
            caches.append(
                self._cache_entry(cid, "refs/heads/main", key, "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 20 * mib)
            )

        env, deleted_log = self.make_gh_stub(caches)
        proc = self.run_script(
            env,
            "--ref",
            "refs/heads/main",
            "--keep",
            "1",
            "--buildkit-max-mib",
            "700",
            "--now",
            now_iso,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        deleted_ids = {line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()}

        # Superseded index manifests #1..#3 pruned, #4 kept.
        self.assertTrue({"9601", "9602", "9603"}.issubset(deleted_ids))
        self.assertNotIn("9604", deleted_ids)
        # All 15 active blobs and all 6 pinned tool/toolchain caches preserved.
        for active_id in range(9800, 9815):
            self.assertNotIn(str(active_id), deleted_ids)
        for pinned_id in range(9901, 9907):
            self.assertNotIn(str(pinned_id), deleted_ids)
        # Least-recently-used orphaned blobs were evicted to bring buildkit-gha <= 700 MiB.
        evicted_orphans = {int(cid) for cid in deleted_ids if 9700 <= int(cid) < 9724}
        self.assertGreaterEqual(len(evicted_orphans), 20)
        # Summary logs both buildkit-index and buildkit-gha families.
        self.assertIn("family=buildkit-index: keeping 1 (", proc.stdout)
        self.assertIn("pruning 3 (", proc.stdout)
        self.assertIn("family=buildkit-gha: keeping ", proc.stdout)

    def test_buildkit_v2_digest_blobs_and_index_respect_default_budget_and_lru(self) -> None:
        mib = 1024 * 1024
        now_iso = "2026-12-29T06:00:00Z"
        caches = [
            self._cache_entry(9851, "refs/heads/main", "index-appliance-container-f921bd05#1", "2026-12-29T05:10:00Z", "2026-12-29T05:10:00Z", 12_000),
            self._cache_entry(9852, "refs/heads/main", "index-appliance-container-f921bd05#2", "2026-12-29T05:40:00Z", "2026-12-29T05:40:00Z", 12_400),
            self._cache_entry(9853, "refs/heads/main", f"sha256:{'1' * 64}", "2026-12-29T05:10:00Z", "2026-12-29T05:15:00Z", 400 * mib),
            self._cache_entry(9854, "refs/heads/main", f"sha256:{'2' * 64}", "2026-12-29T05:35:00Z", "2026-12-29T05:40:00Z", 400 * mib),
            self._cache_entry(9855, "refs/heads/main", f"blob-1-sha256:{'3' * 64}", "2026-12-29T05:39:00Z", "2026-12-29T05:41:00Z", 400 * mib),
        ]
        env, deleted_log = self.make_gh_stub(caches)
        # Default 0 MiB cap purges all v2 digest blobs and index manifests.
        default_proc = self.run_script(env, "--ref", "refs/heads/main", "--keep", "1", "--now", now_iso)
        self.assertEqual(default_proc.returncode, 0, default_proc.stdout + default_proc.stderr)
        self.assertEqual(
            set(deleted_log.read_text(encoding="utf-8").splitlines()),
            {"9851", "9852", "9853", "9854", "9855"},
        )
        self.assertIn("family=buildkit-index: keeping 0 (0.0 MiB), pruning 2 (0.0 MiB)", default_proc.stdout)
        self.assertIn("family=buildkit-gha: keeping 0 (0.0 MiB), pruning 3 (1200.0 MiB)", default_proc.stdout)

        # Explicit 1024 MiB cap deduplicates index #1 -> keeps #2, and LRU-evicts oldest 400 MiB blob 9853
        # so remaining blobs (800 MiB) fit within 1024 MiB.
        deleted_log.write_text("", encoding="utf-8")
        proc = self.run_script(
            env, "--ref", "refs/heads/main", "--keep", "1", "--buildkit-max-mib", "1024", "--now", now_iso
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"9851", "9853"})
        self.assertIn("family=buildkit-index: keeping 1 (0.0 MiB), pruning 1 (0.0 MiB)", proc.stdout)
        self.assertIn("family=buildkit-gha: keeping 2 (800.0 MiB), pruning 1 (400.0 MiB)", proc.stdout)
        self.assertIn("buildkit budget exceeded in buildkit- (> 1024 MiB)", proc.stdout)

    def test_ord_tui_target_classification_and_pruning(self) -> None:
        mod = _prune_gha_target_caches
        self.assertIn("ord-tui-target", mod.FAMILY_ORDER)
        self.assertNotIn("ord-tui-target", mod.AGE_ONLY_FAMILIES)

        for key, expected in (
            (
                "ord-tui-target-Linux-X64-tc1-cfg1-lock1-prune1-mf1-2026-12-28",
                ("ord-tui-target", "ord-tui-target-Linux-X64"),
            ),
            (
                "ord-tui-target-macOS-ARM64-tc1-cfg1-lock1",
                ("ord-tui-target", "ord-tui-target-macOS-ARM64"),
            ),
        ):
            self.assertEqual(mod.classify_cache_key(key), expected, key)

        for unmanaged in (
            "ord-tui-target-Linux-X64",
            "ord-tui-target-UnknownOS-X64-abc",
            "ord-tui-other-Linux-X64-abc",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)

        caches = [
            self._cache_entry(
                9951,
                "refs/heads/main",
                "ord-tui-target-Linux-X64-tc1-cfg1-lock1-old",
                "2026-12-27T01:00:00Z",
                "2026-12-27T01:00:00Z",
                80_000_000,
            ),
            self._cache_entry(
                9952,
                "refs/heads/main",
                "ord-tui-target-Linux-X64-tc1-cfg1-lock1-new",
                "2026-12-28T01:00:00Z",
                "2026-12-28T01:00:00Z",
                82_000_000,
            ),
            self._cache_entry(
                9953,
                "refs/pull/950/merge",
                "ord-tui-target-Linux-X64-tc1-cfg1-lock1-pr-old",
                "2026-12-27T10:00:00Z",
                "2026-12-27T10:00:00Z",
                79_000_000,
            ),
            self._cache_entry(
                9954,
                "refs/pull/950/merge",
                "ord-tui-target-Linux-X64-tc1-cfg1-lock1-pr-new",
                "2026-12-28T00:00:00Z",
                "2026-12-28T00:00:00Z",
                81_000_000,
            ),
        ]
        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            keep=1,
            pr_states={950: "open"},
            now=mod.parse_iso_timestamp("2026-12-28T12:00:00Z"),
        )
        self.assertEqual({e["id"] for e in plan.kept}, {9952, 9954})
        self.assertEqual({a.entry["id"] for a in plan.to_delete}, {9951, 9953})
        reasons = {a.entry["id"]: a.reason for a in plan.to_delete}
        self.assertEqual(reasons[9951], "superseded in ord-tui-target-Linux-X64")
        self.assertIn("superseded on PR #950 in ord-tui-target-Linux-X64", reasons[9953])

        env, deleted_log = self.make_gh_stub(caches, pr_states={950: "open"})
        live = self.run_script(
            env,
            "--ref",
            "refs/heads/main",
            "--keep",
            "1",
            "--now",
            "2026-12-28T12:00:00Z",
        )
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"9951", "9953"})
        self.assertIn("family=ord-tui-target: keeping 1 (", live.stdout)

    def test_ord_replay_classification_main_pruning_and_immediate_pr_purge(self) -> None:
        mod = _prune_gha_target_caches
        self.assertIn("ord-replay", mod.FAMILY_ORDER)
        self.assertNotIn("ord-replay", mod.AGE_ONLY_FAMILIES)
        self.assertIn("ord-replay-", mod.PR_IMMEDIATE_PURGE_PREFIXES)

        for key, expected in (
            ("ord-replay-Linux-X64-abcdef012345", ("ord-replay", "ord-replay-Linux-X64")),
            ("ord-replay-Linux-X64-tc1-lock1-crates1", ("ord-replay", "ord-replay-Linux-X64")),
            ("ord-replay-Windows-X64-deadbeef", ("ord-replay", "ord-replay-Windows-X64")),
            ("ord-replay-macOS-ARM64-01234567", ("ord-replay", "ord-replay-macOS-ARM64")),
        ):
            self.assertEqual(mod.classify_cache_key(key), expected, key)

        for unmanaged in (
            "ord-replay-",
            "ord-replay-Linux-X64",
            "ord-replay-FreeBSD-X64-abc",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)

        caches = [
            # Linux X64 on main: 2 entries (keep newest 9962, delete superseded 9961)
            self._cache_entry(9961, "refs/heads/main", "ord-replay-Linux-X64-tc1-lock1-old", "2026-12-27T10:00:00Z", "2026-12-27T10:00:00Z", 16_000_000),
            self._cache_entry(9962, "refs/heads/main", "ord-replay-Linux-X64-newclosurehash", "2026-12-28T01:00:00Z", "2026-12-28T01:00:00Z", 16_500_000),
            # macOS ARM64 on main: independent OS/arch group -> kept
            self._cache_entry(9963, "refs/heads/main", "ord-replay-macOS-ARM64-newclosurehash", "2026-12-28T01:00:00Z", "2026-12-28T01:00:00Z", 17_000_000),
            # Open recent PR ord-replay entries -> immediately purged
            self._cache_entry(9964, "refs/pull/3947/merge", "ord-replay-Linux-X64-prhash1", "2026-12-28T11:00:00Z", "2026-12-28T11:00:00Z", 16_100_000),
            self._cache_entry(9965, "refs/pull/3947/merge", "ord-replay-Linux-X64-prhash2", "2026-12-28T11:30:00Z", "2026-12-28T11:30:00Z", 16_100_000),
        ]
        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            keep=1,
            pr_states={3947: "open"},
            now=mod.parse_iso_timestamp("2026-12-28T12:00:00Z"),
        )
        self.assertEqual({e["id"] for e in plan.kept}, {9962, 9963})
        self.assertEqual({a.entry["id"] for a in plan.to_delete}, {9961, 9964, 9965})
        reasons = {a.entry["id"]: a.reason for a in plan.to_delete}
        families = {a.entry["id"]: a.family for a in plan.to_delete}
        self.assertEqual(families[9961], "ord-replay")
        self.assertEqual(reasons[9961], "superseded in ord-replay-Linux-X64")
        self.assertEqual(families[9964], "stale-pr")
        self.assertEqual(reasons[9964], "PR ord-replay entry on PR #3947")
        self.assertEqual(families[9965], "stale-pr")
        self.assertEqual(reasons[9965], "PR ord-replay entry on PR #3947")

        env, deleted_log = self.make_gh_stub(caches, pr_states={3947: "open"})
        live = self.run_script(
            env,
            "--ref",
            "refs/heads/main",
            "--keep",
            "1",
            "--now",
            "2026-12-28T12:00:00Z",
        )
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        self.assertEqual(set(deleted_log.read_text(encoding="utf-8").splitlines()), {"9961", "9964", "9965"})
        self.assertIn("family=ord-replay: keeping 2 (", live.stdout)

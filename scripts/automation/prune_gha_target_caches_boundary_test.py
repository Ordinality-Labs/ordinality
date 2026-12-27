"""Tests for aws-lc-primitive-boundary, node-cache, and total footprint headroom warnings."""

from __future__ import annotations

import os
from unittest import mock

from scripts import prune_gha_target_caches as _prune_gha_target_caches


class PruneGhaTargetCachesBoundaryAndHeadroomMixin:
    def test_classify_and_prune_boundary_and_node_caches_on_main_and_open_prs(self) -> None:
        mod = _prune_gha_target_caches
        for key, expected in (
            (
                "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-src1",
                ("aws-lc-primitive-boundary", "aws-lc-primitive-boundary-Linux-X64"),
            ),
            (
                "aws-lc-primitive-boundary-macOS-ARM64-tc1-lock1-src1",
                ("aws-lc-primitive-boundary", "aws-lc-primitive-boundary-macOS-ARM64"),
            ),
            (
                "node-cache-Linux-X64-npm-lock1",
                ("node-cache", "node-cache-Linux-X64-npm"),
            ),
            (
                "node-cache-Windows-X64-pnpm-lock1",
                ("node-cache", "node-cache-Windows-X64-pnpm"),
            ),
        ):
            self.assertEqual(mod.classify_cache_key(key), expected)

        for unmanaged in (
            "aws-lc-primitive-boundary-Linux-X64",
            "aws-lc-primitive-boundary-Linux",
            "node-cache-Linux-X64-npm",
            "node-cache-Linux-X64",
            "rust-toolchain-Linux-X64-1.100.1",
            "mold-Linux-X64-2.40.4",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)

        for family in ("aws-lc-primitive-boundary", "node-cache"):
            self.assertIn(family, mod.FAMILY_ORDER)
            self.assertNotIn(family, mod.AGE_ONLY_FAMILIES)

        caches = [
            # Superseded boundary cache on main -> delete 9301, keep 9302
            self._cache_entry(
                9301,
                "refs/heads/main",
                "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-old",
                "2026-12-25T01:00:00Z",
                "2026-12-25T01:00:00Z",
                1_200_000,
            ),
            self._cache_entry(
                9302,
                "refs/heads/main",
                "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-new",
                "2026-12-26T01:00:00Z",
                "2026-12-26T01:00:00Z",
                1_300_000,
            ),
            # Superseded node-cache on main -> delete 9311, keep 9312
            self._cache_entry(
                9311,
                "refs/heads/main",
                "node-cache-Linux-X64-npm-oldlock",
                "2026-12-25T01:00:00Z",
                "2026-12-25T01:00:00Z",
                20_000_000,
            ),
            self._cache_entry(
                9312,
                "refs/heads/main",
                "node-cache-Linux-X64-npm-newlock",
                "2026-12-26T01:00:00Z",
                "2026-12-26T01:00:00Z",
                21_000_000,
            ),
            # Open PR deduplication for boundary cache -> delete 9321, keep 9322
            self._cache_entry(
                9321,
                "refs/pull/2391/merge",
                "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-pr-old",
                "2026-12-26T01:00:00Z",
                "2026-12-26T01:00:00Z",
                1_200_000,
            ),
            self._cache_entry(
                9322,
                "refs/pull/2391/merge",
                "aws-lc-primitive-boundary-Linux-X64-tc1-lock1-pr-new",
                "2026-12-26T05:00:00Z",
                "2026-12-26T05:00:00Z",
                1_250_000,
            ),
            # Open PR deduplication for node-cache -> delete 9331, keep 9332
            self._cache_entry(
                9331,
                "refs/pull/2391/merge",
                "node-cache-Linux-X64-npm-pr-old",
                "2026-12-26T01:00:00Z",
                "2026-12-26T01:00:00Z",
                20_000_000,
            ),
            self._cache_entry(
                9332,
                "refs/pull/2391/merge",
                "node-cache-Linux-X64-npm-pr-new",
                "2026-12-26T05:00:00Z",
                "2026-12-26T05:00:00Z",
                20_500_000,
            ),
            # Pinned tool cache on main must stay unmanaged and untouched
            self._cache_entry(
                9399,
                "refs/heads/main",
                "rust-toolchain-Linux-X64-1.100.1",
                "2026-11-01T00:00:00Z",
                "2026-11-01T00:00:00Z",
                300_000_000,
            ),
        ]
        now_iso = "2026-12-26T12:00:00Z"
        pr_states = {2391: "open"}
        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            keep=1,
            pr_states=pr_states,
            now=mod.parse_iso_timestamp(now_iso),
        )
        self.assertEqual({e["id"] for e in plan.kept}, {9302, 9312, 9322, 9332})
        self.assertEqual({a.entry["id"] for a in plan.to_delete}, {9301, 9311, 9321, 9331})
        self.assertEqual(
            {a.entry["id"] for a in plan.to_delete if a.family == "aws-lc-primitive-boundary"},
            {9301},
        )
        self.assertEqual(
            {a.entry["id"] for a in plan.to_delete if a.family == "node-cache"},
            {9311},
        )
        self.assertEqual(
            {a.entry["id"] for a in plan.to_delete if a.family == "stale-pr"},
            {9321, 9331},
        )

        stub_cfg, deleted_log = self.make_gh_stub(caches, pr_states=pr_states)
        proc = self.run_script(stub_cfg, "--ref", "refs/heads/main", "--keep", "1", "--now", now_iso)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("family=aws-lc-primitive-boundary: keeping 1 (", proc.stdout)
        self.assertIn("family=node-cache: keeping 1 (", proc.stdout)
        deleted_ids = {line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()}
        self.assertEqual(deleted_ids, {"9301", "9311", "9321", "9331"})

    def test_total_footprint_headroom_reporting_and_warn_total_mib(self) -> None:
        mib = 1024 * 1024
        caches = [
            # Unmanaged pinned tool cache (5000 MiB) + retained main cache (3500 MiB) + pruned main cache (1000 MiB)
            # Total = 9500 MiB, projected post-prune = 8500 MiB (> default 8192 MiB)
            self._cache_entry(
                9401,
                "refs/heads/main",
                "rust-toolchain-Linux-X64-1.100.1",
                "2026-12-20T00:00:00Z",
                "2026-12-26T00:00:00Z",
                5000 * mib,
            ),
            self._cache_entry(
                9402,
                "refs/heads/main",
                "rust-target-build-Linux-X64-tc1-lock1-old",
                "2026-12-25T00:00:00Z",
                "2026-12-25T00:00:00Z",
                1000 * mib,
            ),
            self._cache_entry(
                9403,
                "refs/heads/main",
                "rust-target-build-Linux-X64-tc1-lock1-new",
                "2026-12-26T00:00:00Z",
                "2026-12-26T00:00:00Z",
                3500 * mib,
            ),
        ]
        now_iso = "2026-12-26T12:00:00Z"
        stub_cfg, _ = self.make_gh_stub(caches)

        # Negative --warn-total-mib fails validation with exit code 2
        bad = self.run_script(stub_cfg, "--warn-total-mib", "-1", "--dry-run", "--now", now_iso)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("--warn-total-mib must be >= 0", bad.stderr)

        # Exceeding default 8192 MiB warns without changing exit code; no ::warning:: when GITHUB_ACTIONS unset
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}, clear=False):
            warn_local = self.run_script(stub_cfg, "--dry-run", "--now", now_iso)
        self.assertEqual(warn_local.returncode, 0, warn_local.stdout + warn_local.stderr)
        self.assertIn("total footprint 9500.0 MiB -> projected post-prune 8500.0 MiB / 10240 MiB", warn_local.stdout)
        self.assertIn("prune-gha-target-caches: warning: projected post-prune cache footprint", warn_local.stdout)
        self.assertNotIn("::warning", warn_local.stdout)

        # When GITHUB_ACTIONS=true, also emits ::warning:: annotation and still returns 0
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False):
            warn_gha = self.run_script(stub_cfg, "--dry-run", "--now", now_iso)
        self.assertEqual(warn_gha.returncode, 0, warn_gha.stdout + warn_gha.stderr)
        self.assertIn("::warning title=GitHub Actions cache headroom low::", warn_gha.stdout)

        # --warn-total-mib 0 disables warning cleanly even when GITHUB_ACTIONS=true
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False):
            disabled = self.run_script(stub_cfg, "--warn-total-mib", "0", "--dry-run", "--now", now_iso)
        self.assertEqual(disabled.returncode, 0, disabled.stdout + disabled.stderr)
        self.assertIn("total footprint 9500.0 MiB -> projected post-prune 8500.0 MiB / 10240 MiB", disabled.stdout)
        self.assertNotIn("warning:", disabled.stdout)
        self.assertNotIn("::warning", disabled.stdout)

        # Threshold above projected post-prune (8500 MiB <= 9000 MiB) emits no warning
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False):
            below = self.run_script(stub_cfg, "--warn-total-mib", "9000", "--dry-run", "--now", now_iso)
        self.assertEqual(below.returncode, 0, below.stdout + below.stderr)
        self.assertNotIn("warning:", below.stdout)
        self.assertNotIn("::warning", below.stdout)

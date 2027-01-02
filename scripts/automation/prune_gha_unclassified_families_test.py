"""Tests for the 7 newly classified cache families, superseded-only retention, and unclassified summary logging."""

from __future__ import annotations

from scripts import prune_gha_target_caches as _prune_gha_target_caches


class PruneGhaUnclassifiedFamiliesMixin:
    def test_classify_seven_new_cache_families_and_keep_excluded_unclassified(self) -> None:
        mod = _prune_gha_target_caches
        new_families = (
            "appliance-builder-base",
            "node-cache",
            "rust-toolchain",
            "playwright-chromium",
            "playwright-venv",
            "ci-tools",
            "homebrew-bash",
            "neovim",
        )
        for family in new_families:
            self.assertIn(family, mod.FAMILY_ORDER)
            self.assertNotIn(family, mod.AGE_ONLY_FAMILIES)
        for pinned_family in ("rust-toolchain", "playwright-chromium", "playwright-venv", "ci-tools", "homebrew-bash", "neovim"):
            self.assertIn(pinned_family, mod.SUPERSEDED_ONLY_FAMILIES)
        for standard_family in ("node-cache",):
            self.assertNotIn(standard_family, mod.SUPERSEDED_ONLY_FAMILIES)
        self.assertIn("appliance-builder-base", mod.RETIRED_FAMILIES)
        self.assertIn("appliance-builder-base-", mod.PR_IMMEDIATE_PURGE_PREFIXES)

        h1 = "a" * 64
        h2 = "b" * 64
        for key, expected in (
            (f"appliance-builder-base-Linux-X64-{h1}", ("appliance-builder-base", "appliance-builder-base-Linux-X64")),
            (f"appliance-builder-base-Linux-ARM64-{h2}", ("appliance-builder-base", "appliance-builder-base-Linux-ARM64")),
            (f"node-cache-Linux-X64-npm-{h1}", ("node-cache", "node-cache-Linux-X64-npm")),
            (f"node-cache-Linux-X64-vscode-npm-{h1}", ("node-cache", "node-cache-Linux-X64-vscode-npm")),
            (f"node-cache-Windows-X64-vscode-npm-{h1}", ("node-cache", "node-cache-Windows-X64-vscode-npm")),
            (f"node-cache-macOS-ARM64-vscode-npm-{h1}", ("node-cache", "node-cache-macOS-ARM64-vscode-npm")),
            (f"rust-toolchain-Linux-X64-{h1}", ("rust-toolchain", "rust-toolchain-Linux-X64")),
            (f"rust-toolchain-Linux-X64-{h1}-rust-analyzer", ("rust-toolchain", "rust-toolchain-Linux-X64-rust-analyzer")),
            (f"rust-toolchain-Windows-X64-{h2}-clippy-rust-analyzer", ("rust-toolchain", "rust-toolchain-Windows-X64-clippy-rust-analyzer")),
            ("rust-toolchain-macOS-ARM64-1.100.1", ("rust-toolchain", "rust-toolchain-macOS-ARM64")),
            ("playwright-chromium-Linux-X64-1.59.1", ("playwright-chromium", "playwright-chromium-Linux-X64")),
            ("playwright-venv-Linux-X64-py3.12-1.59.1", ("playwright-venv", "playwright-venv-Linux-X64")),
            ("ci-tools-Linux-X64-sccache-0.21.0-nextest-0.9.152-mold-3.0.0-deny-0.22.3", ("ci-tools", "ci-tools-Linux-X64")),
            ("ci-tools-Windows-X64-sccache-0.21.0-nextest-0.9.152-mold-3.0.0-deny-0.22.3", ("ci-tools", "ci-tools-Windows-X64")),
            ("ci-tools-macOS-ARM64-sccache-0.21.0-nextest-0.9.152-mold-3.0.0-deny-0.22.3", ("ci-tools", "ci-tools-macOS-ARM64")),
            ("homebrew-bash-macOS-ARM64-v1", ("homebrew-bash", "homebrew-bash-macOS-ARM64")),
            ("neovim-Linux-X64-v0.10.4", ("neovim", "neovim-Linux-X64")),
            ("neovim-Linux-X64-v0.10.4-95aaa8e89473", ("neovim", "neovim-Linux-X64")),
        ):
            self.assertEqual(mod.classify_cache_key(key), expected, key)

        for unmanaged in (
            "ord-verify-proof-toolchain-Linux-X64-tc1",
            "ord-verify-provenance-toolchain-Linux-X64-tc1",
            "mold-Linux-X64-3.0.0",
            "cargo-deny-Linux-X64-0.22.3",
            "gitleaks-cache-Linux-X64-8.24.3",
            "cargo-nextest-Linux-X64-0.9.152",
            "appliance-builder-base-Linux-X64",
            "appliance-builder-base-Linux-X64-",
            "node-cache-Linux-X64-npm",
            "node-cache-Linux-X64-npm-",
            "node-cache-Linux-X64-vscode-npm-",
            "node-cache-Linux-X64--hash1",
            "rust-toolchain-Linux-X64",
            "rust-toolchain-Linux-X64-",
            f"rust-toolchain-Linux-X64-{h1}-",
            f"rust-toolchain-Linux-X64-{h1}--rust-analyzer",
            "playwright-chromium-Linux-X64",
            "playwright-chromium-Linux-X64-",
            "playwright-venv-Linux-X64",
            "playwright-venv-Linux-X64-",
            "ci-tools-Linux-X64",
            "ci-tools-Linux-X64-",
            "homebrew-bash-macOS-ARM64",
            "homebrew-bash-macOS-ARM64-",
            "neovim-Linux-X64",
            "neovim-Linux-X64-",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)

    def test_prunes_superseded_and_enforces_superseded_only_vs_standard_age_policy(self) -> None:
        mod, mib = _prune_gha_target_caches, 1024 * 1024
        now_iso = "2027-01-01T12:00:00Z"
        h1, h2 = "1" * 64, "2" * 64
        caches = [
            # appliance-builder-base: retired family -> all entries purged regardless of age or keep
            self._cache_entry(10101, "refs/heads/main", f"appliance-builder-base-Linux-X64-{h1}", "2026-12-31T01:00:00Z", "2026-12-31T01:00:00Z", 637 * mib),
            self._cache_entry(10102, "refs/heads/main", f"appliance-builder-base-Linux-X64-{h2}", "2027-01-01T01:00:00Z", "2027-01-01T01:00:00Z", 637 * mib),
            self._cache_entry(10103, "refs/heads/main", f"appliance-builder-base-Linux-ARM64-{h1}", "2026-12-20T01:00:00Z", "2026-12-20T01:00:00Z", 600 * mib),
            # node-cache: npm and vscode-npm stay separate; superseded & stale entries are deleted
            self._cache_entry(10201, "refs/heads/main", f"node-cache-Linux-X64-npm-{h1}", "2026-12-31T01:00:00Z", "2026-12-31T01:00:00Z", 20 * mib),
            self._cache_entry(10202, "refs/heads/main", f"node-cache-Linux-X64-npm-{h2}", "2027-01-01T01:00:00Z", "2027-01-01T01:00:00Z", 20 * mib),
            self._cache_entry(10203, "refs/heads/main", f"node-cache-Linux-X64-vscode-npm-{h1}", "2026-12-31T01:00:00Z", "2026-12-31T01:00:00Z", 25 * mib),
            self._cache_entry(10204, "refs/heads/main", f"node-cache-Linux-X64-vscode-npm-{h2}", "2027-01-01T01:00:00Z", "2027-01-01T01:00:00Z", 25 * mib),
            self._cache_entry(10205, "refs/heads/main", f"node-cache-Windows-X64-npm-{h1}", "2026-12-20T01:00:00Z", "2026-12-20T01:00:00Z", 20 * mib),
            # rust-toolchain: base vs rust-analyzer stay separate; superseded deleted, 60-day-old single entry kept
            self._cache_entry(10301, "refs/heads/main", f"rust-toolchain-Linux-X64-{h1}", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 180 * mib),
            self._cache_entry(10302, "refs/heads/main", f"rust-toolchain-Linux-X64-{h2}", "2026-11-10T01:00:00Z", "2026-11-10T01:00:00Z", 180 * mib),
            self._cache_entry(10303, "refs/heads/main", f"rust-toolchain-Linux-X64-{h1}-rust-analyzer", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 210 * mib),
            self._cache_entry(10304, "refs/heads/main", f"rust-toolchain-Linux-X64-{h2}-rust-analyzer", "2026-11-10T01:00:00Z", "2026-11-10T01:00:00Z", 210 * mib),
            # Pinned tool/runtime families: 60-day-old single entries are NOT expired; superseded entries ARE deleted
            self._cache_entry(10401, "refs/heads/main", "playwright-chromium-Linux-X64-1.58.0", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 290 * mib),
            self._cache_entry(10402, "refs/heads/main", "playwright-chromium-Linux-X64-1.59.1", "2026-11-10T01:00:00Z", "2026-11-10T01:00:00Z", 292 * mib),
            self._cache_entry(10501, "refs/heads/main", "playwright-venv-Linux-X64-py3.12-1.58.0", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 50 * mib),
            self._cache_entry(10502, "refs/heads/main", "playwright-venv-Linux-X64-py3.12-1.59.1", "2026-11-10T01:00:00Z", "2026-11-10T01:00:00Z", 51 * mib),
            self._cache_entry(10601, "refs/heads/main", "ci-tools-Linux-X64-sccache-0.20.0-nextest-0.9.150-mold-3.0.0-deny-0.22.3", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 35 * mib),
            self._cache_entry(10602, "refs/heads/main", "ci-tools-Linux-X64-sccache-0.21.0-nextest-0.9.152-mold-3.0.0-deny-0.22.3", "2026-11-10T01:00:00Z", "2026-11-10T01:00:00Z", 35 * mib),
            self._cache_entry(10701, "refs/heads/main", "homebrew-bash-macOS-ARM64-v1", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 4 * mib),
            self._cache_entry(10702, "refs/heads/main", "homebrew-bash-macOS-ARM64-v2", "2026-11-10T01:00:00Z", "2026-11-10T01:00:00Z", 4 * mib),
            self._cache_entry(10751, "refs/heads/main", "neovim-Linux-X64-v0.10.4", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 11 * mib),
            self._cache_entry(10752, "refs/heads/main", "neovim-Linux-X64-v0.10.4-95aaa8e89473", "2026-11-10T01:00:00Z", "2026-11-10T01:00:00Z", 11 * mib),
            # Excluded toolchain caches remain unclassified and untouched even when 60 days old with duplicates
            self._cache_entry(10801, "refs/heads/main", "ord-verify-proof-toolchain-Linux-X64-tc1", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 200 * mib),
            self._cache_entry(10802, "refs/heads/main", "ord-verify-provenance-toolchain-Linux-X64-tc1", "2026-11-01T01:00:00Z", "2026-11-01T01:00:00Z", 200 * mib),
        ]

        plan = mod.plan_cache_pruning(
            caches,
            target_ref="refs/heads/main",
            keep=1,
            main_max_age_days=5,
            now=mod.parse_iso_timestamp(now_iso),
        )
        self.assertEqual(
            {e["id"] for e in plan.kept},
            {10202, 10204, 10302, 10304, 10402, 10502, 10602, 10702, 10752},
        )
        self.assertEqual(
            {a.entry["id"] for a in plan.to_delete},
            {10101, 10102, 10103, 10201, 10203, 10205, 10301, 10303, 10401, 10501, 10601, 10701, 10751},
        )
        reasons = {a.entry["id"]: a.reason for a in plan.to_delete}
        for retired_id in (10101, 10102, 10103):
            self.assertIn("retired appliance-builder-base cache family", reasons[retired_id])
        self.assertEqual(reasons[10201], "superseded in node-cache-Linux-X64-npm")
        self.assertEqual(reasons[10203], "superseded in node-cache-Linux-X64-vscode-npm")
        self.assertIn("stale main cache in node-cache-Windows-X64-npm", reasons[10205])
        self.assertEqual(reasons[10301], "superseded in rust-toolchain-Linux-X64")
        self.assertEqual(reasons[10303], "superseded in rust-toolchain-Linux-X64-rust-analyzer")
        self.assertEqual(reasons[10751], "superseded in neovim-Linux-X64")
        self.assertEqual(plan.unclassified_count, 2)
        self.assertEqual(plan.unclassified_bytes, 400 * mib)

        # CLI dry-run logs per-family summaries and remaining unclassified total
        cfg, deleted_log = self.make_gh_stub(caches)
        dry = self.run_script(cfg, "--ref", "refs/heads/main", "--keep", "1", "--dry-run", "--now", now_iso)
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        for token in (
            "family=appliance-builder-base: keeping 0 (0.0 MiB), pruning 3 (",
            "family=node-cache: keeping 2 (",
            "family=rust-toolchain: keeping 2 (",
            "family=playwright-chromium: keeping 1 (",
            "family=playwright-venv: keeping 1 (",
            "family=ci-tools: keeping 1 (",
            "family=homebrew-bash: keeping 1 (",
            "family=neovim: keeping 1 (",
            "unclassified on refs/heads/main: 2 (400.0 MiB)",
        ):
            self.assertIn(token, dry.stdout)
        for excluded_id in (10801, 10802):
            self.assertNotIn(f"id={excluded_id}", dry.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

    def test_snapshot_2027_01_01_dry_run_classifies_all_15_and_prunes_superseded_vscode_npm(self) -> None:
        mib = 1024 * 1024
        now_iso = "2027-01-01T02:04:00Z"
        # Models the 15 previously unclassified refs/heads/main entries from run 53071095795
        # totaling 1,704.27 MiB, including 2 superseded node-cache-*-vscode-npm-* entries (50.79 MiB).
        caches = [
            # appliance-builder-base (1 entry, 637.34 MiB)
            self._cache_entry(20001, "refs/heads/main", f"appliance-builder-base-Linux-X64-{'a' * 64}", "2026-12-31T20:00:00Z", "2027-01-01T01:50:00Z", round(637.34 * mib)),
            # rust-toolchain (3 entries across Linux/Windows/macOS, 517.62 MiB total; 20 days old -> kept!)
            self._cache_entry(20002, "refs/heads/main", f"rust-toolchain-Linux-X64-{'b' * 64}", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(175.00 * mib)),
            self._cache_entry(20003, "refs/heads/main", f"rust-toolchain-Windows-X64-{'b' * 64}", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(182.62 * mib)),
            self._cache_entry(20004, "refs/heads/main", f"rust-toolchain-macOS-ARM64-{'b' * 64}", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(160.00 * mib)),
            # playwright-chromium (1 entry, 292.86 MiB; 20 days old -> kept!)
            self._cache_entry(20005, "refs/heads/main", "playwright-chromium-Linux-X64-1.59.1", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(292.86 * mib)),
            # playwright-venv (1 entry, 51.05 MiB; 20 days old -> kept!)
            self._cache_entry(20006, "refs/heads/main", "playwright-venv-Linux-X64-py3.12-1.59.1", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(51.05 * mib)),
            # ci-tools (3 entries across Linux/Windows/macOS, 75.49 MiB total; 20 days old -> kept!)
            self._cache_entry(20007, "refs/heads/main", "ci-tools-Linux-X64-sccache-0.21.0-nextest-0.9.152-mold-3.0.0-deny-0.22.3", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(35.00 * mib)),
            self._cache_entry(20008, "refs/heads/main", "ci-tools-Windows-X64-sccache-0.21.0-nextest-0.9.152-mold-3.0.0-deny-0.22.3", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(22.49 * mib)),
            self._cache_entry(20009, "refs/heads/main", "ci-tools-macOS-ARM64-sccache-0.21.0-nextest-0.9.152-mold-3.0.0-deny-0.22.3", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(18.00 * mib)),
            # homebrew-bash (1 entry, 4.56 MiB; 20 days old -> kept!)
            self._cache_entry(20010, "refs/heads/main", "homebrew-bash-macOS-ARM64-v1", "2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", round(4.56 * mib)),
            # node-cache (5 entries, 125.33 MiB total: 1 npm + 2 Linux vscode-npm + 2 macOS vscode-npm; 2 superseded = 50.79 MiB)
            self._cache_entry(20011, "refs/heads/main", f"node-cache-Linux-X64-npm-{'c' * 64}", "2026-12-31T10:00:00Z", "2027-01-01T01:00:00Z", round(23.75 * mib)),
            self._cache_entry(20012, "refs/heads/main", f"node-cache-Linux-X64-vscode-npm-{'d' * 64}", "2026-12-30T10:00:00Z", "2026-12-30T10:00:00Z", round(25.40 * mib)),
            self._cache_entry(20013, "refs/heads/main", f"node-cache-Linux-X64-vscode-npm-{'e' * 64}", "2026-12-31T23:00:00Z", "2027-01-01T01:00:00Z", round(25.40 * mib)),
            self._cache_entry(20014, "refs/heads/main", f"node-cache-macOS-ARM64-vscode-npm-{'d' * 64}", "2026-12-30T10:00:00Z", "2026-12-30T10:00:00Z", round(25.39 * mib)),
            self._cache_entry(20015, "refs/heads/main", f"node-cache-macOS-ARM64-vscode-npm-{'e' * 64}", "2026-12-31T23:00:00Z", "2027-01-01T01:00:00Z", round(25.39 * mib)),
        ]

        cfg, deleted_log = self.make_gh_stub(caches)
        dry = self.run_script(cfg, "--ref", "refs/heads/main", "--keep", "1", "--dry-run", "--now", now_iso)
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("unclassified on refs/heads/main: 0 (0.0 MiB)", dry.stdout)
        self.assertIn("family=appliance-builder-base: keeping 0 (0.0 MiB), pruning 1 (637.3 MiB)", dry.stdout)
        self.assertIn("family=node-cache: keeping 3 (74.5 MiB), pruning 2 (50.8 MiB)", dry.stdout)
        self.assertIn("[dry-run] would delete id=20001", dry.stdout)
        self.assertIn("[dry-run] would delete id=20012", dry.stdout)
        self.assertIn("[dry-run] would delete id=20014", dry.stdout)
        for kept_id in (20002, 20003, 20004, 20005, 20006, 20007, 20008, 20009, 20010, 20011, 20013, 20015):
            self.assertNotIn(f"id={kept_id}", dry.stdout)
        self.assertEqual(deleted_log.read_text(encoding="utf-8").strip(), "")

    def test_stale_head_grace_and_high_water_apply_to_new_families(self) -> None:
        head_old, head_new = "a" * 40, "b" * 40
        now_iso = "2027-01-01T12:00:00Z"
        mib = 1024 * 1024
        caches = [
            # Recent superseded node-cache (3m old -> protected inside 10m grace window)
            self._cache_entry(21001, "refs/heads/main", f"node-cache-Linux-X64-vscode-npm-{'1' * 64}", "2027-01-01T11:57:00Z", "2027-01-01T11:57:00Z", 637 * mib),
            self._cache_entry(21002, "refs/heads/main", f"node-cache-Linux-X64-vscode-npm-{'2' * 64}", "2027-01-01T11:59:00Z", "2027-01-01T11:59:00Z", 637 * mib),
            # Unclassified excluded cache -> count preserved through stale-head filter
            self._cache_entry(21003, "refs/heads/main", "ord-verify-proof-toolchain-Linux-X64-tc1", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", 200 * mib),
        ]

        # Below high-water threshold: recent superseded appliance tarball is protected
        grace_cfg, grace_deleted = self.make_gh_stub(caches, git_ref_response=(0, head_new + "\n", ""))
        grace_proc = self.run_script(
            grace_cfg, "--ref", "refs/heads/main", "--keep", "1",
            "--expected-head", head_old, "--now", now_iso,
        )
        self.assertEqual(grace_proc.returncode, 0, grace_proc.stdout + grace_proc.stderr)
        self.assertIn("protected 1 recent superseded cache(s)", grace_proc.stdout)
        self.assertIn("unclassified on refs/heads/main: 1 (200.0 MiB)", grace_proc.stdout)
        self.assertEqual(grace_deleted.read_text(encoding="utf-8").strip(), "")

        # Above high-water threshold (1024 MiB < 1474 MiB): recent superseded appliance tarball is pruned
        hw_cfg, hw_deleted = self.make_gh_stub(caches, git_ref_response=(0, head_new + "\n", ""))
        hw_proc = self.run_script(
            hw_cfg, "--ref", "refs/heads/main", "--keep", "1",
            "--expected-head", head_old, "--stale-head-high-water-mib", "1024", "--now", now_iso,
        )
        self.assertEqual(hw_proc.returncode, 0, hw_proc.stdout + hw_proc.stderr)
        self.assertIn("high-water threshold exceeded", hw_proc.stdout)
        self.assertEqual(hw_deleted.read_text(encoding="utf-8").splitlines(), ["21001"])

    def test_classify_and_prune_scip_artifact_and_ts_node_modules_caches(self) -> None:
        mod = _prune_gha_target_caches
        for family in ("scip-artifact", "scip-ts-node-modules"):
            self.assertIn(family, mod.FAMILY_ORDER)
            self.assertNotIn(family, mod.AGE_ONLY_FAMILIES)
            self.assertNotIn(family, mod.SUPERSEDED_ONLY_FAMILIES)

        h1, h2 = "a" * 64, "b" * 64
        for key, expected in (
            (f"scip-artifact-rust-root-Linux-X64-{h1}", ("scip-artifact", "scip-artifact-rust-root-Linux-X64")),
            (f"scip-artifact-rust-ord-mcp-Linux-X64-{h1}", ("scip-artifact", "scip-artifact-rust-ord-mcp-Linux-X64")),
            (f"scip-artifact-python-Linux-X64-{h1}", ("scip-artifact", "scip-artifact-python-Linux-X64")),
            (f"scip-artifact-ts-pulumi-policy-Linux-X64-{h1}", ("scip-artifact", "scip-artifact-ts-pulumi-policy-Linux-X64")),
            (f"scip-artifact-js-repo-Linux-X64-{h1}", ("scip-artifact", "scip-artifact-js-repo-Linux-X64")),
            (f"scip-ts-node-modules-ts-vscode-Linux-X64-node22-{h1}", ("scip-ts-node-modules", "scip-ts-node-modules-ts-vscode-Linux-X64")),
            (f"scip-ts-node-modules-ts-pulumi-Linux-X64-node22-{h1}", ("scip-ts-node-modules", "scip-ts-node-modules-ts-pulumi-Linux-X64")),
            (f"scip-ts-node-modules-ts-pulumi-policy-Linux-X64-node22-{h1}", ("scip-ts-node-modules", "scip-ts-node-modules-ts-pulumi-policy-Linux-X64")),
        ):
            self.assertEqual(mod.classify_cache_key(key), expected, key)

        for unmanaged in (
            "scip-artifact-rust-root-Linux-X64",
            "scip-artifact-rust-root-Linux-X64-",
            f"scip-artifact-Linux-X64-{h1}",
            f"scip-artifact--Linux-X64-{h1}",
            "scip-ts-node-modules-ts-vscode-Linux-X64",
            "scip-ts-node-modules-ts-vscode-Linux-X64-",
            f"scip-ts-node-modules-Linux-X64-node22-{h1}",
        ):
            self.assertIsNone(mod.classify_cache_key(unmanaged), unmanaged)

        caches = [
            self._cache_entry(22001, "refs/heads/main", f"scip-artifact-rust-root-Linux-X64-{h1}", "2027-01-01T01:00:00Z", "2027-01-01T01:00:00Z", 40_000_000),
            self._cache_entry(22002, "refs/heads/main", f"scip-artifact-rust-root-Linux-X64-{h2}", "2027-01-01T02:00:00Z", "2027-01-01T02:00:00Z", 41_000_000),
            self._cache_entry(22003, "refs/heads/main", f"scip-artifact-python-Linux-X64-{h1}", "2027-01-01T01:00:00Z", "2027-01-01T01:00:00Z", 5_000_000),
            self._cache_entry(22004, "refs/heads/main", f"scip-artifact-python-Linux-X64-{h2}", "2027-01-01T02:00:00Z", "2027-01-01T02:00:00Z", 5_100_000),
            self._cache_entry(22011, "refs/heads/main", f"scip-ts-node-modules-ts-vscode-Linux-X64-node22-{h1}", "2027-01-01T01:00:00Z", "2027-01-01T01:00:00Z", 60_000_000),
            self._cache_entry(22012, "refs/heads/main", f"scip-ts-node-modules-ts-vscode-Linux-X64-node22-{h2}", "2027-01-01T02:00:00Z", "2027-01-01T02:00:00Z", 61_000_000),
            self._cache_entry(22013, "refs/heads/main", f"scip-ts-node-modules-ts-pulumi-Linux-X64-node22-{h1}", "2027-01-01T01:00:00Z", "2027-01-01T01:00:00Z", 70_000_000),
        ]
        now_iso = "2027-01-01T12:00:00Z"
        plan = mod.plan_cache_pruning(caches, target_ref="refs/heads/main", keep=1, now=mod.parse_iso_timestamp(now_iso))
        self.assertEqual({e["id"] for e in plan.kept}, {22002, 22004, 22012, 22013})
        self.assertEqual({a.entry["id"] for a in plan.to_delete}, {22001, 22003, 22011})
        self.assertEqual({a.entry["id"] for a in plan.to_delete if a.family == "scip-artifact"}, {22001, 22003})
        self.assertEqual({a.entry["id"] for a in plan.to_delete if a.family == "scip-ts-node-modules"}, {22011})

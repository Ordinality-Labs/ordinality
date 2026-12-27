"""Single-pass should_save emission tests for scripts/prune-target-cache.py."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path


def _set_mtime(path: Path, ts: float) -> None:
    os.utime(path, (ts, ts))


class PruneTargetCacheShouldSaveMixin:
    def _write_should_save_marker(self, root: Path, build_start: float) -> Path:
        marker = root / "marker.json"
        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": False}) + "\n",
            encoding="utf-8",
        )
        return marker

    def _write_should_save_active_units(self, root: Path, *hashes: str) -> Path:
        units = root / "active-units.jsonl"
        units.write_text("\n".join(hashes) + "\n", encoding="utf-8")
        return units

    def _build_should_save_fixture(self, root: Path, old_ts: float) -> tuple[Path, str, str]:
        target = root / "target"
        active_hash = "0123456789abcdef"
        stale_hash = "fedcba9876543210"

        modern_active = target / "debug" / "build" / "demo_pkg" / active_hash / "out"
        modern_active.mkdir(parents=True)
        modern_file = modern_active / "artifact.o"
        modern_file.write_bytes(b"modern-active")
        _set_mtime(modern_file, old_ts)

        modern_stale = target / "debug" / "build" / "demo_pkg" / stale_hash / "out"
        modern_stale.mkdir(parents=True)
        stale_file = modern_stale / "stale.o"
        stale_file.write_bytes(b"modern-stale")
        _set_mtime(stale_file, old_ts)

        fp_active = target / "debug" / ".fingerprint" / f"demo_pkg-{active_hash}"
        fp_active.mkdir(parents=True)
        fp_file = fp_active / "lib-demo_pkg"
        fp_file.write_bytes(b"fp")
        _set_mtime(fp_file, old_ts)

        classic_build = target / "debug" / "build" / f"demo_pkg-{active_hash}"
        classic_build.mkdir(parents=True)
        cb_file = classic_build / "output"
        cb_file.write_bytes(b"cb")
        _set_mtime(cb_file, old_ts)

        deps_dir = target / "debug" / "deps"
        deps_dir.mkdir(parents=True)
        dep_file = deps_dir / f"libdemo_pkg-{active_hash}.rlib"
        dep_file.write_bytes(b"rlib")
        _set_mtime(dep_file, old_ts)

        return target, active_hash, stale_hash

    def test_unchanged_target_tree_emits_should_save_false(self) -> None:
        now = time.time()
        target, active_hash, stale_hash = self._build_should_save_fixture(self.tmp_root, old_ts=now - 300.0)
        marker = self._write_should_save_marker(self.tmp_root, build_start=now)
        units = self._write_should_save_active_units(self.tmp_root, active_hash)
        gh_out = self.tmp_root / "github_output.txt"
        prefix = "rust-target-build-Windows-X64-tc-lock-pruner-"

        proc = self.run_script(
            "--target", str(target),
            "--marker", str(marker),
            "--active-units", str(units),
            f"--cache-matched-key={prefix}manifest-2026-12-26",
            f"--cache-key-prefix={prefix}",
            f"--github-output={gh_out}",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "should_save=false")
        self.assertIn("skipping Save target cache", proc.stdout)
        self.assertFalse((target / "debug" / "build" / "demo_pkg" / stale_hash).exists())

    def test_rebuilt_artifact_in_deps_build_or_fingerprint_emits_should_save_true(self) -> None:
        now = time.time()
        prefix = "rust-target-FaultTests-Windows-X64-tc-lock-pruner-"

        for sub_case in ("modern_build", "classic_build", "fingerprint", "deps"):
            with self.subTest(sub_case=sub_case):
                case_dir = self.tmp_root / sub_case
                case_dir.mkdir()
                target, active_hash, _ = self._build_should_save_fixture(case_dir, old_ts=now - 300.0)
                marker = self._write_should_save_marker(case_dir, build_start=now)
                units = self._write_should_save_active_units(case_dir, active_hash)
                gh_out = case_dir / "github_output.txt"

                if sub_case == "modern_build":
                    rebuilt = target / "debug" / "build" / "demo_pkg" / active_hash / "out" / "artifact.o"
                elif sub_case == "classic_build":
                    rebuilt = target / "debug" / "build" / f"demo_pkg-{active_hash}" / "output"
                elif sub_case == "fingerprint":
                    rebuilt = target / "debug" / ".fingerprint" / f"demo_pkg-{active_hash}" / "lib-demo_pkg"
                else:
                    rebuilt = target / "debug" / "deps" / f"libdemo_pkg-{active_hash}.rlib"
                _set_mtime(rebuilt, now + 5.0)

                proc = self.run_script(
                    "--target", str(target),
                    "--marker", str(marker),
                    "--active-units", str(units),
                    f"--cache-matched-key={prefix}manifest-2026-12-26",
                    f"--cache-key-prefix={prefix}",
                    f"--github-output={gh_out}",
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "should_save=true")

    def test_cold_cache_or_prefix_mismatch_or_missing_marker_emits_should_save_true(self) -> None:
        now = time.time()
        target, active_hash, _ = self._build_should_save_fixture(self.tmp_root, old_ts=now - 300.0)
        marker = self._write_should_save_marker(self.tmp_root, build_start=now)
        units = self._write_should_save_active_units(self.tmp_root, active_hash)
        prefix = "rust-target-build-Windows-X64-tc-lock-pruner-"

        cases = [
            ("cold_cache", marker, "", prefix),
            ("prefix_mismatch", marker, "rust-target-build-Windows-X64-tc-oldlock-", prefix),
            ("missing_marker", self.tmp_root / "no-marker.json", f"{prefix}manifest-2026-12-26", prefix),
        ]
        for label, case_marker, matched_key, key_prefix in cases:
            with self.subTest(label=label):
                gh_out = self.tmp_root / f"gh-{label}.txt"
                proc = self.run_script(
                    "--target", str(target),
                    "--marker", str(case_marker),
                    "--active-units", str(units),
                    f"--cache-matched-key={matched_key}",
                    f"--cache-key-prefix={key_prefix}",
                    f"--github-output={gh_out}",
                    "--dry-run",
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "should_save=true")

    def test_missing_target_dir_still_emits_should_save(self) -> None:
        now = time.time()
        marker = self._write_should_save_marker(self.tmp_root, build_start=now)
        prefix = "rust-target-build-Windows-X64-tc-lock-pruner-"
        missing_target = self.tmp_root / "missing-target"

        gh_out_warm = self.tmp_root / "gh-missing-warm.txt"
        proc_warm = self.run_script(
            "--target", str(missing_target),
            "--marker", str(marker),
            f"--cache-matched-key={prefix}manifest-2026-12-26",
            f"--cache-key-prefix={prefix}",
            f"--github-output={gh_out_warm}",
        )
        self.assertEqual(proc_warm.returncode, 0, proc_warm.stdout + proc_warm.stderr)
        self.assertEqual(gh_out_warm.read_text(encoding="utf-8").strip(), "should_save=false")

        gh_out_cold = self.tmp_root / "gh-missing-cold.txt"
        proc_cold = self.run_script(
            "--target", str(missing_target),
            "--marker", str(marker),
            "--cache-matched-key=",
            f"--cache-key-prefix={prefix}",
            f"--github-output={gh_out_cold}",
        )
        self.assertEqual(proc_cold.returncode, 0, proc_cold.stdout + proc_cold.stderr)
        self.assertEqual(gh_out_cold.read_text(encoding="utf-8").strip(), "should_save=true")

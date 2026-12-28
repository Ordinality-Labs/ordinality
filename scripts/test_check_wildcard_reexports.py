#!/usr/bin/env python3
"""Unit tests for scripts/check-wildcard-reexports.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "check-wildcard-reexports.py"

ENV_WILDCARD_REEXPORTS_RECEIPT = "ORD_WILDCARD_REEXPORTS_RECEIPT"
ENV_WILDCARD_REEXPORTS_RC_PATH = "ORD_WILDCARD_REEXPORTS_RC_PATH"
RECEIPT_WAIT_TIMEOUT_SECS = 120.0
RECEIPT_POLL_INTERVAL_SECS = 0.05


def _env_path(var_name: str) -> Path | None:
    raw = os.environ.get(var_name, "").strip()
    return Path(raw) if raw else None


def _wait_for_receipt(
    receipt_path: Path,
    rc_path: Path | None,
    timeout_secs: float = RECEIPT_WAIT_TIMEOUT_SECS,
) -> None:
    """Wait for the standalone wildcard_reexports step to write its receipt or `.rc` file."""
    if receipt_path.is_file() or rc_path is None:
        return
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if receipt_path.is_file() or rc_path.is_file():
            return
        time.sleep(RECEIPT_POLL_INTERVAL_SECS)


from scripts import check_wildcard_reexports as CHECKER


class CheckWildcardReexportsTests(unittest.TestCase):
    def _validate_receipt(
        self,
        receipt_path: Path,
        *,
        workspace_root: Path = ROOT,
        expected_file_count: int | None = None,
    ) -> None:
        self.assertTrue(
            receipt_path.is_file(),
            msg=(
                f"CI wildcard-reexports receipt missing at {receipt_path}; "
                "refusing to skip full-repo wildcard import check"
            ),
        )
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.fail(f"failed to parse CI wildcard-reexports receipt {receipt_path}: {exc}")

        self.assertIsInstance(receipt, dict, "CI wildcard-reexports receipt must be a JSON object")
        self.assertEqual(receipt.get("schema_version"), CHECKER.RECEIPT_SCHEMA_VERSION)
        self.assertEqual(receipt.get("status"), "ok")
        raw_root = receipt.get("workspace_root")
        self.assertIsInstance(raw_root, str)
        self.assertEqual(Path(raw_root).resolve(), workspace_root.resolve())
        scanned_count = receipt.get("scanned_file_count")
        self.assertIsInstance(scanned_count, int)
        self.assertNotIsInstance(scanned_count, bool)
        self.assertGreater(scanned_count, 0)
        if expected_file_count is not None:
            self.assertEqual(scanned_count, expected_file_count)

    def test_rejects_production_pub_use_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "lib.rs"
            path.parent.mkdir(parents=True)
            path.write_text("pub use crate::inner::*;\n", encoding="utf-8")
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":1:", violations[0])
            self.assertIn("pub use crate::inner::*;", violations[0])

    def test_rejects_production_non_public_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "helper.rs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "use super::*;\n"
                "use crate::inner::*;\n",
                encoding="utf-8",
            )
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 2)
            self.assertIn(":1:", violations[0])
            self.assertIn("use super::*;", violations[0])
            self.assertIn("disallowed in production code", violations[0])
            self.assertIn(":2:", violations[1])
            self.assertIn("use crate::inner::*;", violations[1])

    def test_inner_cfg_test_attribute_enables_test_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_path = Path(tmp) / "crates" / "demo" / "src" / "prop_helper.rs"
            ok_path.parent.mkdir(parents=True)
            ok_path.write_text(
                "#![cfg(test)]\n"
                "use super::*;\n"
                "use proptest::prelude::*;\n",
                encoding="utf-8",
            )
            self.assertEqual(CHECKER.check_file(ok_path), [])

            bad_path = Path(tmp) / "crates" / "demo" / "src" / "bad_prop_helper.rs"
            bad_path.write_text(
                "#![cfg(test)]\n"
                "use super::super::*;\n",
                encoding="utf-8",
            )
            violations = CHECKER.check_file(bad_path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":2:", violations[0])
            self.assertIn("disallowed in test code", violations[0])

            mod_block_path = Path(tmp) / "crates" / "demo" / "src" / "inline_inner.rs"
            mod_block_path.write_text(
                "mod inner_tests {\n"
                "    #![cfg(test)]\n"
                "    use super::*;\n"
                "}\n"
                "use super::*;\n",
                encoding="utf-8",
            )
            mod_violations = CHECKER.check_file(mod_block_path)
            self.assertEqual(len(mod_violations), 1)
            self.assertIn(":5:", mod_violations[0])
            self.assertIn("disallowed in production code", mod_violations[0])

    def test_rejects_test_target_cross_module_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "tests" / "integration.rs"
            path.parent.mkdir(parents=True)
            path.write_text("use pqvcs_cli::ops::*;\n", encoding="utf-8")
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":1:", violations[0])
            self.assertIn("pqvcs_cli::ops::*", violations[0])

    def test_rejects_cfg_test_cross_module_wildcard_but_allows_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "foo.rs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    use proptest::prelude::*;\n"
                "    use super::super::*;\n"
                "}\n",
                encoding="utf-8",
            )
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":5:", violations[0])
            self.assertIn("super::super::*", violations[0])

    def test_allows_super_and_proptest_in_test_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "tests.rs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "use super::*;\n"
                "use proptest::prelude::*;\n",
                encoding="utf-8",
            )
            self.assertEqual(CHECKER.check_file(path), [])

    def test_cli_receipt_path_writes_on_success_and_clears_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            receipt = tmp_dir / "wildcard-reexports.json"
            good = tmp_dir / "crates" / "demo" / "src" / "lib.rs"
            good.parent.mkdir(parents=True)
            good.write_text("pub use crate::inner::Item;\n", encoding="utf-8")
            bad = tmp_dir / "crates" / "demo" / "src" / "bad.rs"
            bad.write_text("pub use crate::inner::*;\n", encoding="utf-8")

            # --receipt-path cannot be combined with explicit paths.
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_combined = CHECKER.main(["--receipt-path", str(receipt), str(good)])
            self.assertEqual(rc_combined, 2)
            self.assertFalse(receipt.exists())

            # Clean scan writes a valid receipt.
            stdout_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "iter_rust_files", return_value=[good]),
                contextlib.redirect_stdout(stdout_buf),
            ):
                rc_ok = CHECKER.main(["--receipt-path", str(receipt)])
            self.assertEqual(rc_ok, 0)
            self._validate_receipt(receipt, expected_file_count=1)

            # Failing scan unlinks any stale receipt and writes no new receipt.
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "iter_rust_files", return_value=[bad]),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_bad = CHECKER.main(["--receipt-path", str(receipt)])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(receipt.exists())

    def test_ci_receipt_reuse_and_fail_closed_validation(self) -> None:
        expected_count = len(CHECKER.iter_rust_files([]))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            valid = tmp_dir / "valid.json"
            valid.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(ROOT),
                        "scanned_file_count": expected_count,
                    }
                ),
                encoding="utf-8",
            )
            missing = tmp_dir / "missing.json"
            bad_root = tmp_dir / "bad-root.json"
            bad_root.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(tmp_dir),
                        "scanned_file_count": expected_count,
                    }
                ),
                encoding="utf-8",
            )
            bad_count = tmp_dir / "bad-count.json"
            bad_count.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(ROOT),
                        "scanned_file_count": expected_count - 1,
                    }
                ),
                encoding="utf-8",
            )

            # Valid CI receipt skips re-invoking CHECKER.main([]).
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        ENV_WILDCARD_REEXPORTS_RECEIPT: str(valid),
                        ENV_WILDCARD_REEXPORTS_RC_PATH: "",
                    },
                ),
                mock.patch.object(
                    CHECKER,
                    "main",
                    side_effect=AssertionError("CHECKER.main should not run with valid CI receipt"),
                ),
            ):
                self.test_repo_tree_passes_wildcard_check()

            # Missing or invalid receipts fail closed.
            for bad_receipt in (missing, bad_root, bad_count):
                with self.subTest(receipt=bad_receipt.name):
                    with mock.patch.dict(
                        os.environ,
                        {
                            ENV_WILDCARD_REEXPORTS_RECEIPT: str(bad_receipt),
                            ENV_WILDCARD_REEXPORTS_RC_PATH: "",
                        },
                    ):
                        with self.assertRaises(AssertionError):
                            self.test_repo_tree_passes_wildcard_check()

            # Standalone run (no CI receipt env var) still invokes CHECKER.main([]).
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        ENV_WILDCARD_REEXPORTS_RECEIPT: "",
                        ENV_WILDCARD_REEXPORTS_RC_PATH: "",
                    },
                ),
                mock.patch.object(CHECKER, "main", return_value=0) as main_mock,
            ):
                self.test_repo_tree_passes_wildcard_check()
                main_mock.assert_called_once_with([])

    def test_default_scan_includes_crates_and_sidecars_and_skips_target(self) -> None:
        repo_files = CHECKER.iter_rust_files([])
        rel_paths = {p.relative_to(ROOT).as_posix() for p in repo_files}
        self.assertIn("sidecars/sentry-telemetry/src/lib.rs", rel_paths)
        self.assertIn("sidecars/ord-tui/src/lib.rs", rel_paths)
        self.assertTrue(any(p.startswith("crates/") for p in rel_paths))
        self.assertFalse(any("/target/" in p for p in rel_paths))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            crate_file = tmp_root / "crates" / "demo" / "src" / "lib.rs"
            crate_file.parent.mkdir(parents=True)
            crate_file.write_text("pub use crate::inner::Item;\n", encoding="utf-8")

            sidecar_file = tmp_root / "sidecars" / "demo-sidecar" / "src" / "lib.rs"
            sidecar_file.parent.mkdir(parents=True)
            sidecar_file.write_text("use crate::bad::*;\n", encoding="utf-8")

            target_file = tmp_root / "sidecars" / "demo-sidecar" / "target" / "debug" / "gen.rs"
            target_file.parent.mkdir(parents=True)
            target_file.write_text("use crate::ignored::*;\n", encoding="utf-8")

            baseline_file = tmp_root / "scripts" / "wildcard-ratchet-baseline.json"
            baseline_file.parent.mkdir(parents=True)
            baseline_file.write_text('{"schema_version": 1, "files": {}}\n', encoding="utf-8")

            with mock.patch.object(CHECKER, "ROOT", tmp_root):
                discovered = CHECKER.iter_rust_files([])
                self.assertEqual(discovered, [crate_file, sidecar_file])
                stderr_buf = io.StringIO()
                with contextlib.redirect_stderr(stderr_buf):
                    rc = CHECKER.main([])
                self.assertEqual(rc, 1)
                self.assertIn("sidecars/demo-sidecar/src/lib.rs:1:", stderr_buf.getvalue())

    def test_repo_tree_passes_wildcard_check(self) -> None:
        receipt_path = _env_path(ENV_WILDCARD_REEXPORTS_RECEIPT)
        if receipt_path is not None:
            rc_path = _env_path(ENV_WILDCARD_REEXPORTS_RC_PATH)
            _wait_for_receipt(receipt_path, rc_path)
            self._validate_receipt(
                receipt_path,
                expected_file_count=len(CHECKER.iter_rust_files([])),
            )
            return
        self.assertEqual(CHECKER.main([]), 0)

    def _write_rs(self, root: Path, rel: str, content: str) -> Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_default_discovery_includes_sidecars_and_skips_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_file = self._write_rs(root, "crates/demo/src/lib.rs", "pub fn a() {}\n")
            sidecar_file = self._write_rs(
                root, "sidecars/ord-tui/src/client.rs", "pub fn b() {}\n"
            )
            self._write_rs(
                root, "sidecars/ord-tui/target/debug/build/gen.rs", "use super::*;\n"
            )
            discovered = CHECKER.iter_rust_files([], root=root)
            self.assertEqual(
                [p.resolve() for p in discovered],
                [crate_file.resolve(), sidecar_file.resolve()],
            )

    def test_baseline_ratchet_enforces_caps_and_rejects_unbaselined_test_wildcards(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_rs(
                root,
                "crates/demo/src/legacy_tests.rs",
                "use super::*;\n",
            )
            self._write_rs(
                root,
                "sidecars/ord-tui/src/client.rs",
                "#[cfg(test)]\nmod tests {\n    use super::*;\n}\n",
            )
            baseline = root / "scripts" / "wildcard-ratchet-baseline.json"

            # --write-baseline records both crates/ and sidecars/ files.
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc_write = CHECKER.main(["--root", str(root), "--write-baseline"])
            self.assertEqual(rc_write, 0)
            self.assertEqual(
                CHECKER.load_baseline(baseline),
                {
                    "crates/demo/src/legacy_tests.rs": 1,
                    "sidecars/ord-tui/src/client.rs": 1,
                },
            )

            # Clean scan passes against baseline.
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc_pass = CHECKER.main(["--root", str(root)])
            self.assertEqual(rc_pass, 0)

            # Adding a new unbaselined test file with `use super::*;` fails.
            new_file = self._write_rs(
                root,
                "crates/demo/src/new_tests.rs",
                "use super::*;\n",
            )
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_unbaselined = CHECKER.main(["--root", str(root)])
            self.assertEqual(rc_unbaselined, 1)
            self.assertIn("crates/demo/src/new_tests.rs:1:", stderr_buf.getvalue())
            self.assertIn("unbaselined file", stderr_buf.getvalue())
            self.assertIn("explicit named imports", stderr_buf.getvalue())
            new_file.unlink()

            # Adding `use proptest::prelude::*;` to a baselined file exceeds its cap of 1.
            self._write_rs(
                root,
                "crates/demo/src/legacy_tests.rs",
                "use super::*;\nuse proptest::prelude::*;\n",
            )
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_exceed = CHECKER.main(["--root", str(root)])
            self.assertEqual(rc_exceed, 1)
            self.assertIn("exceeds recorded baseline cap of 1", stderr_buf.getvalue())

    def test_check_slack_and_tighten_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy = self._write_rs(
                root,
                "crates/demo/src/legacy_tests.rs",
                "use super::*;\nuse proptest::prelude::*;\n",
            )
            removed_file = self._write_rs(
                root,
                "sidecars/ord-tui/src/old_tests.rs",
                "use super::*;\n",
            )
            cleared_file = self._write_rs(
                root,
                "crates/demo/src/cleared_tests.rs",
                "use super::*;\n",
            )
            baseline = root / "scripts" / "wildcard-ratchet-baseline.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    CHECKER.main(["--root", str(root), "--write-baseline"]), 0
                )

            # Reduce wildcards in legacy (2 -> 1), clear cleared_file (1 -> 0), delete removed_file.
            legacy.write_text("use super::*;\n", encoding="utf-8")
            cleared_file.write_text("use super::Item;\n", encoding="utf-8")
            removed_file.unlink()

            # Default check passes (counts are below caps), but --check-slack fails.
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(CHECKER.main(["--root", str(root)]), 0)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_slack = CHECKER.main(["--root", str(root), "--check-slack"])
            self.assertEqual(rc_slack, 1)
            slack_err = stderr_buf.getvalue()
            self.assertIn("crates/demo/src/legacy_tests.rs: baseline cap 2 exceeds current 1", slack_err)
            self.assertIn("crates/demo/src/cleared_tests.rs: stale baseline entry (0 test wildcard imports", slack_err)
            self.assertIn("sidecars/ord-tui/src/old_tests.rs: stale baseline entry (cap 1) no longer matches", slack_err)
            self.assertIn("--tighten-baseline", slack_err)

            # Add an unbaselined file with a wildcard; --tighten-baseline must NOT add it.
            unbaselined = self._write_rs(
                root,
                "crates/demo/src/unbaselined_tests.rs",
                "use super::*;\n",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc_tighten = CHECKER.main(["--root", str(root), "--tighten-baseline"])
            self.assertEqual(rc_tighten, 0)
            self.assertEqual(
                CHECKER.load_baseline(baseline),
                {"crates/demo/src/legacy_tests.rs": 1},
            )

            # Unbaselined file still fails check; after removing it, --check-slack passes.
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(CHECKER.main(["--root", str(root)]), 1)
            unbaselined.unlink()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    CHECKER.main(["--root", str(root), "--check-slack"]), 0
                )

    def test_scoped_path_execution_enforces_ratchet_without_false_stale_errors(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy = self._write_rs(
                root,
                "crates/demo/src/legacy_tests.rs",
                "use super::*;\n",
            )
            other = self._write_rs(
                root,
                "sidecars/ord-tui/src/other_tests.rs",
                "use super::*;\n",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    CHECKER.main(["--root", str(root), "--write-baseline"]), 0
                )

            # Scoped run on a single baselined file passes (even with --check-slack).
            with contextlib.redirect_stdout(io.StringIO()):
                rc_scoped_ok = CHECKER.main(
                    ["--root", str(root), "--check-slack", str(legacy)]
                )
            self.assertEqual(rc_scoped_ok, 0)

            # Scoped run on an unbaselined file with a test wildcard fails.
            new_file = self._write_rs(
                root,
                "crates/demo/src/extracted_tests.rs",
                "use proptest::prelude::*;\n",
            )
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_scoped_fail = CHECKER.main(["--root", str(root), str(new_file)])
            self.assertEqual(rc_scoped_fail, 1)
            self.assertIn("unbaselined file", stderr_buf.getvalue())

            # Scoped run on the other baselined file still passes even though new_file is bad.
            with contextlib.redirect_stdout(io.StringIO()):
                rc_other_ok = CHECKER.main(["--root", str(root), str(other)])
            self.assertEqual(rc_other_ok, 0)


if __name__ == "__main__":
    unittest.main()

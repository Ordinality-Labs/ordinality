#!/usr/bin/env python3
"""Unit tests for scripts/check-unused-cargo-deps.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import check_unused_cargo_deps as CHECKER

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-unused-cargo-deps.py"


def _write_file(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class CheckUnusedCargoDepsTests(unittest.TestCase):
    def test_repo_tree_passes_unused_cargo_deps_check(self) -> None:
        result = subprocess.run(
            [sys.executable, "-S", str(SCRIPT_PATH)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"check-unused-cargo-deps failed on repo tree:\nstdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertIn("ok: scanned", result.stdout)

    def test_detects_unused_normal_and_dev_dependencies_with_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / "crates" / "demo"
            _write_file(
                crate,
                "Cargo.toml",
                '[package]\n'
                'name = "demo"\n'
                'version = "0.1.0"\n'
                '\n'
                '[dependencies]\n'
                'used-dep = "1.0"\n'
                'unused-dep = "1.0"\n'
                '\n'
                '[dev-dependencies]\n'
                'unused-dev = "1.0"\n',
            )
            _write_file(crate, "src/lib.rs", "pub fn f() { used_dep::run(); }\n")

            violations = CHECKER.check_crate(crate, root=root, allowlist={})
            self.assertEqual(len(violations), 2, violations)
            self.assertIn("crates/demo/Cargo.toml:7: unused dependency `unused-dep`", violations[0])
            self.assertIn("crates/demo/Cargo.toml:10: unused dev-dependency `unused-dev`", violations[1])

    def test_detects_test_only_normal_dependency_in_integration_and_cfg_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / "crates" / "demo"
            _write_file(
                crate,
                "Cargo.toml",
                '[package]\n'
                'name = "demo"\n'
                'version = "0.1.0"\n'
                '\n'
                '[dependencies]\n'
                'integ-only = "1.0"\n'
                'unit-only = "1.0"\n'
                '\n'
                "[target.'cfg(unix)'.dependencies]\n"
                'unix-test-only = "1.0"\n',
            )
            _write_file(
                crate,
                "src/lib.rs",
                "pub fn f() {}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn t() { unit_only::check(); }\n"
                "}\n",
            )
            _write_file(
                crate,
                "tests/integration.rs",
                "fn t() { integ_only::check(); unix_test_only::check(); }\n",
            )

            violations = CHECKER.check_crate(crate, root=root, allowlist={})
            self.assertEqual(len(violations), 3, violations)
            self.assertIn(
                "crates/demo/Cargo.toml:6: test-only dependency `integ-only` in [dependencies] (move to [dev-dependencies])",
                violations[0],
            )
            self.assertIn(
                "crates/demo/Cargo.toml:7: test-only dependency `unit-only` in [dependencies] (move to [dev-dependencies])",
                violations[1],
            )
            self.assertIn(
                "crates/demo/Cargo.toml:10: test-only dependency `unix-test-only` in [target.'cfg(unix)'.dependencies] (move to [target.'cfg(unix)'.dev-dependencies])",
                violations[2],
            )

    def test_ignores_feature_refs_build_rs_proc_macro_attrs_and_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / "crates" / "demo"
            _write_file(
                crate,
                "Cargo.toml",
                '[package]\n'
                'name = "demo"\n'
                'version = "0.1.0"\n'
                '\n'
                '[features]\n'
                'default = ["feat-dep/std", "dep:opt-dep"]\n'
                '\n'
                '[dependencies]\n'
                'feat-dep = "1.0"\n'
                'opt-dep = { version = "1.0", optional = true }\n'
                'thiserror = "2.0"\n'
                'my-alias = { package = "real-crate", version = "1.0" }\n'
                '\n'
                '[build-dependencies]\n'
                'syn = "3.0"\n'
                '\n'
                '[dev-dependencies]\n'
                'libc = "0.2"\n',
            )
            _write_file(
                crate,
                "src/lib.rs",
                "#[derive(thiserror::Error, Debug)]\n"
                "pub struct Err;\n"
                "pub fn f() { my_alias::go(); }\n",
            )
            _write_file(crate, "build.rs", "fn main() { let _ = syn::parse_str::<()>; }\n")

            violations = CHECKER.check_crate(
                crate,
                root=root,
                allowlist={("demo", "dev", "libc"): "intentional unification"},
            )
            self.assertEqual(violations, [])

    def test_string_literals_and_comments_do_not_mask_unused_dependency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / "crates" / "demo"
            _write_file(
                crate,
                "Cargo.toml",
                '[package]\n'
                'name = "demo"\n'
                'version = "0.1.0"\n'
                '\n'
                '[dependencies]\n'
                'aws-lc-rs = "1.0"\n',
            )
            _write_file(
                crate,
                "src/lib.rs",
                '// aws_lc_rs is mentioned in a comment\n'
                'pub const PROVIDER: &str = "aws_lc_rs";\n',
            )

            violations = CHECKER.check_crate(crate, root=root, allowlist={})
            self.assertEqual(len(violations), 1, violations)
            self.assertIn("unused dependency `aws-lc-rs`", violations[0])

    def test_explicit_bin_under_tests_dir_counts_as_production(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / "crates" / "demo"
            _write_file(
                crate,
                "Cargo.toml",
                '[package]\n'
                'name = "demo"\n'
                'version = "0.1.0"\n'
                '\n'
                '[[bin]]\n'
                'name = "helper"\n'
                'path = "tests/bin/helper.rs"\n'
                '\n'
                '[dependencies]\n'
                'helper-dep = "1.0"\n',
            )
            _write_file(crate, "src/lib.rs", "pub fn f() {}\n")
            _write_file(crate, "tests/bin/helper.rs", "fn main() { helper_dep::run(); }\n")

            violations = CHECKER.check_crate(crate, root=root, allowlist={})
            self.assertEqual(violations, [])

    def test_cli_exits_nonzero_on_synthetic_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate = Path(tmp) / "bad-crate"
            _write_file(
                crate,
                "Cargo.toml",
                '[package]\n'
                'name = "bad-crate"\n'
                'version = "0.1.0"\n'
                '\n'
                '[dependencies]\n'
                'ghost-dep = "1.0"\n',
            )
            _write_file(crate, "src/lib.rs", "pub fn ok() {}\n")

            result = subprocess.run(
                [sys.executable, "-S", str(SCRIPT_PATH), str(crate)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("unused dependency `ghost-dep`", result.stderr)


if __name__ == "__main__":
    unittest.main()

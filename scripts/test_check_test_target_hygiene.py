#!/usr/bin/env python3
"""Unit tests for scripts/check-test-target-hygiene.py and scripts/check_test_target_hygiene.py."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from scripts import check_test_target_hygiene as CHECKER

ROOT = Path(__file__).resolve().parent.parent


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class CheckTestTargetHygieneTests(unittest.TestCase):
    def test_rejects_ungated_feature_integration_test_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "crates/demo-store/Cargo.toml",
                '[package]\nname = "demo-store"\nversion = "0.1.0"\n\n'
                '[features]\npostgres = []\n',
            )
            _write(
                repo / "crates/demo-store/tests/pg_integration.rs",
                '//! Live postgres test.\n#![cfg(feature = "postgres")]\n\n'
                "#[test]\nfn works() {}\n",
            )

            checked, violations = CHECKER.check_repo(repo)
            self.assertEqual(checked, 1)
            self.assertEqual(len(violations), 1)
            self.assertIn("crates/demo-store/tests/pg_integration.rs:2:", violations[0])
            self.assertIn('required-features = ["postgres"]', violations[0])

    def test_accepts_feature_integration_test_with_required_features(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "crates/demo-store/Cargo.toml",
                '[package]\nname = "demo-store"\nversion = "0.1.0"\n\n'
                '[features]\npostgres = []\n\n'
                '[[test]]\nname = "pg_integration"\nrequired-features = ["postgres"]\n',
            )
            _write(
                repo / "crates/demo-store/tests/pg_integration.rs",
                '//! Live postgres test.\n#![cfg(feature = "postgres")]\n\n'
                "#[test]\nfn works() {}\n",
            )

            checked, violations = CHECKER.check_repo(repo)
            self.assertEqual(checked, 1)
            self.assertEqual(violations, [])

    def test_rejects_feature_integration_test_with_mismatched_required_features(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "crates/demo-store/Cargo.toml",
                '[package]\nname = "demo-store"\nversion = "0.1.0"\n\n'
                '[[test]]\nname = "pg_integration"\nrequired-features = ["other"]\n',
            )
            _write(
                repo / "crates/demo-store/tests/pg_integration.rs",
                '#! [ cfg ( feature = "postgres" ) ]\n',
            )

            _, violations = CHECKER.check_repo(repo)
            self.assertEqual(len(violations), 1)
            self.assertIn('feature = "postgres"', violations[0])

    def test_ignores_cfg_feature_in_comments_strings_and_nested_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "crates/demo-store/Cargo.toml",
                '[package]\nname = "demo-store"\nversion = "0.1.0"\n',
            )
            _write(
                repo / "crates/demo-store/tests/ordinary.rs",
                '// #![cfg(feature = "postgres")]\n'
                '/* #![cfg(feature = "postgres")] */\n'
                'const SAMPLE: &str = "#![cfg(feature = \\"postgres\\")]";\n'
                "mod inner {\n"
                '    #![cfg(feature = "postgres")]\n'
                "}\n"
                "#[test]\nfn runs() { let _ = SAMPLE; }\n",
            )

            _, violations = CHECKER.check_repo(repo)
            self.assertEqual(violations, [])

    def test_rejects_empty_test_support_lib_with_default_or_true_test_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "crates/alpha-test-support/Cargo.toml",
                '[package]\nname = "alpha-test-support"\nversion = "0.1.0"\n\n'
                "[lib]\nbench = false\ndoctest = false\n",
            )
            _write(
                repo / "crates/alpha-test-support/src/lib.rs",
                "// #[test]\npub fn helper() {}\n",
            )
            _write(
                repo / "crates/beta-test-support/Cargo.toml",
                '[package]\nname = "beta-test-support"\nversion = "0.1.0"\n\n'
                "[lib]\ntest = true\ndoctest = false\n",
            )
            _write(
                repo / "crates/beta-test-support/src/lib.rs",
                'pub const DOC: &str = "#[test] fn fake() {}";\n',
            )

            checked, violations = CHECKER.check_repo(repo)
            self.assertEqual(checked, 2)
            self.assertEqual(len(violations), 2)
            self.assertIn("crates/alpha-test-support/Cargo.toml", violations[0])
            self.assertIn("crates/beta-test-support/Cargo.toml", violations[1])

    def test_accepts_test_support_lib_with_test_false_or_unit_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "crates/disabled-test-support/Cargo.toml",
                '[package]\nname = "disabled-test-support"\nversion = "0.1.0"\n\n'
                "[lib]\ntest = false\n",
            )
            _write(
                repo / "crates/disabled-test-support/src/lib.rs",
                "pub fn helper() {}\n",
            )
            _write(
                repo / "crates/tested-test-support/Cargo.toml",
                '[package]\nname = "tested-test-support"\nversion = "0.1.0"\n\n'
                "[lib]\ntest = true\n",
            )
            _write(
                repo / "crates/tested-test-support/src/lib.rs",
                "pub fn helper() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {}\n}\n",
            )

            checked, violations = CHECKER.check_repo(repo)
            self.assertEqual(checked, 2)
            self.assertEqual(violations, [])

    def test_scoped_paths_only_check_touched_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "crates/bad-test-support/Cargo.toml",
                '[package]\nname = "bad-test-support"\nversion = "0.1.0"\n',
            )
            _write(
                repo / "crates/bad-test-support/src/lib.rs",
                "pub fn helper() {}\n",
            )
            _write(repo / "docs/readme.md", "docs only\n")

            checked_docs, violations_docs = CHECKER.check_repo(repo, ["docs/readme.md"])
            self.assertEqual(checked_docs, 0)
            self.assertEqual(violations_docs, [])

            checked_crate, violations_crate = CHECKER.check_repo(
                repo, ["crates/bad-test-support/Cargo.toml"]
            )
            self.assertEqual(checked_crate, 1)
            self.assertEqual(len(violations_crate), 1)

    def test_live_repository_passes(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = CHECKER.main(["--repo-root", str(ROOT)])
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("zero test-target hygiene violations", buf.getvalue())


if __name__ == "__main__":
    unittest.main()

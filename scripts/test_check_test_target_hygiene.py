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

    def test_discovers_sidecars_unscoped_and_scoped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "crates/demo-core/Cargo.toml",
                '[package]\nname = "demo-core"\nversion = "0.1.0"\n',
            )
            _write(
                repo / "sidecars/demo-sidecar/Cargo.toml",
                '[package]\nname = "demo-sidecar"\nversion = "0.1.0"\n\n'
                '[features]\nextra = []\n',
            )
            _write(
                repo / "sidecars/demo-sidecar/tests/extra_only.rs",
                '#! [cfg(feature = "extra")]\n#[test]\nfn ok() {}\n',
            )

            checked_all, violations_all = CHECKER.check_repo(repo)
            self.assertEqual(checked_all, 2)
            self.assertEqual(len(violations_all), 1)
            self.assertIn("sidecars/demo-sidecar/tests/extra_only.rs", violations_all[0])

            checked_scoped, violations_scoped = CHECKER.check_repo(
                repo, ["sidecars/demo-sidecar/tests/extra_only.rs"]
            )
            self.assertEqual(checked_scoped, 1)
            self.assertEqual(len(violations_scoped), 1)

            checked_dir, violations_dir = CHECKER.check_repo(repo, ["sidecars"])
            self.assertEqual(checked_dir, 1)
            self.assertEqual(len(violations_dir), 1)

    def test_rejects_unconsolidated_standalone_tests_with_autotests_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "sidecars/noisy-sidecar/Cargo.toml",
                '[package]\nname = "noisy-sidecar"\nversion = "0.1.0"\n',
            )
            for idx in range(CHECKER.MAX_STANDALONE_INTEGRATION_TESTS + 1):
                _write(
                    repo / f"sidecars/noisy-sidecar/tests/case_{idx}.rs",
                    "#[test]\nfn ok() {}\n",
                )

            checked, violations = CHECKER.check_repo(repo)
            self.assertEqual(checked, 1)
            self.assertEqual(len(violations), 1)
            self.assertIn("sidecars/noisy-sidecar/Cargo.toml", violations[0])
            self.assertIn("autotests = false", violations[0])
            self.assertIn("tests/integration/main.rs", violations[0])

    def test_rejects_explicit_standalone_tests_above_cap_even_with_autotests_false(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            entries = []
            for idx in range(CHECKER.MAX_STANDALONE_INTEGRATION_TESTS + 1):
                entries.append(
                    f'[[test]]\nname = "case_{idx}"\npath = "tests/case_{idx}.rs"\n'
                )
                _write(
                    repo / f"crates/explicit-crate/tests/case_{idx}.rs",
                    "#[test]\nfn ok() {}\n",
                )
            _write(
                repo / "crates/explicit-crate/Cargo.toml",
                '[package]\nname = "explicit-crate"\nversion = "0.1.0"\nautotests = false\n\n'
                + "\n".join(entries),
            )

            checked, violations = CHECKER.check_repo(repo)
            self.assertEqual(checked, 1)
            self.assertEqual(len(violations), 1)
            self.assertIn("crates/explicit-crate/Cargo.toml", violations[0])
            self.assertIn("tests/integration/main.rs", violations[0])

    def test_accepts_consolidated_harness_and_small_standalone_crates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "sidecars/consolidated/Cargo.toml",
                '[package]\nname = "consolidated"\nversion = "0.1.0"\nautotests = false\n\n'
                '[[test]]\nname = "integration"\npath = "tests/integration/main.rs"\n',
            )
            _write(
                repo / "sidecars/consolidated/tests/integration/main.rs",
                "mod a;\nmod b;\n",
            )
            for idx in range(CHECKER.MAX_STANDALONE_INTEGRATION_TESTS + 3):
                _write(
                    repo / f"sidecars/consolidated/tests/integration/sub_{idx}.rs",
                    "#[test]\nfn ok() {}\n",
                )

            _write(
                repo / "sidecars/small-sidecar/Cargo.toml",
                '[package]\nname = "small-sidecar"\nversion = "0.1.0"\n',
            )
            for idx in range(2):
                _write(
                    repo / f"sidecars/small-sidecar/tests/small_{idx}.rs",
                    "#[test]\nfn ok() {}\n",
                )

            checked, violations = CHECKER.check_repo(repo)
            self.assertEqual(checked, 2)
            self.assertEqual(violations, [])

    def test_live_repository_passes(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = CHECKER.main(["--repo-root", str(ROOT)])
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("zero test-target hygiene violations", buf.getvalue())


if __name__ == "__main__":
    unittest.main()

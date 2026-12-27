#!/usr/bin/env python3
"""Unit tests for scripts/check_manifest_guards.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.check_manifest_guards import (
    ROOT,
    check_repo,
    find_cfg_test_lines,
    strip_rust_comments_and_strings,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class ManifestGuardsTest(unittest.TestCase):
    def test_real_workspace_passes(self) -> None:
        errors = check_repo(ROOT)
        self.assertEqual(errors, [], f"unexpected manifest guard errors: {errors}")

    def test_ignores_comments_and_string_literals(self) -> None:
        src = '\n'.join(
            [
                '// #[cfg(test)] in line comment',
                '/* #[cfg(test)] /* nested #[cfg(test)] */ still comment */',
                'const A: &str = "#[cfg(test)]";',
                'const B: &str = r#"#[cfg(test)]"#;',
                'const C: &[u8] = br##"#[cfg(test)]"##;',
                '#![cfg_attr(not(test), deny(clippy::unwrap_used))]',
                'pub fn ok() {}',
            ]
        )
        self.assertEqual(find_cfg_test_lines(src), [])
        # Line count preserved
        self.assertEqual(
            strip_rust_comments_and_strings(src).count("\n"),
            src.count("\n"),
        )

    def test_detects_real_cfg_test_attributes(self) -> None:
        src = '\n'.join(
            [
                'pub fn ok() {}',
                '#[cfg(test)]',
                'mod tests {}',
                '#[cfg(all(unix, test))]',
                'fn helper() {}',
            ]
        )
        self.assertEqual(find_cfg_test_lines(src), [2, 4])

    def test_flags_test_false_without_bench_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "Cargo.toml", '[workspace]\nmembers = ["crates/a"]\n')
            _write(
                root / "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n'
                '[lib]\ntest = false\n\n'
                '[[bin]]\nname = "a-bin"\ntest = false\n',
            )
            _write(root / "crates/a/src/lib.rs", "pub fn f() {}\n")
            errors = check_repo(root)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("[lib] sets test = false without bench = false" in e for e in errors))
            self.assertTrue(any("[[bin]] 'a-bin' sets test = false without bench = false" in e for e in errors))

    def test_flags_orphaned_cfg_test_in_test_false_lib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "Cargo.toml", '[workspace]\nmembers = ["crates/a"]\n')
            _write(
                root / "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n'
                '[lib]\ntest = false\nbench = false\n',
            )
            _write(
                root / "crates/a/src/lib.rs",
                'const DOC: &str = "#[cfg(test)]";\n#[cfg(test)]\nmod dead {}\n',
            )
            errors = check_repo(root)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("crates/a/src/lib.rs:2:", errors[0])

    def test_flags_bench_target_when_clippy_omits_benches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "Cargo.toml", '[workspace]\nmembers = ["crates/a"]\n')
            _write(
                root / "scripts/check.sh",
                "cargo clippy --locked --workspace --lib --bins --tests --examples -- -D warnings\n",
            )
            _write(
                root / "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n'
                '[[bench]]\nname = "my_bench"\n',
            )
            _write(root / "crates/a/benches/my_bench.rs", "fn main() {}\n")
            errors = check_repo(root)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("[[bench]]" in e for e in errors))
            self.assertTrue(any("crates/a/benches" in e for e in errors))


if __name__ == "__main__":
    unittest.main()

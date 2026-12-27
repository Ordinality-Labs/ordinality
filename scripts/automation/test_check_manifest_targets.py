"""Unit tests for scripts/check-manifest-targets.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-manifest-targets.py"

SPEC = importlib.util.spec_from_file_location("check_manifest_targets", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_workspace(
    root: Path,
    member_toml: str,
    lib_rs: str = "pub fn ok() {}\n",
    check_sh: str = "cargo clippy --locked --workspace --lib --bins --tests --examples -- -D warnings\n",
) -> None:
    _write(
        root / "Cargo.toml",
        '[workspace]\nmembers = ["crates/sample"]\n',
    )
    _write(root / "crates/sample/Cargo.toml", member_toml)
    _write(root / "crates/sample/src/lib.rs", lib_rs)
    _write(root / "scripts/check.sh", check_sh)


class CheckManifestTargetsTests(unittest.TestCase):
    def test_real_workspace_passes(self) -> None:
        violations = MOD.check_workspace(REPO_ROOT)
        self.assertEqual(violations, [])

    def test_lib_test_false_without_bench_false_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_workspace(
                root,
                '[package]\nname = "sample"\nversion = "0.1.0"\n\n[lib]\ntest = false\n',
            )
            violations = MOD.check_workspace(root)
            self.assertEqual(len(violations), 1)
            self.assertIn("[lib] sets test = false without bench = false", violations[0])

    def test_bin_test_false_without_bench_false_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_workspace(
                root,
                '[package]\nname = "sample"\nversion = "0.1.0"\n\n[[bin]]\nname = "sample-bin"\ntest = false\n',
            )
            violations = MOD.check_workspace(root)
            self.assertEqual(len(violations), 1)
            self.assertIn("[[bin]] 'sample-bin' sets test = false without bench = false", violations[0])

    def test_lib_test_false_with_cfg_test_in_src_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_workspace(
                root,
                '[package]\nname = "sample"\nversion = "0.1.0"\n\n[lib]\ntest = false\nbench = false\n',
                lib_rs=(
                    'pub fn ok() {}\n'
                    '#[cfg(test)]\n'
                    'mod tests {}\n'
                    '#[cfg(all(unix, test))]\n'
                    'fn dead_hook() {}\n'
                ),
            )
            violations = MOD.check_workspace(root)
            self.assertEqual(len(violations), 2)
            self.assertIn("crates/sample/src/lib.rs:2:", violations[0])
            self.assertIn("crates/sample/src/lib.rs:4:", violations[1])

    def test_lib_test_false_ignores_cfg_test_in_comments_strings_and_cfg_attr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_workspace(
                root,
                '[package]\nname = "sample"\nversion = "0.1.0"\n\n[lib]\ntest = false\nbench = false\n',
                lib_rs=(
                    '#![cfg_attr(not(test), deny(clippy::unwrap_used))]\n'
                    '// #[cfg(test)]\n'
                    '/* #[cfg(any(test, debug_assertions))] */\n'
                    'pub const DOC: &str = "#[cfg(test)]";\n'
                    'pub const RAW: &str = r#"#[cfg(test)]"#;\n'
                ),
            )
            violations = MOD.check_workspace(root)
            self.assertEqual(violations, [])

    def test_bench_target_declared_while_clippy_excludes_benches_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_workspace(
                root,
                '[package]\nname = "sample"\nversion = "0.1.0"\n\n[lib]\nbench = false\n\n[[bench]]\nname = "micro"\n',
            )
            violations = MOD.check_workspace(root)
            self.assertEqual(len(violations), 1)
            self.assertIn("[[bench]] 'micro' declared while workspace clippy excludes --benches", violations[0])
            self.assertIn("scripts/check.sh", violations[0])

    def test_bench_target_allowed_when_clippy_includes_benches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_workspace(
                root,
                '[package]\nname = "sample"\nversion = "0.1.0"\n\n[lib]\nbench = false\n\n[[bench]]\nname = "micro"\n',
                check_sh="cargo clippy --locked --workspace --lib --bins --tests --examples --benches -- -D warnings\n",
            )
            violations = MOD.check_workspace(root)
            self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()

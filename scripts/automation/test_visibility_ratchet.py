"""Unit tests for scripts/check-visibility-ratchet.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_visibility_ratchet as MOD

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-visibility-ratchet.py"


def _load_module():
    return MOD


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


class VisibilityRatchetTests(unittest.TestCase):
    def _make_workspace(self, tmp: Path) -> Path:
        _write(
            tmp / "Cargo.toml",
            """[workspace]
resolver = "2"
members = ["crates/alpha", "crates/beta"]

[workspace.package]
version = "0.1.0"
edition = "2021"
publish = false
""",
        )
        _write(
            tmp / "crates/alpha/Cargo.toml",
            """[package]
name = "alpha"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/alpha/src/lib.rs",
            """pub mod used_mod;
pub mod test_only_mod;
pub(crate) mod internal_mod;

pub fn external_api() {}
pub fn own_test_helper() {}
pub fn unreferenced_fn() {}
""",
        )
        _write(
            tmp / "crates/alpha/src/used_mod.rs",
            """pub fn called_by_beta() {}
""",
        )
        _write(
            tmp / "crates/alpha/src/test_only_mod.rs",
            """pub fn called_by_alpha_tests() {}
""",
        )
        _write(
            tmp / "crates/alpha/src/internal_mod.rs",
            """pub fn hidden_inside_pub_crate_mod() {}
""",
        )
        _write(
            tmp / "crates/alpha/tests/integration.rs",
            """#[test]
fn uses_test_only_exports() {
    alpha::test_only_mod::called_by_alpha_tests();
    alpha::own_test_helper();
}
""",
        )
        _write(
            tmp / "crates/beta/Cargo.toml",
            """[package]
name = "beta"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/beta/src/lib.rs",
            """pub fn entry() {
    alpha::external_api();
    alpha::used_mod::called_by_beta();
}
""",
        )
        return tmp

    def test_audit_classifies_external_own_test_and_unreferenced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_workspace(Path(td))
            audits = MOD.audit_workspace(root)
            alpha = audits["alpha"]
            # External: used_mod, external_api, called_by_beta (3)
            self.assertEqual(alpha.external_pub, 3)
            # Own test only: test_only_mod, own_test_helper, called_by_alpha_tests (3)
            self.assertEqual(alpha.own_test_only_pub, 3)
            # Unreferenced: unreferenced_fn (1); hidden_inside_pub_crate_mod is not reachable
            self.assertEqual(alpha.unreferenced_pub, 1)
            self.assertEqual([it.name for it in alpha.unreferenced_items], ["unreferenced_fn"])

    def test_adding_unreferenced_pub_mod_fails_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline), 0)
            self.assertEqual(MOD.main(["--root", str(root), "--baseline", str(baseline)]), 0)

            # Adding an unreferenced `pub mod` must fail the ratchet.
            lib_rs = root / "crates/alpha/src/lib.rs"
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8") + "\npub mod stray_mod;\n",
                encoding="utf-8",
            )
            _write(root / "crates/alpha/src/stray_mod.rs", "pub fn unused() {}\n")

            result = MOD.check_ratchet(root, baseline)
            self.assertTrue(result.violations)
            self.assertIn("alpha", result.violations[0])
            self.assertEqual(MOD.main(["--root", str(root), "--baseline", str(baseline)]), 1)

    def test_own_test_only_pub_exceeding_cap_fails_ratchet_and_slack_tightens(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline), 0)

            # Adding a pub fn referenced only by alpha/tests/ must fail the own_test_only_pub cap.
            lib_rs = root / "crates/alpha/src/lib.rs"
            original_lib = lib_rs.read_text(encoding="utf-8")
            lib_rs.write_text(
                original_lib + "\npub fn another_test_helper() {}\n",
                encoding="utf-8",
            )
            test_rs = root / "crates/alpha/tests/integration.rs"
            original_test = test_rs.read_text(encoding="utf-8")
            test_rs.write_text(
                original_test
                + "\n#[test]\nfn uses_another() { alpha::another_test_helper(); }\n",
                encoding="utf-8",
            )
            result = MOD.check_ratchet(root, baseline)
            self.assertEqual(len(result.violations), 1)
            self.assertIn("own-test-only `pub` item(s) exceeds baseline cap of 3", result.violations[0])
            self.assertEqual(result.audits["alpha"].own_test_only_pub, 4)

            # Narrowing own_test_helper triggers own_test_only_pub slack until tightened.
            lib_rs.write_text(
                original_lib.replace("pub fn own_test_helper() {}", "pub(crate) fn own_test_helper() {}"),
                encoding="utf-8",
            )
            test_rs.write_text(
                original_test.replace("    alpha::own_test_helper();\n", ""),
                encoding="utf-8",
            )
            slack_res = MOD.check_ratchet(root, baseline, check_slack=True, slack_tolerance=0)
            self.assertEqual(slack_res.violations, [])
            self.assertEqual(len(slack_res.slack_violations), 1)
            self.assertIn("own-test-only `pub`", slack_res.slack_violations[0])

            self.assertEqual(MOD.tighten_baseline(root, baseline), 0)
            data = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(data["crates"]["alpha"]["own_test_only_pub"], 2)
            self.assertEqual(
                MOD.check_ratchet(root, baseline, check_slack=True, slack_tolerance=0).all_violations,
                [],
            )

    def test_tighten_baseline_lowers_caps_and_check_slack_detects_slack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline), 0)

            # Narrow unreferenced_fn to pub(crate) fn.
            lib_rs = root / "crates/alpha/src/lib.rs"
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8").replace(
                    "pub fn unreferenced_fn() {}", "pub(crate) fn unreferenced_fn() {}"
                ),
                encoding="utf-8",
            )
            slack_result = MOD.check_ratchet(root, baseline, check_slack=True, slack_tolerance=0)
            self.assertEqual(slack_result.violations, [])
            self.assertEqual(len(slack_result.slack_violations), 1)

            self.assertEqual(MOD.tighten_baseline(root, baseline), 0)
            data = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(data["crates"]["alpha"]["unreferenced_pub"], 0)
            self.assertEqual(
                MOD.check_ratchet(root, baseline, check_slack=True, slack_tolerance=0).all_violations,
                [],
            )

    def _make_multi_crate_workspace(self, tmp: Path) -> Path:
        self._make_workspace(tmp)
        _write(
            tmp / "Cargo.toml",
            """[workspace]
resolver = "2"
members = ["crates/alpha", "crates/beta", "crates/gamma", "crates/delta"]

[workspace.package]
version = "0.1.0"
edition = "2021"
publish = false
""",
        )
        _write(
            tmp / "crates/gamma/Cargo.toml",
            """[package]
name = "gamma"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/gamma/src/lib.rs",
            """/* outer /* pub fn commented_out() {} */ still comment */
#[cfg_attr(all(), doc = "bracket[nested]")]
pub fn after_nested_attr() {}

pub mod inline_mod {
    pub fn inline_used() {}
    pub fn inline_unused() {}
    pub(crate) fn inline_internal() {}
}

#[cfg(test)]
mod unit_tests {
    pub fn hidden_in_cfg_test() {}
}

pub const fn const_api() -> usize { 1 + 2 }
pub use inline_mod::{inline_used as reexported_used};
""",
        )
        _write(
            tmp / "crates/delta/Cargo.toml",
            """[package]
name = "delta"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/delta/src/lib.rs",
            """pub fn call_gamma() -> usize {
    gamma::after_nested_attr();
    gamma::inline_mod::inline_used();
    gamma::const_api()
}
""",
        )
        return tmp

    def test_parallel_and_serial_audit_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_multi_crate_workspace(Path(td))
            serial = MOD.audit_workspace(root, jobs=1)
            parallel = MOD.audit_workspace(root, jobs=2)
            self.assertEqual(list(serial.keys()), list(parallel.keys()))
            self.assertEqual(serial, parallel)

            gamma = parallel["gamma"]
            self.assertEqual(gamma.external_pub, 4)  # after_nested_attr, inline_mod, inline_used, const_api
            self.assertEqual(gamma.unreferenced_pub, 2)  # inline_unused, reexported_used
            self.assertEqual(
                [(it.kind, it.name, it.lineno) for it in gamma.unreferenced_items],
                [
                    ("fn", "inline_unused", 7),
                    ("use", "reexported_used", 17),
                ],
            )

    def test_structural_tokenizer_matches_full_tokenizer_and_fallbacks(self) -> None:
        samples = [
            (
                "nested_block_comment",
                "/* outer /* pub fn fake() {} */ still */\npub fn real() {}\n",
                [("fn", "real", 2)],
            ),
            (
                "nested_attribute",
                '#[cfg_attr(all(), doc = "a[b]")]\npub struct Kept;\n',
                [("struct", "Kept", 2)],
            ),
            (
                "inline_mod_and_literals",
                (
                    'const S: &str = "pub fn fake_str() {}";\n'
                    'const R: &str = r#"pub fn fake_raw() {}"#;\n'
                    "pub mod outer {\n"
                    "    pub fn inner() {}\n"
                    "    pub(crate) fn hidden() {}\n"
                    "}\n"
                    "#[cfg(test)]\n"
                    "pub fn skipped_test_fn() {}\n"
                    "pub static mut GLOBAL_COUNTER: usize = 0;\n"
                ),
                [
                    ("mod", "outer", 3),
                    ("fn", "inner", 4),
                    ("static", "GLOBAL_COUNTER", 9),
                ],
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, src, expected in samples:
                with self.subTest(case=name):
                    lib_rs = root / "crates" / name / "src" / "lib.rs"
                    _write(lib_rs, src)
                    crate = MOD.CrateInfo(
                        name=name,
                        ident=name,
                        root_dir=root / "crates" / name,
                        lib_rs=lib_rs,
                    )
                    structural_items = MOD.collect_crate_pub_items(root, crate)
                    with mock.patch.object(MOD, "_tokenize_rust_structural", side_effect=MOD.tokenize_rust):
                        full_items = MOD.collect_crate_pub_items(root, crate)
                    self.assertEqual(structural_items, full_items)
                    self.assertEqual(
                        [(it.kind, it.name, it.lineno) for it in structural_items],
                        expected,
                    )

    def test_multiprocessing_falls_back_on_permission_error_and_non_main_spawn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_multi_crate_workspace(Path(td))
            serial = MOD.audit_workspace(root, jobs=1)

            with mock.patch.object(
                MOD.concurrent.futures,
                "ProcessPoolExecutor",
                side_effect=PermissionError("sem_open denied"),
            ):
                self.assertEqual(MOD.audit_workspace(root, jobs=2), serial)

            with mock.patch.object(
                MOD.multiprocessing,
                "get_all_start_methods",
                return_value=["spawn"],
            ):
                self.assertIsNone(MOD._get_mp_context())
                self.assertEqual(MOD.audit_workspace(root, jobs=2), serial)

    def test_cli_jobs_flag_validation_and_serial_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_multi_crate_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline, jobs=1), 0)
            self.assertEqual(
                MOD.main(["--root", str(root), "--baseline", str(baseline), "--jobs", "1"]),
                0,
            )
            self.assertEqual(
                MOD.main(["--root", str(root), "--baseline", str(baseline), "--jobs", "0"]),
                2,
            )

    def _make_scoped_dep_workspace(self, tmp: Path) -> Path:
        _write(
            tmp / "Cargo.toml",
            """[workspace]
resolver = "2"
members = ["crates/core-lib", "crates/consumer", "crates/unrelated"]

[workspace.package]
version = "0.1.0"
edition = "2021"
publish = false
""",
        )
        _write(
            tmp / "crates/core-lib/Cargo.toml",
            """[package]
name = "core-lib"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/core-lib/src/lib.rs",
            """pub fn used_by_consumer() {}
pub fn used_by_example() {}
pub fn unused_core() {}
""",
        )
        _write(
            tmp / "crates/consumer/Cargo.toml",
            """[package]
name = "consumer"
version.workspace = true
edition.workspace = true
publish.workspace = true

[dependencies]
core-lib = { path = "../core-lib" }
""",
        )
        _write(
            tmp / "crates/consumer/src/lib.rs",
            """pub fn consumer_api() {
    core_lib::used_by_consumer();
}
""",
        )
        _write(
            tmp / "crates/unrelated/Cargo.toml",
            """[package]
name = "unrelated"
version.workspace = true
edition.workspace = true
publish.workspace = true
""",
        )
        _write(
            tmp / "crates/unrelated/src/lib.rs",
            """pub fn unrelated_unused() {}
""",
        )
        _write(
            tmp / "examples/demo.rs",
            """fn main() {
    core_lib::used_by_example();
}
""",
        )
        return tmp

    def test_scoped_paths_audit_only_target_crate_and_scan_direct_reverse_deps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_scoped_dep_workspace(Path(td))
            scanned: list[tuple[str, bool]] = []
            real_scan = MOD._scan_crate

            def _recording_scan(args):
                _, crate, collect_pub = args
                scanned.append((crate.name, collect_pub))
                return real_scan(args)

            with mock.patch.object(MOD, "_scan_crate", side_effect=_recording_scan):
                audits = MOD.audit_workspace(
                    root, jobs=1, paths=[Path("crates/core-lib/src/lib.rs")]
                )

            self.assertEqual(list(audits.keys()), ["core-lib"])
            self.assertEqual(
                sorted(scanned),
                [("consumer", False), ("core-lib", True)],
                f"expected only target + direct reverse dep scanned: {scanned}",
            )
            core = audits["core-lib"]
            self.assertEqual(core.external_pub, 2)  # used_by_consumer + used_by_example
            self.assertEqual(core.unreferenced_pub, 1)
            self.assertEqual([it.name for it in core.unreferenced_items], ["unused_core"])

            # Non-crate path produces an empty scoped audit and passes cleanly.
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline, jobs=1), 0)
            self.assertEqual(MOD.audit_workspace(root, jobs=1, paths=[Path("README.md")]), {})
            self.assertEqual(
                MOD.main(["--root", str(root), "--baseline", str(baseline), "--jobs", "1", "README.md"]),
                0,
            )

    def test_scoped_paths_fall_back_to_full_workspace_on_manifest_baseline_or_script_edits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_scoped_dep_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline, jobs=1), 0)

            for trigger in (
                "Cargo.toml",
                "scripts/visibility-ratchet-baseline.json",
                "scripts/check-visibility-ratchet.py",
                "scripts/check_visibility_ratchet.py",
            ):
                with self.subTest(trigger=trigger):
                    audits = MOD.audit_workspace(
                        root, jobs=1, paths=[Path(trigger)], baseline_path=baseline
                    )
                    self.assertEqual(
                        sorted(audits.keys()),
                        ["consumer", "core-lib", "unrelated"],
                    )

    def test_scoped_paths_reject_write_tighten_and_check_slack_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = self._make_scoped_dep_workspace(Path(td))
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline, jobs=1), 0)

            for flag in ("--write-baseline", "--tighten-baseline", "--check-slack"):
                with self.subTest(flag=flag):
                    rc = MOD.main([
                        "--root", str(root),
                        "--baseline", str(baseline),
                        flag,
                        "crates/core-lib/src/lib.rs",
                    ])
                    self.assertEqual(rc, 2)

    @staticmethod
    def _git(root: Path, *args: str) -> str:
        import subprocess

        proc = subprocess.run(
            [
                "git",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.com",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            cwd=root,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        return proc.stdout.strip()

    def test_git_base_ref_blocks_regrowth_and_cap_increases_and_falls_back_when_shallow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            root = tmp_path / "repo"
            root.mkdir()
            self._make_workspace(root)
            self._git(root, "init", "-q", "-b", "main")
            baseline = root / "scripts" / "visibility-ratchet-baseline.json"
            self.assertEqual(MOD.write_baseline(root, baseline, jobs=1), 0)
            self._git(root, "add", "-A")
            self._git(root, "commit", "-qm", "initial")

            # Narrow unreferenced_fn in alpha (1 -> 0) without editing baseline.
            lib_rs = root / "crates/alpha/src/lib.rs"
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8").replace(
                    "pub fn unreferenced_fn() {}", "pub(crate) fn unreferenced_fn() {}"
                ),
                encoding="utf-8",
            )
            self._git(root, "add", "-A")
            self._git(root, "commit", "-qm", "narrow unreferenced_fn without baseline edit")
            self._git(root, "update-ref", "refs/remotes/origin/main", "HEAD")

            # PR mode (without --check-slack) passes without editing baseline.
            self.assertEqual(MOD.main(["--root", str(root), "--base-ref", "HEAD^1", "--jobs", "1"]), 0)

            # Regrowing alpha's unreferenced_pub (0 -> 1) fails against --base-ref even though JSON cap is 1.
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8") + "\npub fn regrown_unreferenced() {}\n",
                encoding="utf-8",
            )
            self._git(root, "add", "-A")
            self._git(root, "commit", "-qm", "regrow unreferenced pub")
            res = MOD.check_ratchet(root, baseline, jobs=1, base_ref="HEAD^1")
            self.assertEqual(len(res.violations), 1)
            self.assertIn("exceeds baseline cap of 0 (+1", res.violations[0])
            self.assertEqual(MOD.main(["--root", str(root), "--base-ref", "HEAD^1", "--jobs", "1"]), 1)

            # Raising a baseline cap above base commit fails even when crate has 0 unreferenced_pub.
            lib_rs.write_text(
                lib_rs.read_text(encoding="utf-8").replace("\npub fn regrown_unreferenced() {}\n", ""),
                encoding="utf-8",
            )
            data = json.loads(baseline.read_text(encoding="utf-8"))
            data["crates"]["alpha"]["unreferenced_pub"] = 3
            baseline.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            res_raise = MOD.check_ratchet(root, baseline, jobs=1, base_ref="HEAD^1")
            self.assertTrue(any("cap increased from 1 to 3" in v for v in res_raise.violations))

            # Shallow checkout falls back cleanly to recorded JSON caps without crashing.
            shallow = tmp_path / "shallow"
            self._git(tmp_path, "clone", "--depth", "1", root.as_uri(), str(shallow))
            self.assertEqual(MOD.main(["--root", str(shallow), "--jobs", "1"]), 0)
            self.assertEqual(
                MOD.main(["--root", str(shallow), "--base-ref", "HEAD^1", "--jobs", "1"]), 1
            )


if __name__ == "__main__":
    unittest.main()

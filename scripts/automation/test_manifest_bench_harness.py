"""Contract tests ensuring testless Cargo [lib] and [[bin]] targets disable bench harnesses.

Cargo defaults `bench = true` on `[lib]` and `[[bin]]` targets even when
`test = false` is configured. Leaving `bench = true` causes `--all-targets`
invocations (`cargo check`, `cargo clippy`, `cargo test`, rust-analyzer) to
compile unused `(check-test)` benchmark harness units.
"""

from __future__ import annotations

import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CRATES_DIR = REPO_ROOT / "crates"

try:
    from scripts.automation import run_tests
except ModuleNotFoundError:
    import run_tests


def check_manifest_bench_harnesses(manifest_path: Path) -> list[str]:
    """Return violation messages for any testless [lib] or [[bin]] missing bench = false."""
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    violations: list[str] = []

    lib = data.get("lib")
    if isinstance(lib, dict) and lib.get("test") is False and lib.get("bench") is not False:
        violations.append(
            f"{manifest_path}: [lib] sets test = false without bench = false"
        )

    bins = data.get("bin", [])
    if isinstance(bins, list):
        for idx, entry in enumerate(bins):
            if (
                isinstance(entry, dict)
                and entry.get("test") is False
                and entry.get("bench") is not False
            ):
                bin_name = entry.get("name", f"#{idx}")
                violations.append(
                    f"{manifest_path}: [[bin]] {bin_name!r} sets test = false without bench = false"
                )

    return violations


class ManifestBenchHarnessContractTest(unittest.TestCase):
    def test_all_workspace_crate_manifests_disable_bench_when_test_is_false(self) -> None:
        manifests = sorted(CRATES_DIR.glob("*/Cargo.toml"))
        self.assertTrue(manifests, f"expected Cargo.toml manifests under {CRATES_DIR}")

        violations: list[str] = []
        for manifest in manifests:
            rel = manifest.relative_to(REPO_ROOT).as_posix()
            for msg in check_manifest_bench_harnesses(manifest):
                violations.append(msg.replace(str(manifest), rel))

        self.assertEqual(
            violations,
            [],
            "Found testless Cargo targets missing `bench = false`:\n"
            + "\n".join(violations),
        )

    def test_detects_missing_bench_false_on_lib_and_bin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text(
                """
[package]
name = "example"
version = "0.1.0"
edition = "2024"

[lib]
test = false
doctest = false

[[bin]]
name = "cli-a"
path = "src/main.rs"
test = false

[[bin]]
name = "cli-b"
path = "src/b.rs"
test = false
bench = true

[[bin]]
name = "cli-ok"
path = "src/ok.rs"
test = false
bench = false
""".lstrip(),
                encoding="utf-8",
            )
            violations = check_manifest_bench_harnesses(manifest)
            self.assertEqual(len(violations), 3)
            self.assertIn("[lib] sets test = false without bench = false", violations[0])
            self.assertIn("[[bin]] 'cli-a' sets test = false without bench = false", violations[1])
            self.assertIn("[[bin]] 'cli-b' sets test = false without bench = false", violations[2])

    def test_allows_tested_targets_without_bench_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text(
                """
[package]
name = "tested"
version = "0.1.0"
edition = "2024"

[lib]
doctest = false

[[bin]]
name = "tested-bin"
path = "src/main.rs"
""".lstrip(),
                encoding="utf-8",
            )
            self.assertEqual(check_manifest_bench_harnesses(manifest), [])

    def test_automation_runner_selects_contract_test_for_crate_manifests(self) -> None:
        discovered = run_tests.discover_test_modules()
        selected = run_tests.select_modules_for_paths(
            ["crates/pqvcs-kernel/Cargo.toml"],
            discovered,
        )
        self.assertIn("test_manifest_bench_harness", selected)


if __name__ == "__main__":
    unittest.main()

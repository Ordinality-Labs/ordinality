"""Parity guard for no-default backend package lists across scripts and Rust crates."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
FEATURE_QUAL_RS = (
    ROOT / "crates" / "pqvcs-server-qualification" / "src" / "feature_qualification.rs"
)
ADAPTER_COMMANDS_RS = (
    ROOT / "crates" / "pqvcs-feature-qualification-adapter" / "src" / "commands.rs"
)

EXPECTED_ACTIVE_PACKAGES = {
    "pqvcs-kernel",
    "pqvcs-sign",
    "pqvcs-keystore",
    "pqvcs-cli-core",
    "pqvcs-cli-agent",
    "pqvcs-cli-engine",
    "pqvcs-cli",
}
EXPECTED_LIB_PACKAGES = {
    "pqvcs-keystore",
    "pqvcs-cli-agent",
}
EXPECTED_TEST_PACKAGES = {
    "pqvcs-kernel",
    "pqvcs-sign",
    "pqvcs-keystore",
    "pqvcs-cli-core",
    "pqvcs-cli-engine",
    "pqvcs-cli",
}
LIB_TEST_DISABLED_CRATES = {
    "pqvcs-kernel",
    "pqvcs-cli-git",
    "pqvcs-sign",
    "pqvcs-cli-core",
    "pqvcs-cli-engine",
}


def _parse_sh_array_packages(text: str, var_name: str) -> list[str]:
    match = re.search(rf"^{re.escape(var_name)}=\(([^)]+)\)", text, re.MULTILINE)
    if not match:
        raise AssertionError(f"Could not find bash array {var_name}=(...) in {CHECK_SH}")
    return re.findall(r"-p\s+([a-z0-9-]+)", match.group(1))


def _parse_ps1_array_packages(text: str, var_name: str) -> list[str]:
    match = re.search(
        rf"^\s*\${re.escape(var_name)}\s*=\s*@\(([^)]+)\)", text, re.MULTILINE
    )
    if not match:
        raise AssertionError(
            f"Could not find PowerShell array ${var_name} = @(...) in {CHECK_PS1}"
        )
    return re.findall(r'"-p",\s*"([a-z0-9-]+)"', match.group(1))


def _parse_rust_const_slice(path: Path, const_name: str) -> list[str]:
    text = path.read_text(encoding="utf-8")
    match = re.search(
        rf"(?:pub(?:\(crate\))?\s+)?const\s+{re.escape(const_name)}:\s*&\[&str\]\s*=\s*&\[(.*?)\];",
        text,
        re.DOTALL,
    )
    if not match:
        raise AssertionError(f"Could not find Rust const {const_name} in {path}")
    return re.findall(r'"([a-z0-9-]+)"', match.group(1))


class NoDefaultPackageParityTest(unittest.TestCase):
    def test_no_default_package_sets_match_across_shell_powershell_and_rust(self) -> None:
        sh_text = CHECK_SH.read_text(encoding="utf-8")
        ps1_text = CHECK_PS1.read_text(encoding="utf-8")

        sh_lib = _parse_sh_array_packages(sh_text, "interim_lib")
        sh_tests = _parse_sh_array_packages(sh_text, "interim_tests")
        sh_union = set(sh_lib) | set(sh_tests)

        ps1_archive = _parse_ps1_array_packages(ps1_text, "interim")
        ps1_lib = _parse_ps1_array_packages(ps1_text, "interimLib")
        ps1_tests = _parse_ps1_array_packages(ps1_text, "interimTests")
        ps1_union = set(ps1_lib) | set(ps1_tests)

        rust_interim = _parse_rust_const_slice(FEATURE_QUAL_RS, "INTERIM_PACKAGES")
        adapter_lib = _parse_rust_const_slice(
            ADAPTER_COMMANDS_RS, "NO_DEFAULT_LIB_PACKAGES"
        )
        adapter_tests = _parse_rust_const_slice(
            ADAPTER_COMMANDS_RS, "NO_DEFAULT_TEST_PACKAGES"
        )
        adapter_union = set(adapter_lib) | set(adapter_tests)

        # No duplicates within any individual list.
        for label, items in (
            ("check.sh interim_lib", sh_lib),
            ("check.sh interim_tests", sh_tests),
            ("check.ps1 $interim", ps1_archive),
            ("check.ps1 $interimLib", ps1_lib),
            ("check.ps1 $interimTests", ps1_tests),
            ("feature_qualification.rs INTERIM_PACKAGES", rust_interim),
            ("commands.rs NO_DEFAULT_LIB_PACKAGES", adapter_lib),
            ("commands.rs NO_DEFAULT_TEST_PACKAGES", adapter_tests),
        ):
            self.assertEqual(len(items), len(set(items)), f"duplicate entry in {label}: {items}")

        # Exact 7-package union parity across all manifests.
        self.assertEqual(set(rust_interim), EXPECTED_ACTIVE_PACKAGES)
        self.assertEqual(sh_union, set(rust_interim))
        self.assertEqual(set(ps1_archive), set(rust_interim))
        self.assertEqual(ps1_union, set(rust_interim))
        self.assertEqual(adapter_union, set(rust_interim))

        # Exact split parity for --lib and integration test targets.
        self.assertEqual(set(sh_lib), EXPECTED_LIB_PACKAGES)
        self.assertEqual(set(ps1_lib), EXPECTED_LIB_PACKAGES)
        self.assertEqual(set(adapter_lib), EXPECTED_LIB_PACKAGES)

        self.assertEqual(set(sh_tests), EXPECTED_TEST_PACKAGES)
        self.assertEqual(set(ps1_tests), EXPECTED_TEST_PACKAGES)
        self.assertEqual(set(adapter_tests), EXPECTED_TEST_PACKAGES)

    def test_lib_test_disabled_crates_are_excluded_from_lib_passes(self) -> None:
        sh_lib = set(
            _parse_sh_array_packages(CHECK_SH.read_text(encoding="utf-8"), "interim_lib")
        )
        ps1_lib = set(
            _parse_ps1_array_packages(CHECK_PS1.read_text(encoding="utf-8"), "interimLib")
        )
        adapter_lib = set(
            _parse_rust_const_slice(ADAPTER_COMMANDS_RS, "NO_DEFAULT_LIB_PACKAGES")
        )

        for label, lib_set in (
            ("check.sh interim_lib", sh_lib),
            ("check.ps1 $interimLib", ps1_lib),
            ("commands.rs NO_DEFAULT_LIB_PACKAGES", adapter_lib),
        ):
            self.assertTrue(
                lib_set.isdisjoint(LIB_TEST_DISABLED_CRATES),
                f"{label} must not pass --lib to [lib] test = false crates: "
                f"{sorted(lib_set & LIB_TEST_DISABLED_CRATES)}",
            )


if __name__ == "__main__":
    unittest.main()

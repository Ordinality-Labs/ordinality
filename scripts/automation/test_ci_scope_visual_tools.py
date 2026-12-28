#!/usr/bin/env python3
"""Regression tests for ord_tui and vscode_extension CI scope & check.yml wiring."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI_SCOPE = ROOT / "scripts" / "ci-scope.sh"
CHECK_YML = ROOT / ".github" / "workflows" / "check.yml"


def classify_paths(paths: list[str]) -> dict[str, str]:
    proc = subprocess.run(
        ["bash", str(CI_SCOPE), "--classify-stdin"],
        input="\n".join(paths) + "\n",
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class VisualToolsCiScopeTests(unittest.TestCase):
    def test_sidecars_ord_tui_triggers_ord_tui_scope_only(self) -> None:
        flags = classify_paths(["sidecars/ord-tui/src/main.rs"])
        self.assertEqual(flags["ord_tui"], "true")
        self.assertEqual(flags["vscode_extension"], "false")

    def test_editors_vscode_triggers_vscode_extension_scope_only(self) -> None:
        flags = classify_paths(["editors/vscode/src/extension.ts"])
        self.assertEqual(flags["vscode_extension"], "true")
        self.assertEqual(flags["ord_tui"], "false")

    def test_pqvcs_cli_triggers_both_visual_tools(self) -> None:
        flags = classify_paths(["crates/pqvcs-cli/src/main.rs"])
        self.assertEqual(flags["ord_tui"], "true")
        self.assertEqual(flags["vscode_extension"], "true")

    def test_docs_only_skips_both_visual_tools(self) -> None:
        flags = classify_paths(["README.md", "docs/README.md"])
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["vscode_extension"], "false")

    def test_check_yml_wires_linux_ord_tui_and_linux_vscode_extension(self) -> None:
        try:
            from scripts.automation.harness_helpers import extract_workflow_job_body
        except ModuleNotFoundError:
            from harness_helpers import extract_workflow_job_body

        text = CHECK_YML.read_text(encoding="utf-8")
        self.assertIn("ord_tui: ${{ steps.scope.outputs.ord_tui }}", text)
        self.assertIn(
            "vscode_extension: ${{ steps.scope.outputs.vscode_extension }}",
            text,
        )
        self.assertIn("linux_ord_tui:", text)
        self.assertIn("linux_vscode_extension:", text)
        self.assertIn("--manifest-path sidecars/ord-tui/Cargo.toml", text)
        self.assertIn("npm run package", text)
        self.assertIn("python3 -m zipfile -t", text)
        self.assertIn("SCOPE_ORD_TUI: ${{ needs.scope.outputs.ord_tui }}", text)
        self.assertIn(
            "SCOPE_VSCODE_EXTENSION: ${{ needs.scope.outputs.vscode_extension }}",
            text,
        )

        for job_name, scope_flag in (
            ("linux_ord_tui", "ord_tui"),
            ("linux_vscode_extension", "vscode_extension"),
        ):
            with self.subTest(job=job_name):
                body = extract_workflow_job_body(text, job_name)
                self.assertIn("needs: [scope, linux_build]", body)
                self.assertIn(
                    f"needs.scope.outputs.{scope_flag} == 'true' && "
                    "((needs.scope.outputs.linux_rust == 'true' && needs.linux_build.result == 'success') "
                    "|| needs.scope.outputs.linux_rust != 'true')",
                    body,
                )
                self.assertIn("name: linux-nextest-archive", body)
                self.assertIn(
                    'tar --zstd -xf "${RUNNER_TEMP}/linux-nextest-archive.tar.zst" -C . target/debug/ord',
                    body,
                )
                self.assertIn("uses: ./actions/setup-ci-tools", body)
                self.assertLess(
                    body.index("uses: ./actions/setup-ci-tools"),
                    body.index("run: scripts/sccache-probe.sh"),
                )

    def test_release_yml_packages_ord_tui_and_vscode_vsix(self) -> None:
        release_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("ord-tui-${TAG}-${TARGET}.tar.gz", release_text)
        self.assertIn("ord-tui-$($env:TAG)-$($env:TARGET).zip", release_text)
        self.assertIn("build_vscode:", release_text)
        self.assertIn("ordinality-vscode-${TAG}.vsix", release_text)


if __name__ == "__main__":
    unittest.main()

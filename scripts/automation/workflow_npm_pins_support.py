"""Shared contract-test helpers for pinned workflow npm CLI lockfiles."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

EXPECTED_NPM_TOOLS_VERSIONS: dict[str, str] = {
    "@google-cloud/spannercg": "0.1.19",
    "@sourcegraph/scip-python": "0.6.8",
    "@sourcegraph/scip-typescript": "0.6.2",
    "wrangler": "4.177.0",
}
EXPECTED_VSCODE_OVSX_VERSION = "0.10.10"

_NPX_YES_RE = re.compile(r"\bnpx\b[^\n#]*?(?:--yes\b|\s-y(?:\s|$))")
_NPM_INSTALL_RE = re.compile(
    r"\bnpm\b(?:\s+--[A-Za-z0-9_-]+(?:=\S+|\s+\S+)?)*\s+(?:install|i)\b"
)


def find_unpinned_workflow_npm_violations(workflow_name: str, text: str) -> list[str]:
    """Return violations for `npx --yes`/`npx -y` or lockfile-free `npm install`."""
    violations: list[str] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code = stripped.split("#", 1)[0]
        if _NPX_YES_RE.search(code):
            violations.append(
                f"{workflow_name}:{lineno}: forbidden 'npx --yes' / 'npx -y' invocation "
                f"({stripped!r}); pin the CLI in .github/npm-tools/package.json or "
                "editors/vscode/package.json and run 'npm ci --ignore-scripts'."
            )
        if _NPM_INSTALL_RE.search(code):
            violations.append(
                f"{workflow_name}:{lineno}: forbidden lockfile-free 'npm install' invocation "
                f"({stripped!r}); install from a committed package-lock.json via "
                "'npm ci --ignore-scripts'."
            )
    return violations


def assert_workflows_forbid_unpinned_npm_installs(
    test_case: unittest.TestCase,
    workflows_dir: Path,
) -> None:
    """Assert no workflow under `.github/workflows/` runs `npx --yes` or `npm install`."""
    workflow_files = sorted(
        path
        for path in workflows_dir.iterdir()
        if path.is_file() and path.suffix in {".yml", ".yaml"}
    )
    test_case.assertTrue(workflow_files, f"no workflow files found under {workflows_dir}")
    violations: list[str] = []
    for wf_path in workflow_files:
        violations.extend(
            find_unpinned_workflow_npm_violations(
                wf_path.name,
                wf_path.read_text(encoding="utf-8"),
            )
        )
    test_case.assertEqual(
        violations,
        [],
        "Workflows must install npm CLIs from committed lockfiles with 'npm ci --ignore-scripts':\n"
        + "\n".join(violations),
    )


def assert_vscode_publish_uses_locked_ovsx(
    test_case: unittest.TestCase,
    workflow_text: str,
    job_name: str,
    *,
    prerelease: bool,
) -> None:
    """Assert a VS Code publish job installs via `npm ci --ignore-scripts` and runs locked `ovsx`."""
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(match, f"missing job '{job_name}'")
    assert match is not None
    job_body = match.group(1)

    test_case.assertIn("npm ci --ignore-scripts", job_body, job_name)
    test_case.assertNotIn("npx --yes", job_body, job_name)
    test_case.assertIn("npx --no-install vsce publish", job_body, job_name)
    expected_ovsx = (
        "npx --no-install ovsx publish --pre-release"
        if prerelease
        else 'npx --no-install ovsx publish "${vsix}"'
    )
    test_case.assertIn(expected_ovsx, job_body, job_name)


def assert_npm_tools_lockfile_pins(test_case: unittest.TestCase, root: Path) -> None:
    """Assert `.github/npm-tools` and `editors/vscode` manifests and lockfiles pin expected CLIs."""
    npm_tools_dir = root / ".github" / "npm-tools"
    manifest_path = npm_tools_dir / "package.json"
    lock_path = npm_tools_dir / "package-lock.json"
    test_case.assertTrue(manifest_path.is_file(), f"missing {manifest_path}")
    test_case.assertTrue(lock_path.is_file(), f"missing {lock_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    lockfile = json.loads(lock_path.read_text(encoding="utf-8"))
    deps = manifest.get("dependencies") or {}
    packages = lockfile.get("packages") or {}
    for pkg_name, expected_ver in EXPECTED_NPM_TOOLS_VERSIONS.items():
        test_case.assertEqual(deps.get(pkg_name), expected_ver, pkg_name)
        entry = packages.get(f"node_modules/{pkg_name}")
        test_case.assertIsInstance(entry, dict, f"missing lockfile entry for {pkg_name}")
        assert isinstance(entry, dict)
        test_case.assertEqual(entry.get("version"), expected_ver, pkg_name)
        test_case.assertTrue(
            str(entry.get("integrity", "")).startswith("sha512-"),
            f"missing sha512 integrity hash for {pkg_name}",
        )

    vscode_dir = root / "editors" / "vscode"
    vscode_manifest = json.loads((vscode_dir / "package.json").read_text(encoding="utf-8"))
    vscode_lock = json.loads((vscode_dir / "package-lock.json").read_text(encoding="utf-8"))
    dev_deps = vscode_manifest.get("devDependencies") or {}
    test_case.assertEqual(dev_deps.get("ovsx"), EXPECTED_VSCODE_OVSX_VERSION)
    ovsx_entry = (vscode_lock.get("packages") or {}).get("node_modules/ovsx")
    test_case.assertIsInstance(ovsx_entry, dict, "missing lockfile entry for ovsx")
    assert isinstance(ovsx_entry, dict)
    test_case.assertEqual(ovsx_entry.get("version"), EXPECTED_VSCODE_OVSX_VERSION)
    test_case.assertTrue(
        str(ovsx_entry.get("integrity", "")).startswith("sha512-"),
        "missing sha512 integrity hash for ovsx",
    )

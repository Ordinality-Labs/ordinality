"""Unit tests for ord-mcp installation in scripts/install-ord.sh."""

from __future__ import annotations

import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.automation.test_install_ord import (
    REPO_ROOT,
    SH_INSTALLER,
    _create_tar_gz,
    _host_target_triple,
    _make_fake_gh,
    _make_ord_stub,
    _write_exec,
)

MCP_VERSION_JSON = (
    '{"schema":"ordinality.mcp.v1","command":"version","ok":true,'
    '"data":{"product":"ord-mcp","version":"0.1.0"}}'
)


def _make_mcp_stub(path: Path, tag: str = "v1") -> Path:
    return _write_exec(
        path,
        "#!/bin/sh\n"
        f"# {tag}\n"
        'if [ "$1" = "--version" ] && [ "$2" = "--json" ]; then\n'
        f"  printf '%s\\n' '{MCP_VERSION_JSON}'\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
    )


class InstallOrdMcpTests(unittest.TestCase):
    def _run_sh(self, args: list[str], path_env: str = "/usr/bin:/bin") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SH_INSTALLER), *args],
            cwd=REPO_ROOT,
            env={"PATH": path_env, "HOME": "/tmp"},
            capture_output=True,
            text=True,
            check=False,
        )

    def test_with_mcp_discovers_sibling_supports_upgrade_and_refuses_foreign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ord_v1 = _make_ord_stub(root / "build-v1" / "ord", tag="v1")
            mcp_v1 = _make_mcp_stub(root / "build-v1" / "ord-mcp", tag="v1")
            mcp_v2 = _make_mcp_stub(root / "build-v2" / "ord-mcp", tag="v2")
            prefix = root / "prefix"

            res = self._run_sh(["--bin", str(ord_v1), "--with-mcp", "--prefix", str(prefix)])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ordinality").is_file())
            self.assertTrue((prefix / "ord-mcp").is_file())

            refused = self._run_sh(["--bin", str(ord_v1), "--mcp-bin", str(mcp_v2), "--prefix", str(prefix)])
            self.assertEqual(refused.returncode, 1)
            self.assertIn("--upgrade", refused.stderr)

            upgraded = self._run_sh(
                ["--bin", str(ord_v1), "--mcp-bin", str(mcp_v2), "--upgrade", "--prefix", str(prefix)]
            )
            self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
            self.assertIn("upgraded Ordinality ord-mcp", upgraded.stdout)
            self.assertEqual((prefix / "ord-mcp").read_bytes(), mcp_v2.read_bytes())
            self.assertNotEqual(mcp_v1.read_bytes(), mcp_v2.read_bytes())

            foreign_prefix = root / "foreign-prefix"
            foreign_mcp = _write_exec(foreign_prefix / "ord-mcp", "#!/bin/sh\necho foreign\n")
            blocked = self._run_sh(
                ["--bin", str(ord_v1), "--mcp-bin", str(mcp_v2), "--upgrade", "--prefix", str(foreign_prefix)]
            )
            self.assertEqual(blocked.returncode, 1)
            self.assertIn("refusing to overwrite", blocked.stderr)
            self.assertEqual(foreign_mcp.read_text(encoding="utf-8"), "#!/bin/sh\necho foreign\n")
            self.assertFalse((foreign_prefix / "ord").exists())

    def test_with_mcp_downloads_and_verifies_prebuilt_archive(self) -> None:
        if platform.system() not in ("Linux", "Darwin"):
            self.skipTest("tar.gz archive test runs on Linux/macOS")
        target = _host_target_triple()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ord_v1 = _make_ord_stub(root / "build" / "ord", tag="v1")
            mcp_v1 = _make_mcp_stub(root / "build" / "ord-mcp", tag="v1")
            release_dir = root / "release"
            release_dir.mkdir()
            ord_archive = release_dir / f"ord-v0.1.0-{target}.tar.gz"
            mcp_archive = release_dir / f"ord-mcp-v0.1.0-{target}.tar.gz"
            ord_sha = _create_tar_gz(ord_archive, {"ord": ord_v1})
            mcp_sha = _create_tar_gz(mcp_archive, {"ord-mcp": mcp_v1})
            (release_dir / "SHA256SUMS").write_text(
                f"{ord_sha}  {ord_archive.name}\n{mcp_sha}  {mcp_archive.name}\n",
                encoding="utf-8",
            )
            gh_dir = root / "gh-bin"
            gh_log = root / "gh.log"
            _make_fake_gh(gh_dir, gh_log)
            prefix = root / "prefix"
            res = subprocess.run(
                [
                    "bash",
                    str(SH_INSTALLER),
                    "--with-mcp",
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix),
                ],
                cwd=REPO_ROOT,
                env={
                    "PATH": f"{gh_dir}:/usr/bin:/bin",
                    "HOME": str(root),
                    "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ord-mcp").is_file())
            self.assertIn(
                f"{mcp_archive.name} --repo Ordinality-Labs/ordinality",
                gh_log.read_text(encoding="utf-8"),
            )


if __name__ == "__main__":
    unittest.main()

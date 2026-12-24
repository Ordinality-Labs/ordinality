"""Unit tests for scripts/install-ord.sh (and scripts/install-ord.ps1 when pwsh is present)."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SH_INSTALLER = REPO_ROOT / "scripts" / "install-ord.sh"
PS1_INSTALLER = REPO_ROOT / "scripts" / "install-ord.ps1"

ORD_VERSION_JSON = (
    '{"schema":"ordinality.cli.v1","command":"version","ok":true,'
    '"data":{"product":"Ordinality","binary":"ord","version":"0.1.0"}}'
)
SIGN_VERSION_JSON = (
    '{"schema":"ordinality.sign.v1","command":"version","ok":true,'
    '"data":{"product":"pqvcs-sign","version":"0.1.0"}}'
)


def _write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_ord_stub(path: Path, tag: str = "v1") -> Path:
    return _write_exec(
        path,
        "#!/bin/sh\n"
        f"# {tag}\n"
        'if [ "$1" = "version" ] && [ "$2" = "--json" ]; then\n'
        f"  printf '%s\\n' '{ORD_VERSION_JSON}'\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
    )


def _make_sign_stub(path: Path, tag: str = "v1") -> Path:
    return _write_exec(
        path,
        "#!/bin/sh\n"
        f"# {tag}\n"
        'if [ "$1" = "--version" ] && [ "$2" = "--json" ]; then\n'
        f"  printf '%s\\n' '{SIGN_VERSION_JSON}'\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
    )


class InstallOrdShellTests(unittest.TestCase):
    def _run_sh(
        self, args: list[str], *, path_env: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        if path_env is not None:
            env["PATH"] = path_env
        return subprocess.run(
            ["bash", str(SH_INSTALLER), *args],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_warns_when_prefix_not_on_path_and_quiet_when_on_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ord_bin = _make_ord_stub(root / "build" / "ord")
            prefix = root / "prefix"
            base_path = "/usr/bin:/bin"

            res = self._run_sh(
                ["--bin", str(ord_bin), "--prefix", str(prefix)],
                path_env=base_path,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("is not on PATH", res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ordinality").is_file())

            res_on_path = self._run_sh(
                ["--bin", str(ord_bin), "--prefix", str(prefix)],
                path_env=f"{prefix}:{base_path}",
            )
            self.assertEqual(res_on_path.returncode, 0, res_on_path.stderr)
            self.assertNotIn("is not on PATH", res_on_path.stderr)

    def test_with_sign_discovers_sibling_and_supports_upgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ord_bin = _make_ord_stub(root / "build" / "ord", tag="v1")
            sign_bin = _make_sign_stub(root / "build" / "pqvcs-sign", tag="v1")
            prefix = root / "prefix"

            res = self._run_sh(
                ["--bin", str(ord_bin), "--with-sign", "--prefix", str(prefix)],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ordinality").is_file())
            self.assertTrue((prefix / "pqvcs-sign").is_file())

            # Without --upgrade, replacing pqvcs-sign with a newer build fails cleanly.
            sign_v2 = _make_sign_stub(root / "build2" / "pqvcs-sign", tag="v2")
            refused = self._run_sh(
                [
                    "--bin",
                    str(ord_bin),
                    "--sign-bin",
                    str(sign_v2),
                    "--prefix",
                    str(prefix),
                ],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(refused.returncode, 1)
            self.assertIn("--upgrade", refused.stderr)

            # With --upgrade, pqvcs-sign is atomically upgraded.
            upgraded = self._run_sh(
                [
                    "--bin",
                    str(ord_bin),
                    "--sign-bin",
                    str(sign_v2),
                    "--upgrade",
                    "--prefix",
                    str(prefix),
                ],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
            self.assertIn("upgraded Ordinality pqvcs-sign", upgraded.stdout)
            self.assertEqual(
                (prefix / "pqvcs-sign").read_bytes(), sign_v2.read_bytes()
            )
            self.assertNotEqual(sign_bin.read_bytes(), sign_v2.read_bytes())

    def test_collision_on_pqvcs_sign_aborts_before_writing_any_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ord_bin = _make_ord_stub(root / "build" / "ord")
            sign_bin = _make_sign_stub(root / "build" / "pqvcs-sign")
            prefix = root / "prefix"
            foreign = _write_exec(prefix / "pqvcs-sign", "#!/bin/sh\necho foreign\n")

            res = self._run_sh(
                [
                    "--bin",
                    str(ord_bin),
                    "--sign-bin",
                    str(sign_bin),
                    "--upgrade",
                    "--prefix",
                    str(prefix),
                ],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("refusing to overwrite unrelated or unidentified file", res.stderr)
            self.assertEqual(foreign.read_text(encoding="utf-8"), "#!/bin/sh\necho foreign\n")
            self.assertFalse((prefix / "ord").exists())
            self.assertFalse((prefix / "ordinality").exists())

    def test_rejects_unidentified_sign_bin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ord_bin = _make_ord_stub(root / "build" / "ord")
            bad_sign = _write_exec(root / "build" / "not-sign", "#!/bin/sh\necho nope\n")
            prefix = root / "prefix"

            res = self._run_sh(
                [
                    "--bin",
                    str(ord_bin),
                    "--sign-bin",
                    str(bad_sign),
                    "--prefix",
                    str(prefix),
                ],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("does not identify as Ordinality's pqvcs-sign", res.stderr)


@unittest.skipUnless(shutil.which("pwsh"), "pwsh is not installed")
class InstallOrdPowerShellTests(unittest.TestCase):
    def test_ps1_warns_not_on_path_and_installs_with_sign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ord_bin = _make_ord_stub(root / "build" / "ord")
            _make_sign_stub(root / "build" / "pqvcs-sign")
            prefix = root / "prefix"

            env = os.environ.copy()
            env["PATH"] = "/usr/bin:/bin:" + str(Path(shutil.which("pwsh")).parent)
            res = subprocess.run(
                [
                    "pwsh",
                    "-NoProfile",
                    "-File",
                    str(PS1_INSTALLER),
                    "-Bin",
                    str(ord_bin),
                    "-WithSign",
                    "-Prefix",
                    str(prefix),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("is not on PATH", res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ordinality").is_file())
            self.assertTrue((prefix / "pqvcs-sign").is_file())


if __name__ == "__main__":
    unittest.main()

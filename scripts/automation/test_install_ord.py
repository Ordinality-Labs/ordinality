"""Unit tests for scripts/install-ord.sh (and scripts/install-ord.ps1 when pwsh is present)."""

from __future__ import annotations

import contextlib
import hashlib
import os
import platform
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation import release_guard_test_support as guard_support
    from scripts.automation.harness_helpers import serve_directory
except ModuleNotFoundError:
    import release_guard_test_support as guard_support
    from harness_helpers import serve_directory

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
TUI_VERSION_JSON = (
    '{"schema":"ordinality.tui.v1","command":"version","ok":true,'
    '"data":{"product":"ord-tui","version":"0.1.0"}}'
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


def _make_tui_stub(path: Path, tag: str = "v1") -> Path:
    return _write_exec(
        path,
        "#!/bin/sh\n"
        f"# {tag}\n"
        'if [ "$1" = "--version" ] && [ "$2" = "--json" ]; then\n'
        f"  printf '%s\\n' '{TUI_VERSION_JSON}'\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
    )


def _host_target_triple() -> str:
    sys_name = platform.system()
    machine = platform.machine().lower()
    if sys_name == "Linux":
        return "aarch64-unknown-linux-gnu" if machine in ("aarch64", "arm64") else "x86_64-unknown-linux-gnu"
    if sys_name == "Darwin":
        return "aarch64-apple-darwin" if machine in ("aarch64", "arm64") else "x86_64-apple-darwin"
    raise unittest.SkipTest(f"unsupported host platform for tar.gz archive test: {sys_name}/{machine}")


def _create_tar_gz(archive_path: Path, files: dict[str, Path]) -> str:
    with tarfile.open(archive_path, "w:gz", compresslevel=1) as tf:
        for arcname, src in files.items():
            tf.add(src, arcname=arcname)
    return hashlib.sha256(archive_path.read_bytes()).hexdigest()


def _make_fake_gh(bin_dir: Path, log_path: Path) -> Path:
    return _write_exec(
        bin_dir / "gh",
        "#!/bin/sh\n"
        f'printf \'ARGS=%s\\n\' "$*" >> "{log_path}"\n'
        f'printf \'PQVCS_SIGNING_KEY=%s\\n\' "${{PQVCS_SIGNING_KEY-UNSET}}" >> "{log_path}"\n'
        f'printf \'INPUT_KEY=%s\\n\' "${{INPUT_KEY-UNSET}}" >> "{log_path}"\n'
        f'printf \'ACTIONS_ID_TOKEN_REQUEST_TOKEN=%s\\n\' "${{ACTIONS_ID_TOKEN_REQUEST_TOKEN-UNSET}}" >> "{log_path}"\n'
        'case " $* " in *" --signer-workflow "*) ;; *) echo "missing --signer-workflow" >&2; exit 1 ;; esac\n'
        'if [ "${FAIL_ATTESTATION-0}" = "1" ]; then echo "mock attestation failure" >&2; exit 1; fi\n'
        'echo "Verified attestation"\n'
        "exit 0\n",
    )


def _make_path_without_gh(bin_dir: Path, *, include_pwsh: str | None = None) -> str:
    bin_dir.mkdir(parents=True, exist_ok=True)
    for cmd in (
        "awk",
        "basename",
        "bash",
        "cat",
        "chmod",
        "cmp",
        "curl",
        "dirname",
        "env",
        "gzip",
        "ln",
        "mkdir",
        "mktemp",
        "mv",
        "rm",
        "sh",
        "sha256sum",
        "shasum",
        "tar",
        "uname",
        "unzip",
    ):
        resolved = shutil.which(cmd, path="/usr/bin:/bin")
        if resolved and not (bin_dir / cmd).exists():
            (bin_dir / cmd).symlink_to(resolved)
    if include_pwsh and not (bin_dir / "pwsh").exists():
        (bin_dir / "pwsh").symlink_to(include_pwsh)
    return str(bin_dir)


class InstallOrdShellTests(unittest.TestCase):
    _fixture_tmp: tempfile.TemporaryDirectory[str]
    no_gh_path: str
    ord_v1: Path
    sign_v1: Path
    tui_v1: Path
    sign_v2: Path
    tui_v2: Path
    bad_sign: Path
    target: str | None
    release_all_dir: Path
    ord_archive_path: Path
    sign_archive_name: str
    tui_archive_name: str
    bundled_release_dir: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._fixture_tmp = tempfile.TemporaryDirectory()
        root = Path(cls._fixture_tmp.name)
        cls.no_gh_path = _make_path_without_gh(root / "no-gh-bin")
        cls.ord_v1 = _make_ord_stub(root / "build-v1" / "ord", tag="v1")
        cls.sign_v1 = _make_sign_stub(root / "build-v1" / "pqvcs-sign", tag="v1")
        cls.tui_v1 = _make_tui_stub(root / "build-v1" / "ord-tui", tag="v1")
        cls.sign_v2 = _make_sign_stub(root / "build-v2" / "pqvcs-sign", tag="v2")
        cls.tui_v2 = _make_tui_stub(root / "build-v2" / "ord-tui", tag="v2")
        cls.bad_sign = _write_exec(root / "build-bad" / "not-sign", "#!/bin/sh\necho nope\n")

        if platform.system() in ("Linux", "Darwin"):
            target = _host_target_triple()
            cls.target = target
            cls.release_all_dir = root / "release-all"
            cls.release_all_dir.mkdir()
            cls.ord_archive_path = cls.release_all_dir / f"ord-v0.1.0-{target}.tar.gz"
            sign_archive = cls.release_all_dir / f"pqvcs-sign-v0.1.0-{target}.tar.gz"
            tui_archive = cls.release_all_dir / f"ord-tui-v0.1.0-{target}.tar.gz"
            cls.sign_archive_name = sign_archive.name
            cls.tui_archive_name = tui_archive.name
            ord_sha = _create_tar_gz(cls.ord_archive_path, {"ord": cls.ord_v1})
            sign_sha = _create_tar_gz(sign_archive, {"pqvcs-sign": cls.sign_v1})
            tui_sha = _create_tar_gz(tui_archive, {"ord-tui": cls.tui_v1})
            (cls.release_all_dir / "SHA256SUMS").write_text(
                f"{ord_sha}  {cls.ord_archive_path.name}\n"
                f"{sign_sha}  {sign_archive.name}\n"
                f"{tui_sha}  {tui_archive.name}\n",
                encoding="utf-8",
            )

            cls.bundled_release_dir = root / "release-bundled"
            cls.bundled_release_dir.mkdir()
            assets_dir = root / "assets"
            assets_dir.mkdir()

            def _asset(rel: str, text: str) -> Path:
                p = assets_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
                return p

            ord_files: dict[str, Path] = {
                "ord": cls.ord_v1,
                "completions/ord.bash": _asset("ord/completions/ord.bash", "# ord bash v1\n"),
                "completions/_ord": _asset("ord/completions/_ord", "# ord zsh v1\n"),
                "completions/ord.fish": _asset("ord/completions/ord.fish", "# ord fish v1\n"),
                "completions/_ord.ps1": _asset("ord/completions/_ord.ps1", "# ord ps1 v1\n"),
                "completions/ordinality.bash": _asset("ord/completions/ordinality.bash", "# ordinality bash v1\n"),
                "completions/_ordinality": _asset("ord/completions/_ordinality", "# ordinality zsh v1\n"),
                "completions/ordinality.fish": _asset("ord/completions/ordinality.fish", "# ordinality fish v1\n"),
                "completions/_ordinality.ps1": _asset("ord/completions/_ordinality.ps1", "# ordinality ps1 v1\n"),
                "share/man/man1/ord.1": _asset("ord/man/ord.1", ".TH ORD 1\n"),
                "share/man/man1/ord-git-push.1": _asset("ord/man/ord-git-push.1", ".TH ORD-GIT-PUSH 1\n"),
                "share/man/man1/ordinality.1": _asset("ord/man/ordinality.1", ".TH ORDINALITY 1\n"),
                "share/man/man1/ordinality-git-push.1": _asset("ord/man/ordinality-git-push.1", ".TH ORDINALITY-GIT-PUSH 1\n"),
            }
            sign_files: dict[str, Path] = {
                "pqvcs-sign": cls.sign_v1,
                "completions/pqvcs-sign.bash": _asset("sign/completions/pqvcs-sign.bash", "# sign bash v1\n"),
                "completions/_pqvcs-sign": _asset("sign/completions/_pqvcs-sign", "# sign zsh v1\n"),
                "completions/pqvcs-sign.fish": _asset("sign/completions/pqvcs-sign.fish", "# sign fish v1\n"),
                "completions/_pqvcs-sign.ps1": _asset("sign/completions/_pqvcs-sign.ps1", "# sign ps1 v1\n"),
                "share/man/man1/pqvcs-sign.1": _asset("sign/man/pqvcs-sign.1", ".TH PQVCS-SIGN 1\n"),
                "share/man/man1/pqvcs-sign-keygen.1": _asset("sign/man/pqvcs-sign-keygen.1", ".TH PQVCS-SIGN-KEYGEN 1\n"),
            }
            b_ord_archive = cls.bundled_release_dir / f"ord-v0.1.0-{target}.tar.gz"
            b_sign_archive = cls.bundled_release_dir / f"pqvcs-sign-v0.1.0-{target}.tar.gz"
            b_ord_sha = _create_tar_gz(b_ord_archive, ord_files)
            b_sign_sha = _create_tar_gz(b_sign_archive, sign_files)
            (cls.bundled_release_dir / "SHA256SUMS").write_text(
                f"{b_ord_sha}  {b_ord_archive.name}\n{b_sign_sha}  {b_sign_archive.name}\n",
                encoding="utf-8",
            )
        else:
            cls.target = None

    @classmethod
    def tearDownClass(cls) -> None:
        cls._fixture_tmp.cleanup()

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
            prefix = root / "prefix"
            base_path = "/usr/bin:/bin"

            res = self._run_sh(
                ["--bin", str(self.ord_v1), "--prefix", str(prefix)],
                path_env=base_path,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("is not on PATH", res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ordinality").is_file())

            res_on_path = self._run_sh(
                ["--bin", str(self.ord_v1), "--prefix", str(prefix)],
                path_env=f"{prefix}:{base_path}",
            )
            self.assertEqual(res_on_path.returncode, 0, res_on_path.stderr)
            self.assertNotIn("is not on PATH", res_on_path.stderr)

    def test_with_sign_discovers_sibling_and_supports_upgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "prefix"

            res = self._run_sh(
                ["--bin", str(self.ord_v1), "--with-sign", "--prefix", str(prefix)],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ordinality").is_file())
            self.assertTrue((prefix / "pqvcs-sign").is_file())

            # Without --upgrade, replacing pqvcs-sign with a newer build fails cleanly.
            refused = self._run_sh(
                [
                    "--bin",
                    str(self.ord_v1),
                    "--sign-bin",
                    str(self.sign_v2),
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
                    str(self.ord_v1),
                    "--sign-bin",
                    str(self.sign_v2),
                    "--upgrade",
                    "--prefix",
                    str(prefix),
                ],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
            self.assertIn("upgraded Ordinality pqvcs-sign", upgraded.stdout)
            self.assertEqual(
                (prefix / "pqvcs-sign").read_bytes(), self.sign_v2.read_bytes()
            )
            self.assertNotEqual(self.sign_v1.read_bytes(), self.sign_v2.read_bytes())

    def test_with_tui_discovers_sibling_supports_upgrade_and_refuses_foreign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "prefix"

            res = self._run_sh(
                ["--bin", str(self.ord_v1), "--with-tui", "--prefix", str(prefix)],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ordinality").is_file())
            self.assertTrue((prefix / "ord-tui").is_file())

            # Replacing ord-tui without --upgrade fails cleanly.
            refused = self._run_sh(
                ["--bin", str(self.ord_v1), "--tui-bin", str(self.tui_v2), "--prefix", str(prefix)],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(refused.returncode, 1)
            self.assertIn("--upgrade", refused.stderr)

            # With --upgrade, ord-tui is atomically upgraded.
            upgraded = self._run_sh(
                [
                    "--bin",
                    str(self.ord_v1),
                    "--tui-bin",
                    str(self.tui_v2),
                    "--upgrade",
                    "--prefix",
                    str(prefix),
                ],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
            self.assertIn("upgraded Ordinality ord-tui", upgraded.stdout)
            self.assertEqual((prefix / "ord-tui").read_bytes(), self.tui_v2.read_bytes())
            self.assertNotEqual(self.tui_v1.read_bytes(), self.tui_v2.read_bytes())

            # Unidentified file at <prefix>/ord-tui is never overwritten even with --upgrade.
            foreign_prefix = root / "foreign-prefix"
            foreign_tui = _write_exec(foreign_prefix / "ord-tui", "#!/bin/sh\necho foreign\n")
            blocked = self._run_sh(
                [
                    "--bin",
                    str(self.ord_v1),
                    "--tui-bin",
                    str(self.tui_v2),
                    "--upgrade",
                    "--prefix",
                    str(foreign_prefix),
                ],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(blocked.returncode, 1)
            self.assertIn("refusing to overwrite", blocked.stderr)
            self.assertEqual(foreign_tui.read_text(encoding="utf-8"), "#!/bin/sh\necho foreign\n")
            self.assertFalse((foreign_prefix / "ord").exists())

    def test_with_tui_downloads_and_verifies_prebuilt_archive(self) -> None:
        _host_target_triple()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh_dir = root / "gh-bin"
            gh_log = root / "gh.log"
            _make_fake_gh(gh_dir, gh_log)
            prefix = root / "prefix"
            env = {
                "PATH": f"{gh_dir}:/usr/bin:/bin",
                "HOME": str(root),
                "ORD_RELEASE_BASE_URL": self.release_all_dir.as_uri(),
            }
            res = subprocess.run(
                [
                    "bash",
                    str(SH_INSTALLER),
                    "--with-tui",
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ord-tui").is_file())
            log_text = gh_log.read_text(encoding="utf-8")
            self.assertIn(f"{self.tui_archive_name} --repo Ordinality-Labs/ordinality --signer-workflow Ordinality-Labs/ordinality/.github/workflows/release.yml", log_text)

    def test_collision_on_pqvcs_sign_aborts_before_writing_any_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "prefix"
            foreign = _write_exec(prefix / "pqvcs-sign", "#!/bin/sh\necho foreign\n")

            res = self._run_sh(
                [
                    "--bin",
                    str(self.ord_v1),
                    "--sign-bin",
                    str(self.sign_v1),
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
            prefix = root / "prefix"

            res = self._run_sh(
                [
                    "--bin",
                    str(self.ord_v1),
                    "--sign-bin",
                    str(self.bad_sign),
                    "--prefix",
                    str(prefix),
                ],
                path_env="/usr/bin:/bin",
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("does not identify as Ordinality's pqvcs-sign", res.stderr)

    def test_help_documents_skip_attestation(self) -> None:
        res = self._run_sh(["--help"], path_env="/usr/bin:/bin")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--skip-attestation", res.stdout)

    def test_prebuilt_enforces_attestation_strips_secrets_and_honors_custom_repo(self) -> None:
        _host_target_triple()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "prefix"
            gh_dir = root / "fake-gh"
            gh_log = root / "gh.log"
            _make_fake_gh(gh_dir, gh_log)

            env = {
                "PATH": f"{gh_dir}:/usr/bin:/bin",
                "HOME": str(root),
                "ORD_RELEASE_BASE_URL": self.release_all_dir.as_uri(),
                "ORD_RELEASE_REPO": "Example-Org/custom-ordinality",
                "PQVCS_SIGNING_KEY": "secret-signing-key",
                "INPUT_KEY": "secret-input-key",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "secret-oidc-token",
            }
            res = subprocess.run(
                [
                    "bash",
                    str(SH_INSTALLER),
                    "--with-sign",
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((prefix / "ord").is_file())
            self.assertTrue((prefix / "ordinality").is_file())
            self.assertTrue((prefix / "pqvcs-sign").is_file())

            log_text = gh_log.read_text(encoding="utf-8")
            self.assertIn(f"{self.ord_archive_path.name} --repo Example-Org/custom-ordinality --signer-workflow Example-Org/custom-ordinality/.github/workflows/release.yml", log_text)
            self.assertIn(f"{self.sign_archive_name} --repo Example-Org/custom-ordinality --signer-workflow Example-Org/custom-ordinality/.github/workflows/release.yml", log_text)
            self.assertEqual(log_text.count("PQVCS_SIGNING_KEY=UNSET"), 2)
            self.assertEqual(log_text.count("INPUT_KEY=UNSET"), 2)
            self.assertEqual(log_text.count("ACTIONS_ID_TOKEN_REQUEST_TOKEN=UNSET"), 2)
            self.assertNotIn("secret-signing-key", log_text); self.assertNotIn("secret-input-key", log_text); self.assertNotIn("secret-oidc-token", log_text)
            target = _host_target_triple()
            guard_support.assert_preview_tag_signer_workflow(self, script_path=SH_INSTALLER, args_builder=lambda dst, _r, t: ["--version", t, "--prefix", str(dst)], archive_maker=lambda r, t: (f"ord-{t}-{target}.tar.gz", _create_tar_gz(r / f"ord-{t}-{target}.tar.gz", {"ord": self.ord_v1})), fake_gh_maker=_make_fake_gh)

    def test_prebuilt_missing_gh_fails_closed_with_remediation(self) -> None:
        _host_target_triple()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "prefix"

            env = {
                "PATH": self.no_gh_path,
                "HOME": str(root),
                "ORD_RELEASE_BASE_URL": self.release_all_dir.as_uri(),
            }
            res = subprocess.run(
                ["bash", str(SH_INSTALLER), "--version", "v0.1.0", "--prefix", str(prefix)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("gh", res.stderr)
            self.assertIn("--from-source", res.stderr)
            self.assertIn("--skip-attestation", res.stderr)
            self.assertFalse(prefix.exists())

    def test_prebuilt_failed_attestation_aborts_before_execution_or_write(self) -> None:
        target = _host_target_triple()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release_dir = root / "release"
            release_dir.mkdir()
            prefix = root / "prefix"
            marker = root / "executed.marker"
            gh_dir = root / "fake-gh"
            _make_fake_gh(gh_dir, root / "gh.log")

            trapped_ord = _write_exec(
                root / "src" / "ord",
                f"#!/bin/sh\necho ran > '{marker}'\nprintf '%s\\n' '{ORD_VERSION_JSON}'\n",
            )
            ord_archive = release_dir / f"ord-v0.1.0-{target}.tar.gz"
            ord_sha = _create_tar_gz(ord_archive, {"ord": trapped_ord})
            (release_dir / "SHA256SUMS").write_text(f"{ord_sha}  {ord_archive.name}\n", encoding="utf-8")

            env = {
                "PATH": f"{gh_dir}:/usr/bin:/bin",
                "HOME": str(root),
                "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                "FAIL_ATTESTATION": "1",
            }
            res = subprocess.run(
                ["bash", str(SH_INSTALLER), "--version", "v0.1.0", "--prefix", str(prefix)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("attestation verification failed", res.stderr)
            self.assertFalse(marker.exists(), "unverified archive binary must never be executed")
            self.assertFalse(prefix.exists())

    def test_skip_attestation_allows_no_gh_but_still_enforces_sha256(self) -> None:
        _host_target_triple()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "prefix"

            env = {
                "PATH": self.no_gh_path,
                "HOME": str(root),
                "ORD_RELEASE_BASE_URL": self.release_all_dir.as_uri(),
            }
            ok_res = subprocess.run(
                ["bash", str(SH_INSTALLER), "--version", "v0.1.0", "--prefix", str(prefix), "--skip-attestation"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertTrue((prefix / "ord").is_file())

            # Tampered checksum still fails closed even with --skip-attestation.
            bad_release_dir = root / "bad-release"
            bad_release_dir.mkdir()
            (bad_release_dir / self.ord_archive_path.name).symlink_to(self.ord_archive_path)
            (bad_release_dir / "SHA256SUMS").write_text(
                f"{'0' * 64}  {self.ord_archive_path.name}\n", encoding="utf-8"
            )
            bad_prefix = root / "prefix-bad-sha"
            bad_res = subprocess.run(
                ["bash", str(SH_INSTALLER), "--version", "v0.1.0", "--prefix", str(bad_prefix), "--skip-attestation"],
                cwd=REPO_ROOT,
                env=dict(env, ORD_RELEASE_BASE_URL=bad_release_dir.as_uri()),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_res.returncode, 1)
            self.assertIn("SHA-256 checksum mismatch", bad_res.stderr)
            self.assertFalse(bad_prefix.exists())

    def test_installs_bundled_assets_and_respects_no_assets_alias_only_and_overwrite_guard(self) -> None:
        _host_target_triple()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {
                "PATH": self.no_gh_path,
                "HOME": str(root / "home"),
                "ORD_RELEASE_BASE_URL": self.bundled_release_dir.as_uri(),
            }
            (root / "home").mkdir()

            # 1. Full install with --with-sign into <root>/custom/bin derives <root>/custom/share.
            prefix_full = root / "custom" / "bin"
            share_full = root / "custom" / "share"
            # Pre-seed an unrelated user completion file to verify non-clobber without --upgrade.
            existing_comp = share_full / "bash-completion" / "completions" / "ord"
            existing_comp.parent.mkdir(parents=True, exist_ok=True)
            existing_comp.write_text("# user custom completion\n", encoding="utf-8")

            res = subprocess.run(
                [
                    "bash", str(SH_INSTALLER),
                    "--version", "v0.1.0",
                    "--with-sign",
                    "--prefix", str(prefix_full),
                    "--skip-attestation",
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            # Pre-existing unrelated file must be preserved without --upgrade.
            self.assertEqual(existing_comp.read_text(encoding="utf-8"), "# user custom completion\n")
            self.assertIn("skipping existing asset", res.stderr)
            # Other bundled assets for ord, ordinality, and pqvcs-sign are installed.
            for rel in (
                "bash-completion/completions/ordinality",
                "bash-completion/completions/pqvcs-sign",
                "zsh/site-functions/_ord",
                "zsh/site-functions/_ordinality",
                "zsh/site-functions/_pqvcs-sign",
                "fish/vendor_completions.d/ord.fish",
                "fish/vendor_completions.d/ordinality.fish",
                "fish/vendor_completions.d/pqvcs-sign.fish",
                "powershell/completions/_ord.ps1",
                "powershell/completions/_ordinality.ps1",
                "powershell/completions/_pqvcs-sign.ps1",
                "man/man1/ord.1",
                "man/man1/ord-git-push.1",
                "man/man1/ordinality.1",
                "man/man1/ordinality-git-push.1",
                "man/man1/pqvcs-sign.1",
                "man/man1/pqvcs-sign-keygen.1",
            ):
                self.assertTrue((share_full / rel).is_file(), f"missing installed asset: {rel}")

            # 2. --upgrade replaces the existing completion file.
            res_up = subprocess.run(
                [
                    "bash", str(SH_INSTALLER),
                    "--version", "v0.1.0",
                    "--with-sign",
                    "--upgrade",
                    "--prefix", str(prefix_full),
                    "--skip-attestation",
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_up.returncode, 0, res_up.stderr)
            self.assertEqual(existing_comp.read_text(encoding="utf-8"), "# ord bash v1\n")

            # 3. --no-assets skips installing completions and man pages.
            prefix_no_assets = root / "no-assets" / "bin"
            share_no_assets = root / "no-assets" / "share"
            res_no_assets = subprocess.run(
                [
                    "bash", str(SH_INSTALLER),
                    "--version", "v0.1.0",
                    "--no-assets",
                    "--prefix", str(prefix_no_assets),
                    "--skip-attestation",
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_no_assets.returncode, 0, res_no_assets.stderr)
            self.assertTrue((prefix_no_assets / "ord").is_file())
            self.assertFalse(share_no_assets.exists())

            # 4. --alias-only installs ordinality assets and omits ord assets.
            prefix_alias = root / "alias-only" / "bin"
            share_alias = root / "alias-only" / "share"
            res_alias = subprocess.run(
                [
                    "bash", str(SH_INSTALLER),
                    "--version", "v0.1.0",
                    "--alias-only",
                    "--prefix", str(prefix_alias),
                    "--skip-attestation",
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_alias.returncode, 0, res_alias.stderr)
            self.assertTrue((share_alias / "bash-completion/completions/ordinality").is_file())
            self.assertTrue((share_alias / "man/man1/ordinality-git-push.1").is_file())
            self.assertFalse((share_alias / "bash-completion/completions/ord").exists())
            self.assertFalse((share_alias / "man/man1/ord.1").exists())


class InstallOrdPowerShellContractTests(unittest.TestCase):
    def test_ps1_enforces_attestation_and_strips_secrets_before_extraction(self) -> None:
        text = PS1_INSTALLER.read_text(encoding="utf-8")
        self.assertIn("[switch]$SkipAttestation", text)
        self.assertIn("-SkipAttestation", text)
        self.assertIn("-FromSource", text)
        self.assertIn("gh CLI is required for build provenance attestation verification", text)
        self.assertIn("attestation verify $ArchivePath --repo $Repo --signer-workflow $signerWorkflow", text); self.assertIn("$Repo/.github/workflows/preview-release.yml", text); self.assertIn("$Repo/.github/workflows/release.yml", text)
        for secret in ("PQVCS_SIGNING_KEY", "INPUT_KEY", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
            self.assertIn(secret, text)

        sha_idx = text.index("SHA-256 checksum mismatch")
        att_idx = text.index("Test-ArchiveAttestation $archivePath $archiveName $repo $tag")
        extract_idx = text.index('$extractDir = Join-Path $stagePath ("extract-$Tool")')
        self.assertLess(sha_idx, att_idx); self.assertLess(att_idx, extract_idx)

    def test_ps1_supports_bundled_assets_and_no_assets_flag(self) -> None:
        text = PS1_INSTALLER.read_text(encoding="utf-8")
        for token in (
            "[switch]$NoAssets",
            "Resolve-ShareDir",
            "Install-BundledAssets",
            "bash-completion",
            "site-functions",
            "vendor_completions.d",
            "man1",
            "skipping existing asset",
        ):
            self.assertIn(token, text)
        self.assertNotIn("$PROFILE", text)


@unittest.skipUnless(shutil.which("pwsh"), "pwsh is not installed")
class InstallOrdPowerShellTests(unittest.TestCase):
    _stack: contextlib.ExitStack
    pwsh_bin: str | None
    pwsh_dir: str
    ord_bin: Path
    sign_bin: Path
    ord_archive_name: str
    sign_archive_name: str
    no_gh_path: str
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls._stack = contextlib.ExitStack()
        root = Path(cls._stack.enter_context(tempfile.TemporaryDirectory()))
        cls.pwsh_bin = shutil.which("pwsh")
        cls.pwsh_dir = str(Path(cls.pwsh_bin).parent) if cls.pwsh_bin else ""
        cls.ord_bin = _make_ord_stub(root / "build" / "ord")
        cls.sign_bin = _make_sign_stub(root / "build" / "pqvcs-sign")
        if cls.pwsh_bin and platform.system() in ("Linux", "Darwin"):
            target = _host_target_triple()
            release_dir = root / "release"
            release_dir.mkdir()
            ord_archive = release_dir / f"ord-v0.1.0-{target}.tar.gz"
            sign_archive = release_dir / f"pqvcs-sign-v0.1.0-{target}.tar.gz"
            cls.ord_archive_name = ord_archive.name
            cls.sign_archive_name = sign_archive.name
            ord_sha = _create_tar_gz(ord_archive, {"ord": cls.ord_bin})
            sign_sha = _create_tar_gz(sign_archive, {"pqvcs-sign": cls.sign_bin})
            (release_dir / "SHA256SUMS").write_text(
                f"{ord_sha}  {ord_archive.name}\n{sign_sha}  {sign_archive.name}\n",
                encoding="utf-8",
            )
            cls.no_gh_path = _make_path_without_gh(root / "no-gh-bin", include_pwsh=cls.pwsh_bin)
            cls.base_url = cls._stack.enter_context(serve_directory(release_dir))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stack.close()

    def test_ps1_warns_not_on_path_and_installs_with_sign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = root / "prefix"

            env = os.environ.copy()
            env["PATH"] = f"/usr/bin:/bin:{self.pwsh_dir}"
            res = subprocess.run(
                [
                    "pwsh",
                    "-NoProfile",
                    "-File",
                    str(PS1_INSTALLER),
                    "-Bin",
                    str(self.ord_bin),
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

    def test_ps1_prebuilt_attestation_enforcement_and_opt_out(self) -> None:
        _host_target_triple()
        assert self.pwsh_bin is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh_dir = root / "fake-gh"
            gh_log = root / "gh.log"
            _make_fake_gh(gh_dir, gh_log)

            base_env = {
                "HOME": str(root),
                "ORD_RELEASE_BASE_URL": self.base_url,
                "PQVCS_SIGNING_KEY": "dummy-signing-value",
                "INPUT_KEY": "dummy-input-value",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "dummy-oidc-value",
            }
            prefix_ok = root / "prefix-ok"
            res_ok = subprocess.run(
                [
                    "pwsh",
                    "-NoProfile",
                    "-File",
                    str(PS1_INSTALLER),
                    "-WithSign",
                    "-Version",
                    "v0.1.0",
                    "-Prefix",
                    str(prefix_ok),
                ],
                cwd=REPO_ROOT,
                env=dict(base_env, PATH=f"{gh_dir}:/usr/bin:/bin:{self.pwsh_dir}"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertTrue((prefix_ok / "ord").is_file())
            self.assertTrue((prefix_ok / "pqvcs-sign").is_file())
            log_text = gh_log.read_text(encoding="utf-8")
            self.assertIn(f"{self.ord_archive_name} --repo Ordinality-Labs/ordinality --signer-workflow Ordinality-Labs/ordinality/.github/workflows/release.yml", log_text)
            self.assertIn(f"{self.sign_archive_name} --repo Ordinality-Labs/ordinality --signer-workflow Ordinality-Labs/ordinality/.github/workflows/release.yml", log_text)
            self.assertEqual(log_text.count("PQVCS_SIGNING_KEY=UNSET"), 2)
            self.assertEqual(log_text.count("INPUT_KEY=UNSET"), 2)
            self.assertEqual(log_text.count("ACTIONS_ID_TOKEN_REQUEST_TOKEN=UNSET"), 2)

            # Missing gh fails closed with remediation guidance.
            prefix_no_gh = root / "prefix-no-gh"
            res_no_gh = subprocess.run(
                [
                    "pwsh",
                    "-NoProfile",
                    "-File",
                    str(PS1_INSTALLER),
                    "-Version",
                    "v0.1.0",
                    "-Prefix",
                    str(prefix_no_gh),
                ],
                cwd=REPO_ROOT,
                env=dict(base_env, PATH=self.no_gh_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_no_gh.returncode, 1)
            self.assertIn("-FromSource", res_no_gh.stderr)
            self.assertIn("-SkipAttestation", res_no_gh.stderr)
            self.assertFalse(prefix_no_gh.exists())

            # Failing gh fails closed before writing to prefix.
            prefix_fail = root / "prefix-fail"
            res_fail = subprocess.run(
                [
                    "pwsh",
                    "-NoProfile",
                    "-File",
                    str(PS1_INSTALLER),
                    "-Version",
                    "v0.1.0",
                    "-Prefix",
                    str(prefix_fail),
                ],
                cwd=REPO_ROOT,
                env=dict(base_env, PATH=f"{gh_dir}:/usr/bin:/bin:{self.pwsh_dir}", FAIL_ATTESTATION="1"),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_fail.returncode, 1)
            self.assertIn("attestation verification failed", res_fail.stderr)
            self.assertFalse(prefix_fail.exists())

            # -SkipAttestation succeeds without gh.
            prefix_skip = root / "prefix-skip"
            res_skip = subprocess.run(
                [
                    "pwsh",
                    "-NoProfile",
                    "-File",
                    str(PS1_INSTALLER),
                    "-Version",
                    "v0.1.0",
                    "-Prefix",
                    str(prefix_skip),
                    "-SkipAttestation",
                ],
                cwd=REPO_ROOT,
                env=dict(base_env, PATH=self.no_gh_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_skip.returncode, 0, res_skip.stderr)
            self.assertTrue((prefix_skip / "ord").is_file())


if __name__ == "__main__":
    unittest.main()

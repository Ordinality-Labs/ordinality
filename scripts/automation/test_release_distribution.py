#!/usr/bin/env python3
"""Tests for multi-platform release workflow, installers, fetcher, and Homebrew formula."""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

try:
    from scripts.automation import release_guard_test_support as guard_support, release_workflow_test_support as wf_support, workflow_npm_pins_support as npm_pins
    from scripts.automation.harness_helpers import serve_directory
except ModuleNotFoundError:
    import release_guard_test_support as guard_support, release_workflow_test_support as wf_support, workflow_npm_pins_support as npm_pins
    from harness_helpers import serve_directory

ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = ROOT / "scripts" / "install-ord.sh"
INSTALL_PS1 = ROOT / "scripts" / "install-ord.ps1"
FETCH_SH = ROOT / "scripts" / "fetch-release-binary.sh"
RENDER_BREW = ROOT / "scripts" / "render-homebrew-formula.py"
BREW_TMPL = ROOT / "packaging" / "homebrew" / "ordinality.rb.tmpl"
RELEASE_YML = ROOT / ".github" / "workflows" / "release.yml"
SIGN_ACTION_YML = ROOT / "actions" / "sign" / "action.yml"
VERIFY_ACTION_YML = ROOT / "actions" / "verify-proof" / "action.yml"

FAKE_ORD_SCRIPT = """#!/bin/sh
if [ "$1" = "version" ] && [ "$2" = "--json" ]; then
    printf '{"schema":"ordinality.cli.v1","command":"version","ok":true,"data":{"product":"Ordinality","binary":"ord","version":"0.1.0"}}\\n'
    exit 0
fi
exit 0
"""

FAKE_ORD_V2_SCRIPT = """#!/bin/sh
if [ "$1" = "version" ] && [ "$2" = "--json" ]; then
    printf '{"schema":"ordinality.cli.v1","command":"version","ok":true,"data":{"product":"Ordinality","binary":"ord","version":"0.2.0"}}\\n'
    exit 0
fi
exit 0
"""

FAKE_SIGN_SCRIPT = """#!/bin/sh
if [ "$1" = "--version" ] && [ "$2" = "--json" ]; then
    printf '{"schema":"ordinality.sign.v1","command":"version","ok":true,"data":{"product":"pqvcs-sign","version":"0.1.0"}}\\n'
    exit 0
fi
if [ "$1" = "--version" ]; then
    printf 'pqvcs-sign 0.1.0\\n'
    exit 0
fi
exit 0
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXOTH | stat.S_IXGRP)
    return path


def make_fake_gh(bin_dir: Path, log_path: Path) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    return make_executable(
        bin_dir / "gh",
        f"""#!/bin/sh
printf 'ARGS=%s\\n' "$*" >> "{log_path}"
printf 'INPUT_KEY=%s\\n' "${{INPUT_KEY-UNSET}}" >> "{log_path}"
printf 'PQVCS_SIGNING_KEY=%s\\n' "${{PQVCS_SIGNING_KEY-UNSET}}" >> "{log_path}"
printf 'ACTIONS_ID_TOKEN_REQUEST_TOKEN=%s\\n' "${{ACTIONS_ID_TOKEN_REQUEST_TOKEN-UNSET}}" >> "{log_path}"
case " $* " in *" --signer-workflow "*) ;; *) echo "missing --signer-workflow" >&2; exit 1 ;; esac
if [ "${{FAIL_ATTESTATION-0}}" = "1" ]; then echo "attestation verification failed" >&2; exit 1; fi
exit 0
""",
    )


def make_path_without_gh(bin_dir: Path) -> str:
    bin_dir.mkdir(parents=True, exist_ok=True)
    for cmd in ("awk", "basename", "bash", "cat", "chmod", "cmp", "curl", "dirname", "env", "gzip", "ln", "mkdir", "mktemp", "mv", "rm", "sh", "sha256sum", "shasum", "tar", "uname", "unzip"):
        resolved = shutil.which(cmd, path="/usr/bin:/bin")
        if resolved and not (bin_dir / cmd).exists():
            (bin_dir / cmd).symlink_to(resolved)
    return str(bin_dir)


def create_tar_gz(archive_path: Path, files: dict[str, Path]) -> str:
    with tarfile.open(archive_path, "w:gz", compresslevel=1) as tf:
        for arcname, src in files.items():
            tf.add(src, arcname=arcname)
    return sha256_file(archive_path)


def create_zip(archive_path: Path, files: dict[str, Path]) -> str:
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, src in files.items():
            zf.write(src, arcname=arcname)
    return sha256_file(archive_path)


def parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class ReleaseDistributionTests(unittest.TestCase):
    _stack: contextlib.ExitStack
    no_gh_path: str
    fake_ord: Path
    fake_ord_v2: Path
    fake_sign: Path
    release_dir: Path
    ord_v1_archive: Path
    ord_v1_digest: str
    sign_v1_archive: Path
    sign_v1_digest: str
    six_target_dirs: dict[str, Path]
    http_base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls._stack = contextlib.ExitStack()
        root = Path(cls._stack.enter_context(tempfile.TemporaryDirectory()))
        cls.no_gh_path = make_path_without_gh(root / "no-gh-bin")
        cls.fake_ord = make_executable(root / "ord", FAKE_ORD_SCRIPT)
        cls.fake_ord_v2 = make_executable(root / "ord-v2", FAKE_ORD_V2_SCRIPT)
        cls.fake_sign = make_executable(root / "pqvcs-sign", FAKE_SIGN_SCRIPT)
        fake_ord_exe = make_executable(root / "ord.exe", FAKE_ORD_SCRIPT)

        cls.release_dir = root / "release"
        cls.release_dir.mkdir()
        cls.ord_v1_archive = cls.release_dir / "ord-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
        ord_v2_archive = cls.release_dir / "ord-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
        cls.sign_v1_archive = cls.release_dir / "pqvcs-sign-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
        cls.ord_v1_digest = create_tar_gz(cls.ord_v1_archive, {"ord": cls.fake_ord})
        ord_v2_digest = create_tar_gz(ord_v2_archive, {"ord": cls.fake_ord_v2})
        cls.sign_v1_digest = create_tar_gz(cls.sign_v1_archive, {"pqvcs-sign": cls.fake_sign})
        (cls.release_dir / "SHA256SUMS").write_text(
            f"{cls.ord_v1_digest}  {cls.ord_v1_archive.name}\n"
            f"{ord_v2_digest}  {ord_v2_archive.name}\n"
            f"{cls.sign_v1_digest}  {cls.sign_v1_archive.name}\n",
            encoding="utf-8",
        )

        cls.six_target_dirs = {}
        six_targets = (
            ("x86_64-unknown-linux-gnu", "tar.gz", ""),
            ("aarch64-unknown-linux-gnu", "tar.gz", ""),
            ("x86_64-apple-darwin", "tar.gz", ""),
            ("aarch64-apple-darwin", "tar.gz", ""),
            ("x86_64-pc-windows-msvc", "zip", ".exe"),
            ("aarch64-pc-windows-msvc", "zip", ".exe"),
        )
        for target, ext, exe_ext in six_targets:
            rel_dir = root / f"rel-{target}"
            rel_dir.mkdir()
            archive = rel_dir / f"ord-v0.1.0-{target}.{ext}"
            if target == "x86_64-unknown-linux-gnu":
                archive.symlink_to(cls.ord_v1_archive)
                digest = cls.ord_v1_digest
            elif ext == "tar.gz":
                digest = create_tar_gz(archive, {f"ord{exe_ext}": cls.fake_ord})
            else:
                digest = create_zip(archive, {f"ord{exe_ext}": fake_ord_exe})
            (rel_dir / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
            cls.six_target_dirs[target] = rel_dir

        http_root = root / "http-root"
        (http_root / "empty").mkdir(parents=True)
        bad_sha_dir = http_root / "bad-sha"
        bad_sha_dir.mkdir()
        (bad_sha_dir / cls.sign_v1_archive.name).symlink_to(cls.sign_v1_archive)
        (bad_sha_dir / "SHA256SUMS").write_text(
            f"{'f' * 64}  {cls.sign_v1_archive.name}\n", encoding="utf-8"
        )
        valid_sign_dir = http_root / "valid-sign"
        valid_sign_dir.mkdir()
        (valid_sign_dir / cls.sign_v1_archive.name).symlink_to(cls.sign_v1_archive)
        (valid_sign_dir / "SHA256SUMS").write_text(
            f"{cls.sign_v1_digest}  {cls.sign_v1_archive.name}\n", encoding="utf-8"
        )
        cls.http_base_url = cls._stack.enter_context(serve_directory(http_root))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stack.close()

    def test_install_ord_sh_downloads_and_verifies_prebuilt_without_cargo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            prefix_dir = tmp_path / "prefix"

            # Construct a minimal PATH with stand-in gh (no cargo) to prove prebuilt install verifies attestation without Rust.
            fake_gh_dir = tmp_path / "fake-gh"
            gh_log = tmp_path / "gh.log"
            make_fake_gh(fake_gh_dir, gh_log)
            env = {
                "PATH": f"{fake_gh_dir}:/usr/bin:/bin",
                "HOME": str(tmp_path),
                "ORD_RELEASE_BASE_URL": self.release_dir.as_uri(),
                "INPUT_KEY": "secret-input-key",
                "PQVCS_SIGNING_KEY": "secret-signing-key",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "secret-oidc-token",
            }
            proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertTrue((prefix_dir / "ord").is_file())
            self.assertTrue((prefix_dir / "ordinality").is_file())
            log_text = gh_log.read_text(encoding="utf-8")
            self.assertIn("attestation verify", log_text)
            self.assertIn(f"{self.ord_v1_archive.name} --repo Ordinality-Labs/ordinality --signer-workflow Ordinality-Labs/ordinality/.github/workflows/release.yml", log_text)
            self.assertIn("INPUT_KEY=UNSET", log_text)
            self.assertIn("PQVCS_SIGNING_KEY=UNSET", log_text)
            self.assertIn("ACTIONS_ID_TOKEN_REQUEST_TOKEN=UNSET", log_text)

            # Upgrade to v0.2.0 requires --upgrade.
            no_upgrade = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--version",
                    "v0.2.0",
                    "--prefix",
                    str(prefix_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(no_upgrade.returncode, 1)
            self.assertIn("--upgrade", no_upgrade.stderr)

            upgraded = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--version",
                    "v0.2.0",
                    "--prefix",
                    str(prefix_dir),
                    "--upgrade",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
            ver = subprocess.run(
                [str(prefix_dir / "ordinality"), "version", "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn('"version":"0.2.0"', ver.stdout)

            # Missing gh fails closed; --skip-attestation opts out while keeping SHA-256 checks.
            no_gh_prefix = tmp_path / "prefix-no-gh"
            no_gh_env = {"PATH": self.no_gh_path, "HOME": str(tmp_path), "ORD_RELEASE_BASE_URL": self.release_dir.as_uri()}
            missing_gh = subprocess.run(
                ["bash", str(INSTALL_SH), "--version", "v0.1.0", "--prefix", str(no_gh_prefix)],
                env=no_gh_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(missing_gh.returncode, 1)
            self.assertIn("--skip-attestation", missing_gh.stderr)
            self.assertFalse((no_gh_prefix / "ord").exists())

            skipped = subprocess.run(
                ["bash", str(INSTALL_SH), "--version", "v0.1.0", "--prefix", str(no_gh_prefix), "--skip-attestation"],
                env=no_gh_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(skipped.returncode, 0, skipped.stderr)
            self.assertTrue((no_gh_prefix / "ord").is_file())

    def test_install_ord_sh_fails_closed_on_tampered_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release_dir = tmp_path / "release"
            release_dir.mkdir()
            prefix_dir = tmp_path / "prefix"

            (release_dir / self.ord_v1_archive.name).symlink_to(self.ord_v1_archive)
            (release_dir / "SHA256SUMS").write_text(
                f"{'0' * 64}  {self.ord_v1_archive.name}\n",
                encoding="utf-8",
            )

            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(tmp_path),
                "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
            }
            proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("SHA-256 checksum mismatch", proc.stderr)
            self.assertFalse((prefix_dir / "ord").exists())
            self.assertFalse((prefix_dir / "ordinality").exists())

    def test_install_ord_sh_preserves_bin_alias_only_and_collision_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            prefix_dir = tmp_path / "prefix"
            foreign_bin_dir = tmp_path / "foreign"
            foreign_bin_dir.mkdir()
            make_executable(foreign_bin_dir / "ord", "#!/bin/sh\necho unrelated\n")

            env = {
                "PATH": f"{foreign_bin_dir}:/usr/bin:/bin",
                "HOME": str(tmp_path),
            }
            # Refuses to shadow unrelated ord on PATH.
            collision = subprocess.run(
                ["bash", str(INSTALL_SH), "--bin", str(self.fake_ord), "--prefix", str(prefix_dir)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(collision.returncode, 1)
            self.assertIn("unrelated ord on PATH", collision.stderr)
            self.assertFalse((prefix_dir / "ord").exists())
            self.assertFalse((prefix_dir / "ordinality").exists())

            # --alias-only installs only ordinality.
            alias_only = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--bin",
                    str(self.fake_ord),
                    "--prefix",
                    str(prefix_dir),
                    "--alias-only",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(alias_only.returncode, 0, alias_only.stderr)
            self.assertFalse((prefix_dir / "ord").exists())
            self.assertTrue((prefix_dir / "ordinality").is_file())

            # --bin and --from-source are mutually exclusive (exit 2).
            both = subprocess.run(
                ["bash", str(INSTALL_SH), "--bin", str(self.fake_ord), "--from-source"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(both.returncode, 2)

    def test_fetch_release_binary_verifies_checksum_attestation_and_strips_signing_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest_dir = tmp_path / "dest"
            fake_bin_dir = tmp_path / "fake-bin"
            fake_bin_dir.mkdir()
            gh_log = tmp_path / "gh-log.txt"

            # Stand-in gh records args and verifies signing keys are unset.
            make_fake_gh(fake_bin_dir, gh_log)

            env = {
                "PATH": f"{fake_bin_dir}:/usr/bin:/bin",
                "ORD_RELEASE_BASE_URL": self.release_dir.as_uri(),
                "INPUT_KEY": "secret-key-must-never-leak",
                "PQVCS_SIGNING_KEY": "secret-signing-key-must-never-leak",
            }
            proc = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(dest_dir),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "true",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out_bin = Path(proc.stdout.strip())
            self.assertEqual(out_bin, (dest_dir / "pqvcs-sign").resolve())
            self.assertTrue(out_bin.is_file())

            log_text = gh_log.read_text(encoding="utf-8")
            self.assertIn("attestation verify", log_text)
            self.assertIn(f"{self.sign_v1_archive.name} --repo Ordinality-Labs/ordinality --signer-workflow Ordinality-Labs/ordinality/.github/workflows/release.yml", log_text)
            self.assertIn("INPUT_KEY=UNSET", log_text)
            self.assertIn("PQVCS_SIGNING_KEY=UNSET", log_text)
            self.assertNotIn("secret-key-must-never-leak", log_text)
            self.assertNotIn("secret-signing-key-must-never-leak", log_text)
            guard_support.assert_preview_tag_signer_workflow(self, script_path=FETCH_SH, args_builder=lambda dst, _r, t: ["--tool", "pqvcs-sign", "--dest", str(dst), "--version", t, "--verify-attestation", "true"], archive_maker=lambda r, t: (f"pqvcs-sign-{t}-x86_64-unknown-linux-gnu.tar.gz", create_tar_gz(r / f"pqvcs-sign-{t}-x86_64-unknown-linux-gnu.tar.gz", {"pqvcs-sign": self.fake_sign})), fake_gh_maker=make_fake_gh, extra_env={"RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"})

            # Failing attestation fails closed and does not write binary.
            dest_fail = tmp_path / "dest-fail"
            env_fail = dict(env, FAIL_ATTESTATION="1")
            proc_fail = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(dest_fail),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "true",
                ],
                env=env_fail,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_fail.returncode, 1)
            self.assertIn("attestation verification failed", proc_fail.stderr)
            self.assertFalse((dest_fail / "pqvcs-sign").exists())

            # Tampered checksum fails closed before calling gh.
            bad_release_dir = tmp_path / "bad-release"
            bad_release_dir.mkdir()
            (bad_release_dir / self.sign_v1_archive.name).symlink_to(self.sign_v1_archive)
            (bad_release_dir / "SHA256SUMS").write_text(
                f"{'f' * 64}  {self.sign_v1_archive.name}\n",
                encoding="utf-8",
            )
            dest_bad_sha = tmp_path / "dest-bad-sha"
            proc_bad_sha = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(dest_bad_sha),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "true",
                ],
                env=dict(env, ORD_RELEASE_BASE_URL=bad_release_dir.as_uri()),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bad_sha.returncode, 1)
            self.assertIn("SHA-256 checksum mismatch", proc_bad_sha.stderr)
            self.assertFalse((dest_bad_sha / "pqvcs-sign").exists())

    def test_install_ord_sh_with_sign_downloads_prebuilt_without_cargo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            prefix_dir = tmp_path / "prefix"

            fake_gh_dir = tmp_path / "fake-gh"
            gh_log = tmp_path / "gh-sign.log"
            make_fake_gh(fake_gh_dir, gh_log)
            env = {
                "PATH": f"{fake_gh_dir}:/usr/bin:/bin",
                "HOME": str(tmp_path),
                "ORD_RELEASE_BASE_URL": self.release_dir.as_uri(),
            }
            proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--alias-only",
                    "--with-sign",
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertFalse((prefix_dir / "ord").exists())
            self.assertTrue((prefix_dir / "ordinality").is_file())
            self.assertTrue((prefix_dir / "pqvcs-sign").is_file())
            sign_log = gh_log.read_text(encoding="utf-8")
            self.assertIn(f"{self.ord_v1_archive.name} --repo Ordinality-Labs/ordinality", sign_log)
            self.assertIn(f"{self.sign_v1_archive.name} --repo Ordinality-Labs/ordinality", sign_log)

            # Failed attestation fails closed without writing any files.
            prefix_bad_att = tmp_path / "prefix-bad-att"
            proc_bad_att = subprocess.run(
                ["bash", str(INSTALL_SH), "--alias-only", "--with-sign", "--version", "v0.1.0", "--prefix", str(prefix_bad_att)],
                env=dict(env, FAIL_ATTESTATION="1"),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bad_att.returncode, 1)
            self.assertIn("attestation verification failed", proc_bad_att.stderr)
            self.assertFalse((prefix_bad_att / "ordinality").exists())
            self.assertFalse((prefix_bad_att / "pqvcs-sign").exists())

            # Tampered pqvcs-sign checksum fails closed without writing any files.
            prefix_bad = tmp_path / "prefix-bad"
            bad_release_dir = tmp_path / "bad-release"
            bad_release_dir.mkdir()
            (bad_release_dir / self.ord_v1_archive.name).symlink_to(self.ord_v1_archive)
            (bad_release_dir / self.sign_v1_archive.name).symlink_to(self.sign_v1_archive)
            (bad_release_dir / "SHA256SUMS").write_text(
                f"{self.ord_v1_digest}  {self.ord_v1_archive.name}\n{'0' * 64}  {self.sign_v1_archive.name}\n",
                encoding="utf-8",
            )
            proc_bad = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--alias-only",
                    "--with-sign",
                    "--version",
                    "v0.1.0",
                    "--prefix",
                    str(prefix_bad),
                ],
                env=dict(env, ORD_RELEASE_BASE_URL=bad_release_dir.as_uri()),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bad.returncode, 1)
            self.assertIn("SHA-256 checksum mismatch", proc_bad.stderr)
            self.assertFalse((prefix_bad / "ordinality").exists())
            self.assertFalse((prefix_bad / "pqvcs-sign").exists())

    def test_install_ord_sh_maps_all_six_targets(self) -> None:
        cases = [
            ("Linux", "x86_64", "x86_64-unknown-linux-gnu", ""),
            ("Linux", "aarch64", "aarch64-unknown-linux-gnu", ""),
            ("Darwin", "x86_64", "x86_64-apple-darwin", ""),
            ("Darwin", "arm64", "aarch64-apple-darwin", ""),
            ("MINGW64_NT-10.0", "x86_64", "x86_64-pc-windows-msvc", ".exe"),
            ("MINGW64_NT-10.0", "aarch64", "aarch64-pc-windows-msvc", ".exe"),
        ]
        for uname_s, uname_m, target, exe_ext in cases:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                prefix_dir = tmp_path / "prefix"
                stub_bin = tmp_path / "stub-bin"
                stub_bin.mkdir()

                make_executable(
                    stub_bin / "uname",
                    f"#!/bin/sh\nif [ \"$1\" = \"-s\" ]; then echo '{uname_s}'; else echo '{uname_m}'; fi\n",
                )
                make_fake_gh(stub_bin, tmp_path / "gh.log")

                env = {
                    "PATH": f"{stub_bin}:/usr/bin:/bin",
                    "HOME": str(tmp_path),
                    "ORD_RELEASE_BASE_URL": self.six_target_dirs[target].as_uri(),
                }
                proc = subprocess.run(
                    [
                        "bash",
                        str(INSTALL_SH),
                        "--alias-only",
                        "--version",
                        "v0.1.0",
                        "--prefix",
                        str(prefix_dir),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, f"target={target}\nstderr={proc.stderr}")
                self.assertTrue((prefix_dir / f"ordinality{exe_ext}").is_file())

    def test_fetch_release_binary_fallback_and_six_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Verify all 6 RUNNER_OS/RUNNER_ARCH mappings succeed and emit used-binary=true.
            target_cases = [
                ("Linux", "X64", "x86_64-unknown-linux-gnu"),
                ("Linux", "ARM64", "aarch64-unknown-linux-gnu"),
                ("macOS", "X64", "x86_64-apple-darwin"),
                ("macOS", "ARM64", "aarch64-apple-darwin"),
                ("Windows", "X64", "x86_64-pc-windows-msvc"),
                ("Windows", "ARM64", "aarch64-pc-windows-msvc"),
            ]
            for runner_os, runner_arch, target in target_cases:
                with self.subTest(target=target):
                    dest_dir = tmp_path / f"dest-{target}"
                    gh_out = tmp_path / f"gh-{target}.out"
                    gh_out.write_text("", encoding="utf-8")

                    env = {
                        "PATH": "/usr/bin:/bin",
                        "RUNNER_OS": runner_os,
                        "RUNNER_ARCH": runner_arch,
                        "GITHUB_OUTPUT": str(gh_out),
                        "ORD_RELEASE_BASE_URL": self.six_target_dirs[target].as_uri(),
                    }
                    proc = subprocess.run(
                        [
                            "bash",
                            str(FETCH_SH),
                            "--tool",
                            "ord",
                            "--dest",
                            str(dest_dir),
                            "--version",
                            "v0.1.0",
                            "--verify-attestation",
                            "false",
                            "--allow-fallback",
                        ],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    outputs = parse_github_output(gh_out)
                    self.assertEqual(outputs["used-binary"], "true")
                    self.assertEqual(outputs["release-tag"], "v0.1.0")
                    self.assertTrue(Path(outputs["bin"]).is_file())

            # 2. Unsupported arch with --allow-fallback emits used-binary=false and exits 0.
            gh_arch = tmp_path / "gh-arch.out"
            gh_arch.write_text("", encoding="utf-8")
            proc_arch = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "ord",
                    "--dest",
                    str(tmp_path / "dest-arch"),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "false",
                    "--allow-fallback",
                ],
                env={
                    "PATH": "/usr/bin:/bin",
                    "RUNNER_OS": "Linux",
                    "RUNNER_ARCH": "ARM",
                    "GITHUB_OUTPUT": str(gh_arch),
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_arch.returncode, 0, proc_arch.stderr)
            self.assertEqual(parse_github_output(gh_arch)["used-binary"], "false")

            # 3. HTTP 404 (unreleased ref/tag) with --allow-fallback emits used-binary=false.
            gh_404 = tmp_path / "gh-404.out"
            gh_404.write_text("", encoding="utf-8")
            proc_404 = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(tmp_path / "dest-404"),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "false",
                    "--allow-fallback",
                ],
                env={
                    "PATH": "/usr/bin:/bin",
                    "RUNNER_OS": "Linux",
                    "RUNNER_ARCH": "X64",
                    "GITHUB_OUTPUT": str(gh_404),
                    "ORD_RELEASE_BASE_URL": f"{self.http_base_url}/empty",
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_404.returncode, 0, proc_404.stderr)
            self.assertEqual(parse_github_output(gh_404)["used-binary"], "false")

            # 4. SHA-256 mismatch with --allow-fallback STILL exits 1 (fail closed).
            gh_bad_sha = tmp_path / "gh-bad-sha.out"
            gh_bad_sha.write_text("", encoding="utf-8")
            proc_bad_sha = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(tmp_path / "dest-bad-sha"),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "false",
                    "--allow-fallback",
                ],
                env={
                    "PATH": "/usr/bin:/bin",
                    "RUNNER_OS": "Linux",
                    "RUNNER_ARCH": "X64",
                    "GITHUB_OUTPUT": str(gh_bad_sha),
                    "ORD_RELEASE_BASE_URL": f"{self.http_base_url}/bad-sha",
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bad_sha.returncode, 1)
            self.assertIn("SHA-256 checksum mismatch", proc_bad_sha.stderr)
            self.assertEqual(parse_github_output(gh_bad_sha), {})

            # 5. Failed attestation verify with --allow-fallback STILL exits 1 and strips OIDC token.
            fake_gh_dir = tmp_path / "fake-gh-fallback"
            fake_gh_dir.mkdir()
            gh_token_log = tmp_path / "gh-fallback-log.txt"
            make_executable(
                fake_gh_dir / "gh",
                f"""#!/bin/sh
printf 'INPUT_KEY=%s\\n' "${{INPUT_KEY-UNSET}}" >> "{gh_token_log}"
printf 'PQVCS_SIGNING_KEY=%s\\n' "${{PQVCS_SIGNING_KEY-UNSET}}" >> "{gh_token_log}"
printf 'ACTIONS_ID_TOKEN_REQUEST_TOKEN=%s\\n' "${{ACTIONS_ID_TOKEN_REQUEST_TOKEN-UNSET}}" >> "{gh_token_log}"
echo "attestation failed" >&2
exit 1
""",
            )
            gh_bad_att = tmp_path / "gh-bad-att.out"
            gh_bad_att.write_text("", encoding="utf-8")
            proc_bad_att = subprocess.run(
                [
                    "bash",
                    str(FETCH_SH),
                    "--tool",
                    "pqvcs-sign",
                    "--dest",
                    str(tmp_path / "dest-bad-att"),
                    "--version",
                    "v0.1.0",
                    "--verify-attestation",
                    "true",
                    "--allow-fallback",
                ],
                env={
                    "PATH": f"{fake_gh_dir}:/usr/bin:/bin",
                    "RUNNER_OS": "Linux",
                    "RUNNER_ARCH": "X64",
                    "GITHUB_OUTPUT": str(gh_bad_att),
                    "ORD_RELEASE_BASE_URL": f"{self.http_base_url}/valid-sign",
                    "INPUT_KEY": "secret-1",
                    "PQVCS_SIGNING_KEY": "secret-2",
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-secret-3",
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bad_att.returncode, 1)
            self.assertIn("attestation verification failed", proc_bad_att.stderr)
            self.assertEqual(parse_github_output(gh_bad_att), {})
            token_log_text = gh_token_log.read_text(encoding="utf-8")
            self.assertIn("INPUT_KEY=UNSET", token_log_text)
            self.assertIn("PQVCS_SIGNING_KEY=UNSET", token_log_text)
            self.assertIn("ACTIONS_ID_TOKEN_REQUEST_TOKEN=UNSET", token_log_text)

    def test_render_homebrew_formula_generates_valid_ruby_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sums = tmp_path / "SHA256SUMS"
            out = tmp_path / "ordinality.rb"

            brew_targets = (
                "x86_64-apple-darwin", "aarch64-apple-darwin",
                "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
            )
            brew_tools = ("ord", "pqvcs-sign", "ord-tui", "ord-mcp")
            sums.write_text(
                "\n".join(
                    f"{format(idx, 'x') * 64}  {tool}-v0.1.0-{target}.tar.gz"
                    for idx, (target, tool) in enumerate(
                        (t, b) for t in brew_targets for b in brew_tools
                    )
                )
                + "\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                ["python3", str(RENDER_BREW), "--version", "v0.1.0", "--checksums", str(sums), "--template", str(BREW_TMPL), "--out", str(out)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            formula = out.read_text(encoding="utf-8")
            self.assertIn('version "0.1.0"', formula)
            for target in ("x86_64-apple-darwin", "aarch64-apple-darwin", "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
                for tool in ("ord", "pqvcs-sign", "ord-tui", "ord-mcp"):
                    self.assertIn(f"{tool}-v0.1.0-{target}.tar.gz", formula)
            self.assertEqual(formula.count("on_intel do"), 2)
            self.assertEqual(formula.count("on_arm do"), 2)
            self.assertIn('bin.install_symlink "ord" => "ordinality"', formula)
            self.assertIn("ordinality version --json", formula)
            self.assertIn("ord-tui --version --json", formula)
            self.assertIn("ord-mcp --version --json", formula)
            self.assertIn('bash_completion.install "completions/pqvcs-sign.bash" => "pqvcs-sign"', formula)
            self.assertIn('zsh_completion.install "completions/_pqvcs-sign"', formula)
            self.assertIn('fish_completion.install "completions/pqvcs-sign.fish"', formula)
            self.assertIn('man1.install Dir["share/man/man1/*.1"]', formula)

            if shutil.which("ruby"):
                ruby_check = subprocess.run(
                    ["ruby", "-c", str(out)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(ruby_check.returncode, 0, ruby_check.stderr)

            # Missing entry fails closed.
            sums.write_text(
                f"{'1' * 64}  ord-v0.1.0-aarch64-apple-darwin.tar.gz\n",
                encoding="utf-8",
            )
            proc_missing = subprocess.run(
                ["python3", str(RENDER_BREW), "--version", "v0.1.0", "--checksums", str(sums), "--template", str(BREW_TMPL), "--out", str(tmp_path / "missing.rb")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_missing.returncode, 1)
            self.assertIn("missing or invalid SHA-256 digest", proc_missing.stderr)

    def test_workflow_and_action_contracts(self) -> None:
        workflows_dir = ROOT / ".github" / "workflows"
        release_text = RELEASE_YML.read_text(encoding="utf-8")
        preview_text = (workflows_dir / "preview-release.yml").read_text(encoding="utf-8")
        wf_support.assert_release_preview_tag_disjointness(self, release_text, preview_text)
        wf_support.assert_release_workflow_publish_isolation(self, release_text)
        wf_support.assert_workflows_have_no_step_local_env_in_if(self, workflows_dir)
        wf_support.assert_release_contract_guards_catch_regressions(self, release_text, preview_text)
        npm_pins.assert_workflows_forbid_unpinned_npm_installs(self, workflows_dir)
        npm_pins.assert_vscode_publish_uses_locked_ovsx(self, release_text, "publish_vscode", prerelease=False)
        self.assertNotIn("outputs.digest != ''", release_text)
        targets = (
            "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-apple-darwin",
            "aarch64-apple-darwin", "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc",
        )
        for target in targets:
            self.assertIn(target, release_text)
        for runner in ("ubuntu-latest", "ubuntu-24.04-arm", "macos-15-intel", "macos-15", "windows-latest", "windows-11-arm"):
            self.assertIn(runner, release_text)
        for token in (
            "uses: ./actions/push-and-attest-ghcr", "--locked --profile release-dist", "SHA256SUMS",
            "actions/attest-build-provenance@", "subject-checksums: dist/SHA256SUMS",
            "scripts/repro-record.sh", "scripts/repro-record.ps1",
            "-C link-arg=-Wl,-z,pack-relative-relocs", "readelf -d", "(RELR)", "(RELRSZ)",
            "readelf -SW", r"\.symtab", r"\.strtab",
            "--features pqvcs-cli/hosted-client,pqvcs-sign/https-transport",
            '"https_transport":true', '"https_transport":false',
            "pqvcs-sign-offline-${TAG}-${TARGET}.tar.gz", "AWS_LC_SYS_SMALL",
            "14680064", "13631488", "3145728", "4194304",
        ):
            self.assertIn(token, release_text)

        build_block = wf_support.extract_job_block(release_text, "build")
        self.assertNotIn("steps.meta.outputs", build_block)
        self.assertNotIn("x86_64-pc-windows-msvc", build_block)
        self.assertNotIn("aarch64-pc-windows-msvc", build_block)
        self.assertIn("scripts/repro-record.sh", build_block)
        offline_step = wf_support.extract_step_block(build_block, "Build air-gapped offline-only ord and pqvcs-sign binaries (Linux x86_64)")
        for token in (
            "TAG: ${{ needs.resolve.outputs.tag }}", 'if [[ -z "${TAG:-}" ]]; then',
            "dist-extra/ord-offline-${TAG}-${TARGET}.tar.gz", "dist-extra/pqvcs-sign-offline-${TAG}-${TARGET}.tar.gz",
        ):
            self.assertIn(token, offline_step)

        build_windows_block = wf_support.extract_job_block(release_text, "build_windows")
        for token in (
            "windows-latest", "windows-11-arm", "env: [a, b]", "C:\\repro-a\\tree", "D:\\repro-b\\src",
            "scripts/repro-record.ps1", "-Target $env:TARGET", "-Profile release-dist", "-Features 'pqvcs-cli/hosted-client,pqvcs-sign/https-transport'",
            "ord.exe version --json", "ord.exe hosted --help", "pqvcs-sign.exe --version --json",
            "scripts/check-pe-imports.py", "--forbid-eager shell32.dll", "--forbid-eager userenv.dll", "--forbid-eager ws2_32.dll", "--require-delayload ws2_32.dll",
            "name: record-${{ matrix.target }}-${{ matrix.env }}", "name: release-binaries-${{ matrix.target }}", "name: release-assets-${{ matrix.target }}",
            "name: release-extra-${{ matrix.target }}", "ord-tui-$($env:TAG)-$($env:TARGET).zip",
            "ord-mcp-$($env:TAG)-$($env:TARGET).zip",
        ):
            self.assertIn(token, build_windows_block)

        verify_repro_block = wf_support.extract_job_block(release_text, "verify_repro")
        self.assertEqual(wf_support.extract_job_needs(verify_repro_block), ["build", "build_windows"])
        self.assertIn("uses: ./actions/compare-repro-records", verify_repro_block)
        package_block = wf_support.extract_job_block(release_text, "package")
        self.assertIn("verify_repro", wf_support.extract_job_needs(package_block))
        for token in (
            "pattern: release-binaries-*", "pattern: release-assets-*", "pattern: repro-verified-checksums-*",
            'sha256sum -c "../../repro-checksums/repro-verified-checksums-${target}/repro-sha256sums-${target}.txt"', "f\"{tool}-{tag}-{target}.zip\"",
        ):
            self.assertIn(token, package_block)
        self.assertLess(package_block.index("repro-sha256sums-${target}.txt"), package_block.index('sha256sum "${sorted[@]}" > SHA256SUMS'))

        sign_text = SIGN_ACTION_YML.read_text(encoding="utf-8")
        for token in ("build-from-source:", "--features https-transport", "fetch-release-binary.sh", "--allow-fallback", "steps.download.outputs.used-binary != 'true'"):
            self.assertIn(token, sign_text)
        # Ensure INPUT_KEY is not passed to the Download step.
        download_block = sign_text.split("- name: Download and verify prebuilt pqvcs-sign", 1)[1].split(
            "- name: Resolve cache keys", 1
        )[0]
        self.assertNotIn("INPUT_KEY:", download_block)
        self.assertNotIn("PQVCS_SIGNING_KEY:", download_block)
        self.assertIn("env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN", download_block)

        verify_text = VERIFY_ACTION_YML.read_text(encoding="utf-8")
        for token in ("build-from-source:", "fetch-release-binary.sh", "--allow-fallback", "steps.download.outputs.used-binary != 'true'"):
            self.assertIn(token, verify_text)

        # Cargo.toml must keep publish = false.
        self.assertIn("publish = false", (ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        # install-ord.sh and install-ord.ps1 source builds must enable pqvcs-sign/https-transport.
        self.assertIn("pqvcs-sign/https-transport", INSTALL_SH.read_text(encoding="utf-8"))

        # install-ord.ps1 must support all 6 targets, -FromSource, -Version, SHA256SUMS,
        # prebuilt pqvcs-sign, and default gh attestation verification with -SkipAttestation.
        ps1_text = INSTALL_PS1.read_text(encoding="utf-8")
        for token in (
            "pqvcs-sign/https-transport", "[switch]$FromSource", "[switch]$SkipAttestation",
            '[string]$Version = "latest"', "SHA256SUMS", "Get-FileHash",
            "Get-PrebuiltReleaseBinary 'pqvcs-sign'", "Test-ArchiveAttestation",
            "attestation verify", "--repo", "--signer-workflow",
            "PQVCS_SIGNING_KEY", "INPUT_KEY", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", *targets,
        ):
            self.assertIn(token, ps1_text)


if __name__ == "__main__":
    unittest.main()

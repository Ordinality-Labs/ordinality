#!/usr/bin/env python3
"""Unit tests for preview prerelease publishing, binary fetching, and cold-runner CI."""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

try:
    from scripts.automation import workflow_npm_pins_support as npm_pins
    from scripts.automation.harness_helpers import extract_workflow_job_body, serve_directory
    from scripts.automation.release_workflow_test_support import (
        assert_preview_workflow_publish_isolation,
        assert_release_contract_guards_catch_regressions,
        assert_release_preview_tag_disjointness,
    )
except ModuleNotFoundError:
    import workflow_npm_pins_support as npm_pins
    from harness_helpers import extract_workflow_job_body, serve_directory
    from release_workflow_test_support import (
        assert_preview_workflow_publish_isolation,
        assert_release_contract_guards_catch_regressions,
        assert_release_preview_tag_disjointness,
    )

ROOT = Path(__file__).resolve().parents[2]
FETCH_SCRIPT = ROOT / "actions" / "fetch-preview-binary.sh"
PREVIEW_WORKFLOW = ROOT / ".github" / "workflows" / "preview-release.yml"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
SIGN_ACTION = ROOT / "actions" / "sign" / "action.yml"
VERIFY_ACTION = ROOT / "actions" / "verify-proof" / "action.yml"


def build_mock_preview_archive(
    server_dir: Path,
    tag: str,
    binary_name: str,
    payload: bytes = b"#!/bin/sh\necho mock-preview-binary\n",
) -> tuple[str, str]:
    pkg_name = f"ordinality-{tag}-x86_64-unknown-linux-gnu"
    archive_name = f"{pkg_name}.tar.gz"
    archive_path = server_dir / archive_name

    with tempfile.TemporaryDirectory() as stage_tmp:
        pkg_dir = Path(stage_tmp) / pkg_name
        pkg_dir.mkdir(parents=True)
        bin_path = pkg_dir / binary_name
        bin_path.write_bytes(payload)
        bin_path.chmod(0o755)
        with tarfile.open(archive_path, "w:gz", compresslevel=1) as tf:
            tf.add(pkg_dir, arcname=pkg_name)

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (server_dir / "SHA256SUMS.txt").write_text(
        f"{digest}  {archive_name}\n", encoding="utf-8"
    )
    return archive_name, digest


def build_mock_unified_preview_archive(
    server_dir: Path,
    tag: str,
    binary_name: str,
    target: str = "x86_64-unknown-linux-gnu",
    ext: str = "tar.gz",
    exe_ext: str = "",
    payload: bytes = b"#!/bin/sh\necho mock-unified-preview-binary\n",
) -> tuple[str, str]:
    archive_name = f"{binary_name}-{tag}-{target}.{ext}"
    archive_path = server_dir / archive_name

    with tempfile.TemporaryDirectory() as stage_tmp:
        bin_path = Path(stage_tmp) / f"{binary_name}{exe_ext}"
        bin_path.write_bytes(payload)
        bin_path.chmod(0o755)
        if ext == "tar.gz":
            with tarfile.open(archive_path, "w:gz", compresslevel=1) as tf:
                tf.add(bin_path, arcname=f"{binary_name}{exe_ext}")
        else:
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.write(bin_path, arcname=f"{binary_name}{exe_ext}")

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (server_dir / "SHA256SUMS").write_text(
        f"{digest}  {archive_name}\n", encoding="utf-8"
    )
    return archive_name, digest


def parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class FetchPreviewBinaryTests(unittest.TestCase):
    _stack: contextlib.ExitStack
    base_url: str
    sign_v1_archive_name: str
    failing_gh_bin: Path
    no_gh_bin: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._stack = contextlib.ExitStack()
        root = Path(cls._stack.enter_context(tempfile.TemporaryDirectory()))
        server_root = root / "server"
        server_root.mkdir()

        preview_sign_v1 = server_root / "preview-sign-v1"
        preview_sign_v1.mkdir()
        cls.sign_v1_archive_name, _ = build_mock_preview_archive(
            preview_sign_v1, "v0.1.0-preview.1", "pqvcs-sign"
        )

        preview_ord_v1 = server_root / "preview-ord-v1"
        preview_ord_v1.mkdir()
        ord_v1_archive_name, _ = build_mock_preview_archive(
            preview_ord_v1, "v0.1.0-preview.1", "ord"
        )

        preview_ord_v1_bad_sha = server_root / "preview-ord-v1-bad-sha"
        preview_ord_v1_bad_sha.mkdir()
        (preview_ord_v1_bad_sha / ord_v1_archive_name).symlink_to(
            preview_ord_v1 / ord_v1_archive_name
        )
        (preview_ord_v1_bad_sha / "SHA256SUMS.txt").write_text(
            f"{'0' * 64}  {ord_v1_archive_name}\n", encoding="utf-8"
        )

        preview_ord_v1_missing_sha = server_root / "preview-ord-v1-missing-sha"
        preview_ord_v1_missing_sha.mkdir()
        (preview_ord_v1_missing_sha / ord_v1_archive_name).symlink_to(
            preview_ord_v1 / ord_v1_archive_name
        )
        (preview_ord_v1_missing_sha / "SHA256SUMS.txt").write_text(
            f"{'a' * 64}  unrelated-file.tar.gz\n", encoding="utf-8"
        )

        preview_sign_v3 = server_root / "preview-sign-v3"
        preview_sign_v3.mkdir()
        build_mock_preview_archive(preview_sign_v3, "v0.1.0-preview.3", "pqvcs-sign")

        (server_root / "empty").mkdir()

        unified_root = server_root / "unified"
        for target, ext, exe_ext in (
            ("x86_64-unknown-linux-gnu", "tar.gz", ""),
            ("aarch64-unknown-linux-gnu", "tar.gz", ""),
            ("aarch64-apple-darwin", "tar.gz", ""),
            ("x86_64-apple-darwin", "tar.gz", ""),
            ("x86_64-pc-windows-msvc", "zip", ".exe"),
            ("aarch64-pc-windows-msvc", "zip", ".exe"),
        ):
            target_dir = unified_root / target
            target_dir.mkdir(parents=True)
            build_mock_unified_preview_archive(
                target_dir,
                "v0.1.0-preview.2",
                "ord",
                target=target,
                ext=ext,
                exe_ext=exe_ext,
            )

        cls.failing_gh_bin = root / "failing-gh-bin"
        cls.failing_gh_bin.mkdir()
        failing_gh = cls.failing_gh_bin / "gh"
        failing_gh.write_text(
            "#!/bin/sh\necho 'mock attestation verification error' >&2\nexit 1\n",
            encoding="utf-8",
        )
        failing_gh.chmod(0o755)

        cls.no_gh_bin = root / "no-gh-bin"
        cls.no_gh_bin.mkdir()
        for tool in (
            "awk",
            "bash",
            "curl",
            "dirname",
            "env",
            "install",
            "mkdir",
            "mktemp",
            "rm",
            "sha256sum",
            "shasum",
            "tar",
            "uname",
        ):
            resolved = shutil.which(tool)
            if resolved:
                (cls.no_gh_bin / tool).symlink_to(resolved)

        cls.base_url = cls._stack.enter_context(serve_directory(server_root))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._stack.close()

    def run_fetch(
        self,
        binary: str,
        dest: Path,
        gh_output: Path,
        extra_env: dict[str, str],
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        for key in (
            "ORDINALITY_RELEASE_BASE_URL",
            "ORDINALITY_RELEASE_TAG",
            "GITHUB_ACTION_REF",
            "GITHUB_ACTION_REPOSITORY",
            "INPUT_BUILD_FROM_SOURCE",
            "INPUT_VERIFY_ATTESTATION",
            "INPUT_VERSION",
            "GH_TOKEN",
            "GITHUB_TOKEN",
        ):
            env.pop(key, None)
        env["RUNNER_OS"] = "Linux"
        env["RUNNER_ARCH"] = "X64"
        env["GITHUB_OUTPUT"] = str(gh_output)
        env.update(extra_env)
        return subprocess.run(
            ["bash", str(FETCH_SCRIPT), "--binary", binary, "--dest", str(dest)],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_downloads_verifies_and_installs_matching_preview_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest = tmp_path / "dest"
            gh_output = tmp_path / "gh.out"
            gh_output.write_text("", encoding="utf-8")
            proc = self.run_fetch(
                "pqvcs-sign",
                dest,
                gh_output,
                {
                    "ORDINALITY_RELEASE_BASE_URL": f"{self.base_url}/preview-sign-v1",
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "INPUT_VERIFY_ATTESTATION": "false",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )

            self.assertEqual(proc.returncode, 0, proc.stderr)
            outputs = parse_github_output(gh_output)
            self.assertEqual(outputs["used-binary"], "true")
            self.assertEqual(outputs["release-tag"], "v0.1.0-preview.1")
            installed = Path(outputs["bin"])
            self.assertTrue(installed.is_file())
            self.assertTrue(bool(installed.stat().st_mode & stat.S_IXUSR))

    def test_fails_closed_on_checksum_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest = tmp_path / "dest"
            gh_output = tmp_path / "gh.out"
            gh_output.write_text("", encoding="utf-8")
            proc = self.run_fetch(
                "ord",
                dest,
                gh_output,
                {
                    "ORDINALITY_RELEASE_BASE_URL": f"{self.base_url}/preview-ord-v1-bad-sha",
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "INPUT_VERIFY_ATTESTATION": "false",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SHA-256 checksum mismatch", proc.stderr)
            self.assertFalse((dest / "ord").exists())

    def test_fails_closed_when_archive_missing_from_sha256sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest = tmp_path / "dest"
            gh_output = tmp_path / "gh.out"
            gh_output.write_text("", encoding="utf-8")
            proc = self.run_fetch(
                "ord",
                dest,
                gh_output,
                {
                    "ORDINALITY_RELEASE_BASE_URL": f"{self.base_url}/preview-ord-v1-missing-sha",
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "INPUT_VERIFY_ATTESTATION": "false",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("does not contain a valid SHA-256 entry", proc.stderr)
            self.assertFalse((dest / "ord").exists())

    def test_downloads_verifies_and_installs_unified_preview_binary_across_targets(self) -> None:
        cases = (
            ("Linux", "X64", "x86_64-unknown-linux-gnu", ""),
            ("Linux", "ARM64", "aarch64-unknown-linux-gnu", ""),
            ("macOS", "ARM64", "aarch64-apple-darwin", ""),
            ("macOS", "X64", "x86_64-apple-darwin", ""),
            ("Windows", "X64", "x86_64-pc-windows-msvc", ".exe"),
            ("Windows", "ARM64", "aarch64-pc-windows-msvc", ".exe"),
        )
        with tempfile.TemporaryDirectory() as root_tmp:
            root_path = Path(root_tmp)
            for runner_os, runner_arch, target, exe_ext in cases:
                with self.subTest(target=target):
                    work_dir = root_path / f"work-{target}"
                    work_dir.mkdir()
                    dest = work_dir / "dest"
                    gh_output = work_dir / "gh.out"
                    gh_output.write_text("", encoding="utf-8")
                    proc = self.run_fetch(
                        "ord",
                        dest,
                        gh_output,
                        {
                            "RUNNER_OS": runner_os,
                            "RUNNER_ARCH": runner_arch,
                            "ORDINALITY_RELEASE_BASE_URL": f"{self.base_url}/unified/{target}",
                            "INPUT_VERSION": "v0.1.0-preview.2",
                            "INPUT_VERIFY_ATTESTATION": "false",
                            "RUNNER_TEMP": str(work_dir),
                        },
                    )

                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    outputs = parse_github_output(gh_output)
                    self.assertEqual(outputs["used-binary"], "true")
                    self.assertEqual(outputs["release-tag"], "v0.1.0-preview.2")
                    installed = Path(outputs["bin"])
                    self.assertTrue(installed.is_file())
                    self.assertEqual(installed.name, f"ord{exe_ext}")
                    self.assertTrue(bool(installed.stat().st_mode & stat.S_IXUSR))

    def test_falls_back_cleanly_on_404_build_from_source_and_unsupported_os(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # 1. HTTP 404 fallback
            gh_404 = tmp_path / "gh_404.out"
            gh_404.write_text("", encoding="utf-8")
            proc_404 = self.run_fetch(
                "ord",
                tmp_path / "dest404",
                gh_404,
                {
                    "ORDINALITY_RELEASE_BASE_URL": f"{self.base_url}/empty",
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )
            self.assertEqual(proc_404.returncode, 0, proc_404.stderr)
            self.assertEqual(parse_github_output(gh_404)["used-binary"], "false")

            # 2. Explicit build-from-source=true fallback
            gh_src = tmp_path / "gh_src.out"
            gh_src.write_text("", encoding="utf-8")
            proc_src = self.run_fetch(
                "pqvcs-sign",
                tmp_path / "destsrc",
                gh_src,
                {
                    "INPUT_BUILD_FROM_SOURCE": "true",
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )
            self.assertEqual(proc_src.returncode, 0, proc_src.stderr)
            self.assertEqual(parse_github_output(gh_src)["used-binary"], "false")

            # 3. Unsupported OS fallback
            gh_bsd = tmp_path / "gh_bsd.out"
            gh_bsd.write_text("", encoding="utf-8")
            proc_bsd = self.run_fetch(
                "ord",
                tmp_path / "destbsd",
                gh_bsd,
                {
                    "RUNNER_OS": "FreeBSD",
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )
            self.assertEqual(proc_bsd.returncode, 0, proc_bsd.stderr)
            self.assertEqual(parse_github_output(gh_bsd)["used-binary"], "false")

    def test_enforces_attestation_verification_by_default_and_isolates_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "fake-bin"
            fake_bin.mkdir()
            gh_log = tmp_path / "gh.log"
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                f"""#!/bin/sh
printf 'ARGS=%s\\n' "$*" >> "{gh_log}"
printf 'INPUT_KEY=%s\\n' "${{INPUT_KEY-UNSET}}" >> "{gh_log}"
printf 'PQVCS_SIGNING_KEY=%s\\n' "${{PQVCS_SIGNING_KEY-UNSET}}" >> "{gh_log}"
printf 'ACTIONS_ID_TOKEN_REQUEST_TOKEN=%s\\n' "${{ACTIONS_ID_TOKEN_REQUEST_TOKEN-UNSET}}" >> "{gh_log}"
printf 'GH_TOKEN=%s\\n' "${{GH_TOKEN-UNSET}}" >> "{gh_log}"
case " $* " in *" --signer-workflow "*) ;; *) echo "missing --signer-workflow" >&2; exit 1 ;; esac
exit 0
""",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)

            dest = tmp_path / "dest"
            gh_output = tmp_path / "gh.out"
            gh_output.write_text("", encoding="utf-8")
            proc = self.run_fetch(
                "pqvcs-sign",
                dest,
                gh_output,
                {
                    "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "ORDINALITY_RELEASE_BASE_URL": f"{self.base_url}/preview-sign-v1",
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "GH_TOKEN": "mock-gh-token",
                    "INPUT_KEY": "secret-key-1",
                    "PQVCS_SIGNING_KEY": "secret-key-2",
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-secret-3",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )

            self.assertEqual(proc.returncode, 0, proc.stderr)
            outputs = parse_github_output(gh_output)
            self.assertEqual(outputs["used-binary"], "true")
            self.assertTrue(Path(outputs["bin"]).is_file())

            log_text = gh_log.read_text(encoding="utf-8")
            self.assertIn("attestation verify ", log_text); self.assertIn(self.sign_v1_archive_name, log_text)
            self.assertIn("--repo Ordinality-Labs/ordinality --signer-workflow Ordinality-Labs/ordinality/.github/workflows/preview-release.yml", log_text)
            self.assertIn("INPUT_KEY=UNSET", log_text)
            self.assertIn("PQVCS_SIGNING_KEY=UNSET", log_text)
            self.assertIn("ACTIONS_ID_TOKEN_REQUEST_TOKEN=UNSET", log_text)
            self.assertIn("GH_TOKEN=mock-gh-token", log_text)

    def test_fails_closed_on_attestation_error_missing_gh_and_invalid_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ord_url = f"{self.base_url}/preview-ord-v1"

            # 1. gh attestation verify returns non-zero -> fails closed.
            dest_fail = tmp_path / "dest-fail"
            gh_out_fail = tmp_path / "gh-fail.out"
            gh_out_fail.write_text("", encoding="utf-8")
            proc_fail = self.run_fetch(
                "ord",
                dest_fail,
                gh_out_fail,
                {
                    "PATH": f"{self.failing_gh_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "ORDINALITY_RELEASE_BASE_URL": ord_url,
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )
            self.assertEqual(proc_fail.returncode, 1)
            self.assertIn("attestation verification failed", proc_fail.stderr)
            self.assertFalse((dest_fail / "ord").exists())
            self.assertEqual(parse_github_output(gh_out_fail), {})

            # 2. gh CLI missing when attestation verification is enabled -> fails closed.
            dest_no_gh = tmp_path / "dest-no-gh"
            gh_out_no_gh = tmp_path / "gh-no-gh.out"
            gh_out_no_gh.write_text("", encoding="utf-8")
            proc_no_gh = self.run_fetch(
                "ord",
                dest_no_gh,
                gh_out_no_gh,
                {
                    "PATH": str(self.no_gh_bin),
                    "ORDINALITY_RELEASE_BASE_URL": ord_url,
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )
            self.assertEqual(proc_no_gh.returncode, 1)
            self.assertIn("gh CLI is required", proc_no_gh.stderr)
            self.assertFalse((dest_no_gh / "ord").exists())
            self.assertEqual(parse_github_output(gh_out_no_gh), {})

            # 3. Invalid INPUT_VERIFY_ATTESTATION value -> fails closed.
            dest_invalid = tmp_path / "dest-invalid"
            gh_out_invalid = tmp_path / "gh-invalid.out"
            gh_out_invalid.write_text("", encoding="utf-8")
            proc_invalid = self.run_fetch(
                "ord",
                dest_invalid,
                gh_out_invalid,
                {
                    "INPUT_VERIFY_ATTESTATION": "maybe",
                    "ORDINALITY_RELEASE_BASE_URL": ord_url,
                    "ORDINALITY_RELEASE_TAG": "v0.1.0-preview.1",
                    "RUNNER_TEMP": str(tmp_path),
                },
            )
            self.assertEqual(proc_invalid.returncode, 1)
            self.assertIn("verify-attestation must be true or false", proc_invalid.stderr)
            self.assertFalse((dest_invalid / "ord").exists())
            self.assertEqual(parse_github_output(gh_out_invalid), {})

    def test_explicit_preview_version_resolves_from_non_tag_action_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for env_key in ("ORDINALITY_RELEASE_TAG", "INPUT_VERSION"):
                with self.subTest(env_key=env_key):
                    dest = tmp_path / f"dest-{env_key}"
                    gh_output = tmp_path / f"gh-{env_key}.out"
                    gh_output.write_text("", encoding="utf-8")
                    proc = self.run_fetch(
                        "pqvcs-sign",
                        dest,
                        gh_output,
                        {
                            "GITHUB_ACTION_REF": "main",
                            "ORDINALITY_RELEASE_BASE_URL": f"{self.base_url}/preview-sign-v3",
                            env_key: "v0.1.0-preview.3",
                            "INPUT_VERIFY_ATTESTATION": "false",
                            "RUNNER_TEMP": str(tmp_path),
                        },
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    outputs = parse_github_output(gh_output)
                    self.assertEqual(outputs["used-binary"], "true")
                    self.assertEqual(outputs["release-tag"], "v0.1.0-preview.3")
                    self.assertTrue(Path(outputs["bin"]).is_file())


class PreviewReleaseContractTests(unittest.TestCase):
    def test_preview_release_workflow_contracts(self) -> None:
        text = PREVIEW_WORKFLOW.read_text(encoding="utf-8")
        release_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        assert_release_preview_tag_disjointness(self, release_text, text)
        assert_preview_workflow_publish_isolation(self, text)
        assert_release_contract_guards_catch_regressions(self, release_text, text)
        npm_pins.assert_workflows_forbid_unpinned_npm_installs(self, ROOT / ".github" / "workflows")
        npm_pins.assert_vscode_publish_uses_locked_ovsx(self, text, "publish_vscode_preview", prerelease=True)
        self.assertNotIn("outputs.digest != ''", text)
        self.assertEqual(text.count("uses: ./actions/push-and-attest-ghcr"), 2)
        self.assertIn("v0.1.0-preview.*", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("--profile release-dist", text)
        self.assertIn("-Profile release-dist", text)
        self.assertIn("scripts/repro-record.sh", text)
        self.assertIn("scripts/repro-record.ps1", text)
        self.assertIn("uses: ./actions/compare-repro-records", text)
        self.assertIn("actions/attest-build-provenance@", text)
        self.assertIn("SHA256SUMS", text)
        self.assertNotIn("SHA256SUMS.txt", text)
        self.assertIn("subject-checksums: release-assets/SHA256SUMS", text)
        self.assertIn("--prerelease", text)
        self.assertIn("ghcr.io/ordinality-labs/ordinality", text)
        self.assertIn(":preview", text)
        self.assertIn("build_macos:", text)
        self.assertIn("build_windows_arm64:", text)
        for target in (
            "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin", "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ):
            self.assertIn(target, text)
        for runner in ("ubuntu-latest", "ubuntu-24.04-arm", "macos-15-intel", "macos-15", "windows-latest", "windows-11-arm"):
            self.assertIn(runner, text)
        self.assertIn("ord-${TAG}-${target}.tar.gz", text)
        self.assertIn("pqvcs-sign-${TAG}-${target}.tar.gz", text)
        self.assertIn("ord-tui-${TAG}-${TARGET}.tar.gz", text)
        self.assertIn("ord-tui-$($env:TAG)-aarch64-pc-windows-msvc.zip", text)
        self.assertIn("build_vscode:", text)
        self.assertIn("ordinality-vscode-${TAG}.vsix", text)
        self.assertIn("needs: [resolve, build_linux, build_macos, build_windows_arm64, build_windows, verify_repro, build_vscode]", text)
        self.assertIn("ad-hoc signed / unsigned", text)
        self.assertNotIn("Prebuilt macOS binaries are not published", text)
        repro_sh_text = (ROOT / "scripts" / "repro-record.sh").read_text(encoding="utf-8")
        self.assertIn("-C link-arg=-Wl,-z,pack-relative-relocs", repro_sh_text)
        self.assertIn("readelf -d", text)
        self.assertIn("(RELR)", text)
        self.assertIn("(RELRSZ)", text)
        self.assertIn("readelf -SW", text)
        self.assertIn(r"\.symtab", text)
        self.assertIn(r"\.strtab", text)
        self.assertIn("AWS_LC_SYS_SMALL", text)
        self.assertIn("14680064", text)
        self.assertIn("pqvcs-sign/https-transport", text)
        self.assertIn('"https_transport":true', text)
        self.assertIn("4194304", text)

        dockerfile_text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("AWS_LC_SYS_SMALL=1", dockerfile_text)
        self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", dockerfile_text)
        self.assertIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", dockerfile_text)
        self.assertIn("-C link-arg=-Wl,-z,pack-relative-relocs", dockerfile_text)
        self.assertIn("readelf -d", dockerfile_text)
        self.assertIn("(RELR)", dockerfile_text)
        self.assertIn("(RELRSZ)", dockerfile_text)
        self.assertIn("readelf -SW", dockerfile_text)
        self.assertIn("14680064", dockerfile_text)
        self.assertIn("13631488", dockerfile_text)
        self.assertIn("pqvcs-sign/https-transport", dockerfile_text)
        self.assertIn("3145728", dockerfile_text)
        self.assertIn("4194304", dockerfile_text)

    def test_preview_release_enables_hosted_client_and_smoke_tests_on_all_targets(self) -> None:
        text = PREVIEW_WORKFLOW.read_text(encoding="utf-8")

        hosted_subcommands = ("login", "policy-pull", "proof-push", "sync-status")

        for unix_job in ("build_linux", "build_macos"):
            body = extract_workflow_job_body(
                text, unix_job, workflow_label="preview-release.yml"
            )
            self.assertIn("--features pqvcs-cli/hosted-client", body, unix_job)
            self.assertIn("hosted --help", body, unix_job)

        win_arm64_body = extract_workflow_job_body(
            text, "build_windows_arm64", workflow_label="preview-release.yml"
        )
        self.assertIn("-Features 'pqvcs-cli/hosted-client,pqvcs-sign/https-transport'", win_arm64_body)
        self.assertIn("ord.exe hosted --help", win_arm64_body)
        for sub in hosted_subcommands:
            self.assertIn(sub, win_arm64_body)

        win_x64_body = extract_workflow_job_body(
            text, "build_windows", workflow_label="preview-release.yml"
        )
        self.assertIn("-Features 'pqvcs-cli/hosted-client,pqvcs-sign/https-transport'", win_x64_body)
        self.assertIn("ord.exe hosted --help", win_x64_body)
        for sub in hosted_subcommands:
            self.assertIn(sub, win_x64_body)

        repro_script = (ROOT / "scripts" / "repro-record.ps1").read_text(encoding="utf-8")
        self.assertIn("[string]$Features = ''", repro_script)
        self.assertIn("'--features', $Features", repro_script)
        self.assertEqual(
            repro_script.count("@featureArgs"),
            2,
            "repro-record.ps1 must forward @featureArgs to both cargo build invocations",
        )
        self.assertNotIn("features=", repro_script)

    def test_release_dist_profile_and_linux_elf_contracts(self) -> None:
        import shutil
        import sys
        import tomllib

        cargo_toml = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        dist = cargo_toml["profile"]["release-dist"]
        self.assertEqual(dist.get("opt-level"), "s")
        self.assertEqual(dist.get("strip"), "symbols")
        pkgs = dist.get("package", {})
        for bin_pkg in ("pqvcs-cli", "pqvcs-sign"):
            self.assertNotIn(bin_pkg, pkgs)
        for cli_pkg in ("clap", "clap_builder", "clap_complete", "clap_mangen", "roff", "anstream", "anstyle"):
            self.assertNotIn(cli_pkg, pkgs)
        for hot_pkg in (
            "pqvcs-kernel",
            "pqvcs-keystore",
            "pqvcs-proof-verifier",
            "aws-lc-rs",
            "aws-lc-sys",
            "sha2",
            "fastcdc",
            "crc32c",
            "lz4_flex",
        ):
            self.assertEqual(pkgs.get(hot_pkg, {}).get("opt-level"), 3, hot_pkg)

        cargo_cfg = tomllib.loads((ROOT / ".cargo" / "config.toml").read_text(encoding="utf-8"))
        cargo_env = cargo_cfg.get("env", {})
        self.assertEqual(cargo_env.get("AWS_LC_SYS_NO_JITTER_ENTROPY"), "1")
        self.assertNotIn("AWS_LC_SYS_SMALL", cargo_env)
        targets = cargo_cfg.get("target", {})
        for linux_target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
            self.assertIn(
                "link-arg=-Wl,-z,pack-relative-relocs",
                targets.get(linux_target, {}).get("rustflags", []),
            )

        for bin_name, limit in (("ord", 14_680_064), ("pqvcs-sign", 4_194_304)):
            bin_path = ROOT / "target" / "release-dist" / bin_name
            if sys.platform.startswith("linux") and bin_path.is_file() and shutil.which("readelf"):
                secs = subprocess.run(
                    ["readelf", "-SW", str(bin_path)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIsNone(re.search(r"\s\.symtab\s", secs), f"{bin_name} must not contain .symtab")
                self.assertIsNone(re.search(r"\s\.strtab\s", secs), f"{bin_name} must not contain .strtab")
                dyn = subprocess.run(
                    ["readelf", "-d", str(bin_path)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn("(RELR)", dyn)
                self.assertIn("(RELRSZ)", dyn)
                self.assertLessEqual(bin_path.stat().st_size, limit)

    def test_cold_runner_jobs_omit_setup_rust_toolchain(self) -> None:
        text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        sign_cold_body = extract_workflow_job_body(text, "linux_sign_action_cold")
        self.assertNotIn("./actions/setup-rust-toolchain", sign_cold_body)
        self.assertIn('build-from-source: "true"', sign_cold_body)
        self.assertIn("fetch-preview-binary.sh", sign_cold_body)

        verify_cold_body = extract_workflow_job_body(text, "linux_verify_proof_action_cold")
        self.assertIn("needs: [scope]", verify_cold_body)
        self.assertNotIn("./actions/setup-rust-toolchain", verify_cold_body)
        self.assertNotIn("sccache", verify_cold_body)
        self.assertNotIn("aws-lc-prefix", verify_cold_body)
        self.assertNotIn("./actions/cargo-registry-cache", verify_cold_body)
        self.assertIn('cache: "false"', verify_cold_body)
        self.assertIn('build-from-source: "true"', verify_cold_body)
        self.assertIn("fetch-preview-binary.sh", verify_cold_body)

        sign_cold_body = extract_workflow_job_body(text, "linux_sign_action_cold")
        self.assertIn("needs: [scope]", sign_cold_body)
        self.assertNotIn("sign-action-cold-fixtures", sign_cold_body)
        self.assertIn("crates/pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt", sign_cold_body)
        self.assertIn('pqvcs_sign_bin="$RUNNER_TEMP/pqvcs-sign-target/release/pqvcs-sign"', sign_cold_body)
        self.assertIn('rm -rf "$stage" "$RUNNER_TEMP/pqvcs-sign-target"', sign_cold_body)
        self.assertLess(
            sign_cold_body.index("id: sign_source"),
            sign_cold_body.index("id: sign_binary"),
        )
        self.assertIn("VERIFY_PROOF_BUILD_PROFILE: release", verify_cold_body)
        self.assertIn('ord_bin="$RUNNER_TEMP/ord-verify-proof-target/${VERIFY_PROOF_BUILD_PROFILE}/ord"', verify_cold_body)

        linux_body = extract_workflow_job_body(text, "linux")
        self.assertIn("linux_sign_action_cold", linux_body)
        self.assertIn("linux_verify_proof_action_cold", linux_body)

    def test_starter_workflows_and_docs_have_no_placeholder_shas(self) -> None:
        targets = (
            "examples/ci/sign-release.yml", "examples/ci/verify-proofs.yml", "examples/ci/verify-provenance.yml",
            "actions/sign/README.md", "actions/verify-proof/README.md", "actions/verify-provenance/README.md", "docs/onramp/README.md",
        )
        pin_re = re.compile(r"Ordinality-Labs/ordinality/actions/(?:sign|verify-proof|verify-provenance)@[0-9a-f]{40}\b")
        for rel in targets:
            content = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("<full commit SHA>", content, rel)
            self.assertRegex(content, pin_re, rel)
        notes = PREVIEW_WORKFLOW.read_text(encoding="utf-8")
        for action in (r"\`actions/sign\`", r"\`actions/verify-proof\`", r"\`actions/verify-provenance\`"): self.assertIn(action, notes)

    def test_cargo_toml_preserves_publish_false(self) -> None:
        cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("publish = false", cargo_toml)

    def test_sign_action_isolates_signing_key_from_prebuilt_download(self) -> None:
        text = SIGN_ACTION.read_text(encoding="utf-8")
        match = re.search(
            r"- name: Download and verify preview pqvcs-sign binary\n(.*?)(?=\n    - name: )",
            text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        assert match is not None
        step_body = match.group(1)
        self.assertNotIn("INPUT_KEY:", step_body)
        self.assertNotIn("PQVCS_SIGNING_KEY:", step_body)
        self.assertIn("env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN", step_body)
        self.assertIn("ORDINALITY_RELEASE_TAG: ${{ inputs.version || env.ORDINALITY_RELEASE_TAG }}", step_body)
        self.assertIn("INPUT_VERIFY_ATTESTATION: ${{ inputs.verify-attestation }}", step_body)
        self.assertIn("GH_TOKEN: ${{ inputs.token }}", step_body)
        self.assertIn("GITHUB_TOKEN: ${{ inputs.token }}", step_body)

    def test_verify_proof_action_forwards_preview_version_attestation_and_token(self) -> None:
        text = VERIFY_ACTION.read_text(encoding="utf-8")
        match = re.search(
            r"- name: Download and verify preview ord binary\n(.*?)(?=\n    - name: )",
            text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        assert match is not None
        step_body = match.group(1)
        self.assertNotIn("INPUT_KEY:", step_body)
        self.assertNotIn("PQVCS_SIGNING_KEY:", step_body)
        self.assertIn("env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN", step_body)
        self.assertIn("ORDINALITY_RELEASE_TAG: ${{ inputs.version || env.ORDINALITY_RELEASE_TAG }}", step_body)
        self.assertIn("INPUT_VERIFY_ATTESTATION: ${{ inputs.verify-attestation }}", step_body)
        self.assertIn("GH_TOKEN: ${{ inputs.token }}", step_body)
        self.assertIn("GITHUB_TOKEN: ${{ inputs.token }}", step_body)

    def test_release_dist_profile_hot_crate_overrides(self) -> None:
        dist = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["profile"]["release-dist"]
        self.assertEqual(dist.get("opt-level"), "s")
        self.assertEqual(dist.get("strip"), "symbols")
        packages = dist.get("package", {})
        expected_hot = {
            "pqvcs-kernel",
            "pqvcs-kernel-store",
            "pqvcs-keystore",
            "pqvcs-proof-verifier",
            "aws-lc-rs",
            "aws-lc-sys",
            "sha2",
            "fastcdc",
            "crc32c",
            "lz4_flex",
        }
        self.assertEqual(set(packages.keys()), expected_hot)
        for hot in expected_hot:
            self.assertEqual(packages[hot], {"opt-level": 3}, hot)

    def test_release_profile_cold_cli_crate_overrides(self) -> None:
        profiles = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["profile"]
        release = profiles["release"]
        self.assertEqual(release.get("opt-level"), "s")
        self.assertEqual(release.get("strip"), "symbols")
        self.assertEqual(release.get("lto"), "thin")
        self.assertEqual(release.get("codegen-units"), 1)
        packages = release.get("package", {})
        expected_hot = {
            "pqvcs-kernel", "pqvcs-kernel-store", "pqvcs-keystore", "pqvcs-proof-verifier",
            "pqvcs-cli-wc", "pqvcs-bench", "aws-lc-rs", "aws-lc-sys",
            "sha2", "fastcdc", "crc32c", "lz4_flex",
        }
        self.assertEqual(set(packages.keys()), expected_hot)
        for hot in expected_hot:
            self.assertEqual(packages[hot], {"opt-level": 3}, hot)
        for bin_pkg in ("pqvcs-cli", "pqvcs-sign"):
            self.assertNotIn(bin_pkg, packages)
        release_debug = profiles["release-debug"]
        self.assertEqual(release_debug.get("inherits"), "release")
        self.assertEqual(release_debug.get("strip"), "none")

    def test_preview_and_release_workflows_bundle_completions_and_man_pages(self) -> None:
        preview_text = PREVIEW_WORKFLOW.read_text(encoding="utf-8")
        for token in (
            "pqvcs-sign-assets",
            "pqvcs-cli-assets",
            "share/man/man1",
            "for cmd_name in ord ordinality;",
            "preview-assets-x86_64-pc-windows-msvc", "preview-assets-aarch64-pc-windows-msvc",
        ):
            self.assertIn(token, preview_text)
        self.assertNotIn("completions --command-name", preview_text)
        self.assertNotIn("ord completions --man-dir", preview_text)

        release_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        for token in (
            "pqvcs-sign-assets",
            "pqvcs-cli-assets",
            "share/man/man1",
            "for cmd_name in ord ordinality;",
        ):
            self.assertIn(token, release_text)
        self.assertNotIn("completions --command-name", release_text)
        self.assertNotIn("ord completions --man-dir", release_text)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for unified release publishing, preview prerelease fetching, and cold-runner CI."""

from __future__ import annotations

import functools
import hashlib
import http.server
import os
import re
import shutil
import socketserver
import stat
import subprocess
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FETCH_SCRIPT = ROOT / "scripts" / "fetch-release-binary.sh"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
LEGACY_PREVIEW_WORKFLOW = ROOT / ".github" / "workflows" / "preview-release.yml"
LEGACY_FETCH_SCRIPT = ROOT / "actions" / "fetch-preview-binary.sh"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
SIGN_ACTION = ROOT / "actions" / "sign" / "action.yml"
VERIFY_ACTION = ROOT / "actions" / "verify-proof" / "action.yml"


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def start_file_server(directory: Path) -> tuple[socketserver.TCPServer, str]:
    handler = functools.partial(QuietHandler, directory=str(directory))
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def build_mock_release_archive(
    server_dir: Path,
    tag: str,
    binary_name: str,
    payload: bytes = b"#!/bin/sh\necho mock-preview-binary\n",
) -> tuple[str, str]:
    archive_name = f"{binary_name}-{tag}-x86_64-unknown-linux-gnu.tar.gz"
    archive_path = server_dir / archive_name

    with tempfile.TemporaryDirectory() as stage_tmp:
        bin_path = Path(stage_tmp) / binary_name
        bin_path.write_bytes(payload)
        bin_path.chmod(0o755)
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(bin_path, arcname=binary_name)

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (server_dir / "SHA256SUMS").write_text(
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
            with tarfile.open(archive_path, "w:gz") as tf:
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
    def run_fetch(
        self,
        binary: str,
        dest: Path,
        gh_output: Path,
        version: str,
        extra_env: dict[str, str],
        verify_attestation: str | None = "false",
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("ORD_RELEASE_BASE_URL", None)
        env.pop("ORD_GITHUB_API_URL", None)
        env.pop("GH_TOKEN", None)
        env.pop("GITHUB_TOKEN", None)
        env["RUNNER_OS"] = "Linux"
        env["RUNNER_ARCH"] = "X64"
        env["GITHUB_OUTPUT"] = str(gh_output)
        env.update(extra_env)
        cmd = [
            "bash",
            str(FETCH_SCRIPT),
            "--tool",
            binary,
            "--dest",
            str(dest),
            "--version",
            version,
            "--allow-fallback",
        ]
        if verify_attestation is not None:
            cmd.extend(["--verify-attestation", verify_attestation])
        return subprocess.run(
            cmd,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_downloads_verifies_and_installs_matching_preview_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            build_mock_release_archive(server_dir, "v0.1.0-preview.1", "pqvcs-sign")

            server, base_url = start_file_server(server_dir)
            try:
                dest = tmp_path / "dest"
                gh_output = tmp_path / "gh.out"
                gh_output.write_text("", encoding="utf-8")
                proc = self.run_fetch(
                    "pqvcs-sign",
                    dest,
                    gh_output,
                    "v0.1.0-preview.1",
                    {
                        "ORD_RELEASE_BASE_URL": base_url,
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
            finally:
                server.shutdown()
                server.server_close()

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
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            archive_name, _ = build_mock_release_archive(
                server_dir, "v0.1.0-preview.1", "ord"
            )
            (server_dir / "SHA256SUMS").write_text(
                f"{'0' * 64}  {archive_name}\n", encoding="utf-8"
            )

            server, base_url = start_file_server(server_dir)
            try:
                dest = tmp_path / "dest"
                gh_output = tmp_path / "gh.out"
                gh_output.write_text("", encoding="utf-8")
                proc = self.run_fetch(
                    "ord",
                    dest,
                    gh_output,
                    "v0.1.0-preview.1",
                    {
                        "ORD_RELEASE_BASE_URL": base_url,
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SHA-256 checksum mismatch", proc.stderr)
            self.assertFalse((dest / "ord").exists())

    def test_fails_closed_when_archive_missing_from_sha256sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            build_mock_release_archive(server_dir, "v0.1.0-preview.1", "ord")
            (server_dir / "SHA256SUMS").write_text(
                f"{'a' * 64}  unrelated-file.tar.gz\n", encoding="utf-8"
            )

            server, base_url = start_file_server(server_dir)
            try:
                dest = tmp_path / "dest"
                gh_output = tmp_path / "gh.out"
                gh_output.write_text("", encoding="utf-8")
                proc = self.run_fetch(
                    "ord",
                    dest,
                    gh_output,
                    "v0.1.0-preview.1",
                    {
                        "ORD_RELEASE_BASE_URL": base_url,
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("does not contain a valid SHA-256 digest", proc.stderr)
            self.assertFalse((dest / "ord").exists())

    def test_downloads_verifies_and_installs_unified_preview_binary_across_targets(self) -> None:
        cases = (
            ("Linux", "X64", "x86_64-unknown-linux-gnu", "tar.gz", ""),
            ("Linux", "ARM64", "aarch64-unknown-linux-gnu", "tar.gz", ""),
            ("macOS", "ARM64", "aarch64-apple-darwin", "tar.gz", ""),
            ("macOS", "X64", "x86_64-apple-darwin", "tar.gz", ""),
            ("Windows", "X64", "x86_64-pc-windows-msvc", "zip", ".exe"),
            ("Windows", "ARM64", "aarch64-pc-windows-msvc", "zip", ".exe"),
        )
        for runner_os, runner_arch, target, ext, exe_ext in cases:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                server_dir = tmp_path / "server"
                server_dir.mkdir()
                build_mock_unified_preview_archive(
                    server_dir,
                    "v0.1.0-preview.2",
                    "ord",
                    target=target,
                    ext=ext,
                    exe_ext=exe_ext,
                )

                server, base_url = start_file_server(server_dir)
                try:
                    dest = tmp_path / "dest"
                    gh_output = tmp_path / "gh.out"
                    gh_output.write_text("", encoding="utf-8")
                    proc = self.run_fetch(
                        "ord",
                        dest,
                        gh_output,
                        "v0.1.0-preview.2",
                        {
                            "RUNNER_OS": runner_os,
                            "RUNNER_ARCH": runner_arch,
                            "ORD_RELEASE_BASE_URL": base_url,
                            "RUNNER_TEMP": str(tmp_path),
                        },
                    )
                finally:
                    server.shutdown()
                    server.server_close()

                self.assertEqual(proc.returncode, 0, proc.stderr)
                outputs = parse_github_output(gh_output)
                self.assertEqual(outputs["used-binary"], "true")
                self.assertEqual(outputs["release-tag"], "v0.1.0-preview.2")
                installed = Path(outputs["bin"])
                self.assertTrue(installed.is_file())
                self.assertEqual(installed.name, f"ord{exe_ext}")
                self.assertTrue(bool(installed.stat().st_mode & stat.S_IXUSR))

    def test_falls_back_cleanly_on_404_and_unsupported_arch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            empty_dir = tmp_path / "empty"
            empty_dir.mkdir()
            server, base_url = start_file_server(empty_dir)
            try:
                # 1. HTTP 404 fallback
                gh_404 = tmp_path / "gh_404.out"
                gh_404.write_text("", encoding="utf-8")
                proc_404 = self.run_fetch(
                    "ord",
                    tmp_path / "dest404",
                    gh_404,
                    "v0.1.0-preview.1",
                    {
                        "ORD_RELEASE_BASE_URL": base_url,
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
                self.assertEqual(proc_404.returncode, 0, proc_404.stderr)
                self.assertEqual(parse_github_output(gh_404)["used-binary"], "false")

                # 2. Unsupported arch fallback
                gh_arch = tmp_path / "gh_arch.out"
                gh_arch.write_text("", encoding="utf-8")
                proc_arch = self.run_fetch(
                    "ord",
                    tmp_path / "destarch",
                    gh_arch,
                    "v0.1.0-preview.1",
                    {
                        "RUNNER_OS": "Linux",
                        "RUNNER_ARCH": "ARM",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
                self.assertEqual(proc_arch.returncode, 0, proc_arch.stderr)
                self.assertEqual(parse_github_output(gh_arch)["used-binary"], "false")

                # 3. Unsupported OS fallback
                gh_bsd = tmp_path / "gh_bsd.out"
                gh_bsd.write_text("", encoding="utf-8")
                proc_bsd = self.run_fetch(
                    "ord",
                    tmp_path / "destbsd",
                    gh_bsd,
                    "v0.1.0-preview.1",
                    {
                        "RUNNER_OS": "FreeBSD",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
                self.assertEqual(proc_bsd.returncode, 0, proc_bsd.stderr)
                self.assertEqual(parse_github_output(gh_bsd)["used-binary"], "false")
            finally:
                server.shutdown()
                server.server_close()

    def test_enforces_attestation_verification_by_default_and_isolates_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            archive_name, _ = build_mock_release_archive(
                server_dir, "v0.1.0-preview.1", "pqvcs-sign"
            )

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
exit 0
""",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)

            server, base_url = start_file_server(server_dir)
            try:
                dest = tmp_path / "dest"
                gh_output = tmp_path / "gh.out"
                gh_output.write_text("", encoding="utf-8")
                proc = self.run_fetch(
                    "pqvcs-sign",
                    dest,
                    gh_output,
                    "v0.1.0-preview.1",
                    {
                        "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                        "ORD_RELEASE_BASE_URL": base_url,
                        "GH_TOKEN": "mock-gh-token",
                        "INPUT_KEY": "secret-key-1",
                        "PQVCS_SIGNING_KEY": "secret-key-2",
                        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-secret-3",
                        "RUNNER_TEMP": str(tmp_path),
                    },
                    verify_attestation=None,
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertEqual(proc.returncode, 0, proc.stderr)
            outputs = parse_github_output(gh_output)
            self.assertEqual(outputs["used-binary"], "true")
            self.assertTrue(Path(outputs["bin"]).is_file())

            log_text = gh_log.read_text(encoding="utf-8")
            self.assertIn(f"attestation verify ", log_text)
            self.assertIn(archive_name, log_text)
            self.assertIn("--repo Ordinality-Labs/ordinality", log_text)
            self.assertIn("INPUT_KEY=UNSET", log_text)
            self.assertIn("PQVCS_SIGNING_KEY=UNSET", log_text)
            self.assertIn("ACTIONS_ID_TOKEN_REQUEST_TOKEN=UNSET", log_text)
            self.assertIn("GH_TOKEN=mock-gh-token", log_text)

    def test_fails_closed_on_attestation_error_missing_gh_and_invalid_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            build_mock_release_archive(server_dir, "v0.1.0-preview.1", "ord")

            fake_bin = tmp_path / "fake-bin"
            fake_bin.mkdir()
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                "#!/bin/sh\necho 'mock attestation verification error' >&2\nexit 1\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)

            no_gh_bin = tmp_path / "no-gh-bin"
            no_gh_bin.mkdir()
            for tool in ("awk", "bash", "chmod", "cp", "curl", "dirname", "env", "grep", "install", "mkdir", "mktemp", "rm", "sed", "sha256sum", "shasum", "tar", "tr", "uname"):
                resolved = shutil.which(tool)
                if resolved:
                    (no_gh_bin / tool).symlink_to(resolved)

            server, base_url = start_file_server(server_dir)
            try:
                # 1. gh attestation verify returns non-zero -> fails closed.
                dest_fail = tmp_path / "dest-fail"
                gh_out_fail = tmp_path / "gh-fail.out"
                gh_out_fail.write_text("", encoding="utf-8")
                proc_fail = self.run_fetch(
                    "ord",
                    dest_fail,
                    gh_out_fail,
                    "v0.1.0-preview.1",
                    {
                        "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                        "ORD_RELEASE_BASE_URL": base_url,
                        "RUNNER_TEMP": str(tmp_path),
                    },
                    verify_attestation=None,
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
                    "v0.1.0-preview.1",
                    {
                        "PATH": str(no_gh_bin),
                        "ORD_RELEASE_BASE_URL": base_url,
                        "RUNNER_TEMP": str(tmp_path),
                    },
                    verify_attestation=None,
                )
                self.assertEqual(proc_no_gh.returncode, 1)
                self.assertIn("gh CLI is required", proc_no_gh.stderr)
                self.assertFalse((dest_no_gh / "ord").exists())
                self.assertEqual(parse_github_output(gh_out_no_gh), {})

                # 3. Invalid --verify-attestation value -> fails closed.
                dest_invalid = tmp_path / "dest-invalid"
                gh_out_invalid = tmp_path / "gh-invalid.out"
                gh_out_invalid.write_text("", encoding="utf-8")
                proc_invalid = self.run_fetch(
                    "ord",
                    dest_invalid,
                    gh_out_invalid,
                    "v0.1.0-preview.1",
                    {"ORD_RELEASE_BASE_URL": base_url, "RUNNER_TEMP": str(tmp_path)},
                    verify_attestation="maybe",
                )
                self.assertEqual(proc_invalid.returncode, 1)
                self.assertIn("--verify-attestation must be true or false", proc_invalid.stderr)
                self.assertFalse((dest_invalid / "ord").exists())
                self.assertEqual(parse_github_output(gh_out_invalid), {})
            finally:
                server.shutdown()
                server.server_close()

    def test_explicit_preview_version_resolves_from_non_tag_action_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server_dir = tmp_path / "server"
            server_dir.mkdir()
            build_mock_release_archive(server_dir, "v0.1.0-preview.3", "pqvcs-sign")

            server, base_url = start_file_server(server_dir)
            try:
                dest = tmp_path / "dest-explicit"
                gh_output = tmp_path / "gh-explicit.out"
                gh_output.write_text("", encoding="utf-8")
                proc = self.run_fetch(
                    "pqvcs-sign",
                    dest,
                    gh_output,
                    "v0.1.0-preview.3",
                    {
                        "GITHUB_ACTION_REF": "main",
                        "ORD_RELEASE_BASE_URL": base_url,
                        "RUNNER_TEMP": str(tmp_path),
                    },
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                outputs = parse_github_output(gh_output)
                self.assertEqual(outputs["used-binary"], "true")
                self.assertEqual(outputs["release-tag"], "v0.1.0-preview.3")
                self.assertTrue(Path(outputs["bin"]).is_file())
            finally:
                server.shutdown()
                server.server_close()


class PreviewReleaseContractTests(unittest.TestCase):
    def test_unified_release_workflow_contracts(self) -> None:
        self.assertFalse(
            LEGACY_PREVIEW_WORKFLOW.exists(),
            "preview-release.yml must be consolidated into release.yml",
        )
        self.assertFalse(
            LEGACY_FETCH_SCRIPT.exists(),
            "actions/fetch-preview-binary.sh must be removed in favor of scripts/fetch-release-binary.sh",
        )

        text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("v*.*.*", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("--locked --profile release-dist", text)
        self.assertIn("-Profile release-dist", text)
        self.assertIn("scripts/repro-record.ps1", text)
        self.assertIn("uses: ./actions/compare-repro-records", text)
        self.assertIn("actions/attest-build-provenance@", text)
        self.assertIn("subject-checksums: dist/SHA256SUMS", text)
        self.assertNotIn("SHA256SUMS.txt", text)
        self.assertIn("--prerelease", text)
        self.assertIn("ghcr.io/ordinality-labs/ordinality", text)
        self.assertIn('rolling_tag="preview"', text)
        self.assertIn("verify_windows_repro:", text)
        self.assertIn("publish_container:", text)
        for target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-apple-darwin", "aarch64-apple-darwin", "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"):
            self.assertIn(target, text)
        for runner in ("ubuntu-latest", "ubuntu-24.04-arm", "macos-15-intel", "macos-15", "windows-latest", "windows-11-arm"):
            self.assertIn(runner, text)
        self.assertIn("ord-${TAG}-${TARGET}.tar.gz", text)
        self.assertIn("pqvcs-sign-${TAG}-${TARGET}.tar.gz", text)
        self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", text)
        self.assertIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", text)
        self.assertIn("-C link-arg=-Wl,-z,pack-relative-relocs", text)
        self.assertIn("readelf -d", text)
        self.assertIn("(RELR)", text)
        self.assertIn("(RELRSZ)", text)
        self.assertIn("readelf -SW", text)
        self.assertIn(r"\.symtab", text)
        self.assertIn(r"\.strtab", text)
        self.assertIn("3145728", text)

        dockerfile_text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", dockerfile_text)
        self.assertIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", dockerfile_text)
        self.assertIn("-C link-arg=-Wl,-z,pack-relative-relocs", dockerfile_text)
        self.assertIn("readelf -d", dockerfile_text)
        self.assertIn("(RELR)", dockerfile_text)
        self.assertIn("(RELRSZ)", dockerfile_text)
        self.assertIn("readelf -SW", dockerfile_text)
        self.assertIn("3145728", dockerfile_text)

    def test_release_dist_profile_and_linux_elf_contracts(self) -> None:
        import shutil
        import sys
        import tomllib

        cargo_toml = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        dist = cargo_toml["profile"]["release-dist"]
        self.assertEqual(dist.get("strip"), "symbols")
        pkgs = dist.get("package", {})
        for bin_pkg in ("pqvcs-cli", "pqvcs-sign"):
            self.assertEqual(pkgs[bin_pkg].get("opt-level"), "s")
            self.assertEqual(pkgs[bin_pkg].get("strip"), "symbols")
        for cli_pkg in ("clap", "clap_builder", "clap_complete", "anstream", "anstyle"):
            self.assertEqual(pkgs[cli_pkg].get("opt-level"), "s")
        for hot_pkg in ("pqvcs-kernel", "pqvcs-keystore", "aws-lc-rs", "aws-lc-sys"):
            self.assertNotIn(hot_pkg, pkgs)

        cargo_cfg = tomllib.loads((ROOT / ".cargo" / "config.toml").read_text(encoding="utf-8"))
        self.assertEqual(cargo_cfg.get("env", {}).get("AWS_LC_SYS_SMALL"), "1")
        targets = cargo_cfg.get("target", {})
        for linux_target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
            self.assertIn(
                "link-arg=-Wl,-z,pack-relative-relocs",
                targets.get(linux_target, {}).get("rustflags", []),
            )

        sign_bin = ROOT / "target" / "release-dist" / "pqvcs-sign"
        if sys.platform.startswith("linux") and sign_bin.is_file() and shutil.which("readelf"):
            secs = subprocess.run(
                ["readelf", "-SW", str(sign_bin)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertIsNone(re.search(r"\s\.symtab\s", secs), "pqvcs-sign must not contain .symtab")
            self.assertIsNone(re.search(r"\s\.strtab\s", secs), "pqvcs-sign must not contain .strtab")
            dyn = subprocess.run(
                ["readelf", "-d", str(sign_bin)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertIn("(RELR)", dyn)
            self.assertIn("(RELRSZ)", dyn)
            self.assertLessEqual(sign_bin.stat().st_size, 3_145_728)

    def test_cold_runner_jobs_omit_setup_rust_toolchain(self) -> None:
        text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        sign_cold_body = job_body("linux_sign_action_cold")
        self.assertNotIn("./actions/setup-rust-toolchain", sign_cold_body)
        self.assertIn('build-from-source: "true"', sign_cold_body)
        self.assertIn("scripts/fetch-release-binary.sh", sign_cold_body)
        self.assertNotIn("fetch-preview-binary.sh", sign_cold_body)
        self.assertIn("needs: [scope]", sign_cold_body)
        self.assertNotIn("sign-action-cold-fixtures", sign_cold_body)
        self.assertIn("crates/pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt", sign_cold_body)
        self.assertIn('rm -rf "$stage" "$RUNNER_TEMP/pqvcs-sign-target"', sign_cold_body)
        self.assertLess(
            sign_cold_body.index("id: sign_source"),
            sign_cold_body.index("id: sign_binary"),
        )

        verify_cold_body = job_body("linux_verify_proof_action_cold")
        self.assertIn("needs: [scope]", verify_cold_body)
        self.assertNotIn("./actions/setup-rust-toolchain", verify_cold_body)
        self.assertNotIn("sccache", verify_cold_body)
        self.assertNotIn("aws-lc-prefix", verify_cold_body)
        self.assertNotIn("./actions/cargo-registry-cache", verify_cold_body)
        self.assertIn('cache: "false"', verify_cold_body)
        self.assertIn('build-from-source: "true"', verify_cold_body)
        self.assertIn("scripts/fetch-release-binary.sh", verify_cold_body)
        self.assertNotIn("fetch-preview-binary.sh", verify_cold_body)

        linux_body = job_body("linux")
        self.assertIn("linux_sign_action_cold", linux_body)
        self.assertIn("linux_verify_proof_action_cold", linux_body)

    def test_starter_workflows_and_docs_have_no_placeholder_shas(self) -> None:
        targets = (
            ROOT / "examples" / "ci" / "sign-release.yml",
            ROOT / "examples" / "ci" / "verify-proofs.yml",
            ROOT / "actions" / "sign" / "README.md",
            ROOT / "actions" / "verify-proof" / "README.md",
            ROOT / "docs" / "onramp" / "README.md",
        )
        for path in targets:
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("<full commit SHA>", content, str(path))
            self.assertNotIn("5d62bb20f79e1684a0ba036e278839660cfcf725", content, str(path))
            self.assertNotIn("SHA256SUMS.txt", content, str(path))
            self.assertIn("# v0.1.0-preview.1", content, str(path))

    def test_cargo_toml_preserves_publish_false(self) -> None:
        cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("publish = false", cargo_toml)

    def test_sign_action_isolates_signing_key_from_prebuilt_download(self) -> None:
        text = SIGN_ACTION.read_text(encoding="utf-8")
        self.assertNotIn("fetch-preview-binary.sh", text)
        match = re.search(
            r"- name: Download and verify prebuilt pqvcs-sign\n(.*?)(?=\n    - name: )",
            text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        assert match is not None
        step_body = match.group(1)
        self.assertNotIn("INPUT_KEY:", step_body)
        self.assertNotIn("PQVCS_SIGNING_KEY:", step_body)
        self.assertIn("env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN", step_body)
        self.assertIn("INPUT_VERSION: ${{ inputs.version }}", step_body)
        self.assertIn("INPUT_VERIFY_ATTESTATION: ${{ inputs.verify-attestation }}", step_body)
        self.assertIn("GH_TOKEN: ${{ inputs.token }}", step_body)

        verify_text = VERIFY_ACTION.read_text(encoding="utf-8")
        self.assertNotIn("fetch-preview-binary.sh", verify_text)
        verify_match = re.search(
            r"- name: Download and verify prebuilt ord\n(.*?)(?=\n    - name: )",
            verify_text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(verify_match)
        assert verify_match is not None
        verify_step = verify_match.group(1)
        self.assertNotIn("INPUT_KEY:", verify_step)
        self.assertNotIn("PQVCS_SIGNING_KEY:", verify_step)
        self.assertIn("env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN", verify_step)
        self.assertIn("INPUT_VERSION: ${{ inputs.version }}", verify_step)
        self.assertIn("INPUT_VERIFY_ATTESTATION: ${{ inputs.verify-attestation }}", verify_step)
        self.assertIn("GH_TOKEN: ${{ inputs.token }}", verify_step)

    def test_prerelease_fallback_and_flag_in_install_and_fetch_scripts(self) -> None:
        import json

        install_sh = ROOT / "scripts" / "install-ord.sh"
        ord_v1 = (
            b'#!/bin/sh\nif [ "$1" = "version" ] && [ "$2" = "--json" ]; then\n'
            b'printf \'{"schema":"ordinality.cli.v1","command":"version","ok":true,"data":{"product":"Ordinality","binary":"ord","version":"0.1.0"}}\\n\'\n'
            b"fi\n"
        )
        ord_v2 = (
            b'#!/bin/sh\nif [ "$1" = "version" ] && [ "$2" = "--json" ]; then\n'
            b'printf \'{"schema":"ordinality.cli.v1","command":"version","ok":true,"data":{"product":"Ordinality","binary":"ord","version":"0.2.0"}}\\n\'\n'
            b"fi\n"
        )

        class MockGitHubApiHandler(http.server.BaseHTTPRequestHandler):
            latest_response: tuple[int, object] = (404, {"message": "Not Found"})
            releases_response: tuple[int, object] = (200, [])

            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path.endswith("/releases/latest"):
                    code, payload = self.latest_response
                elif "/releases" in self.path:
                    code, payload = self.releases_response
                else:
                    code, payload = (404, {"message": "Not Found"})
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release_dir = tmp_path / "release"
            release_dir.mkdir()

            pre_name, pre_digest = build_mock_release_archive(
                release_dir, "v0.1.0-preview.2", "ord", payload=ord_v2
            )
            stable_name, stable_digest = build_mock_release_archive(
                release_dir, "v0.1.0", "ord", payload=ord_v1
            )
            (release_dir / "SHA256SUMS").write_text(
                f"{pre_digest}  {pre_name}\n{stable_digest}  {stable_name}\n",
                encoding="utf-8",
            )

            api_server = socketserver.TCPServer(("127.0.0.1", 0), MockGitHubApiHandler)
            api_url = f"http://127.0.0.1:{api_server.server_address[1]}"
            api_thread = threading.Thread(target=api_server.serve_forever, daemon=True)
            api_thread.start()
            try:
                # 1. Prerelease-only repo: /releases/latest -> 404, /releases -> [draft, prerelease].
                MockGitHubApiHandler.latest_response = (404, {"message": "Not Found"})
                MockGitHubApiHandler.releases_response = (
                    200,
                    [
                        {"tag_name": "v0.1.0-preview.3", "draft": True, "prerelease": True},
                        {"tag_name": "v0.1.0-preview.2", "draft": False, "prerelease": True},
                    ],
                )

                prefix_sh = tmp_path / "prefix-sh"
                env_sh = {
                    "PATH": "/usr/bin:/bin",
                    "HOME": str(tmp_path),
                    "ORD_GITHUB_API_URL": api_url,
                    "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                }
                proc_sh = subprocess.run(
                    ["bash", str(install_sh), "--alias-only", "--skip-attestation", "--prefix", str(prefix_sh)],
                    env=env_sh,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_sh.returncode, 0, proc_sh.stderr)
                ver_sh = subprocess.run(
                    [str(prefix_sh / "ordinality"), "version", "--json"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn('"version":"0.2.0"', ver_sh.stdout)

                gh_out = tmp_path / "gh-pre.out"
                gh_out.write_text("", encoding="utf-8")
                proc_fetch = subprocess.run(
                    ["bash", str(FETCH_SCRIPT), "--tool", "ord", "--dest", str(tmp_path / "dest-pre"), "--verify-attestation", "false", "--allow-fallback"],
                    env={"PATH": "/usr/bin:/bin", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "GITHUB_OUTPUT": str(gh_out), "ORD_GITHUB_API_URL": api_url, "ORD_RELEASE_BASE_URL": release_dir.as_uri()},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_fetch.returncode, 0, proc_fetch.stderr)
                outputs = parse_github_output(gh_out)
                self.assertEqual(outputs["used-binary"], "true")
                self.assertEqual(outputs["release-tag"], "v0.1.0-preview.2")

                # 2. Both stable and newer prerelease exist: default picks stable, --prerelease picks prerelease.
                MockGitHubApiHandler.latest_response = (
                    200,
                    {"tag_name": "v0.1.0", "draft": False, "prerelease": False},
                )
                gh_stable = tmp_path / "gh-stable.out"
                gh_stable.write_text("", encoding="utf-8")
                proc_stable = subprocess.run(
                    [
                        "bash",
                        str(FETCH_SCRIPT),
                        "--tool",
                        "ord",
                        "--dest",
                        str(tmp_path / "dest-stable"),
                        "--verify-attestation",
                        "false",
                    ],
                    env={
                        "PATH": "/usr/bin:/bin",
                        "RUNNER_OS": "Linux",
                        "RUNNER_ARCH": "X64",
                        "GITHUB_OUTPUT": str(gh_stable),
                        "ORD_GITHUB_API_URL": api_url,
                        "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_stable.returncode, 0, proc_stable.stderr)
                self.assertEqual(parse_github_output(gh_stable)["release-tag"], "v0.1.0")

                gh_flag = tmp_path / "gh-flag.out"
                gh_flag.write_text("", encoding="utf-8")
                proc_flag = subprocess.run(
                    [
                        "bash",
                        str(FETCH_SCRIPT),
                        "--tool",
                        "ord",
                        "--dest",
                        str(tmp_path / "dest-flag"),
                        "--prerelease",
                        "--verify-attestation",
                        "false",
                    ],
                    env={
                        "PATH": "/usr/bin:/bin",
                        "RUNNER_OS": "Linux",
                        "RUNNER_ARCH": "X64",
                        "GITHUB_OUTPUT": str(gh_flag),
                        "ORD_GITHUB_API_URL": api_url,
                        "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_flag.returncode, 0, proc_flag.stderr)
                self.assertEqual(parse_github_output(gh_flag)["release-tag"], "v0.1.0-preview.2")

                prefix_flag = tmp_path / "prefix-flag"
                proc_sh_flag = subprocess.run(
                    [
                        "bash",
                        str(install_sh),
                        "--alias-only",
                        "--prerelease",
                        "--skip-attestation",
                        "--prefix",
                        str(prefix_flag),
                    ],
                    env=env_sh,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_sh_flag.returncode, 0, proc_sh_flag.stderr)
                ver_flag = subprocess.run(
                    [str(prefix_flag / "ordinality"), "version", "--json"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn('"version":"0.2.0"', ver_flag.stdout)

                # 3. Zero non-draft releases: fetch-release-binary.sh --allow-fallback emits used-binary=false.
                MockGitHubApiHandler.latest_response = (404, {"message": "Not Found"})
                MockGitHubApiHandler.releases_response = (200, [])
                gh_empty = tmp_path / "gh-empty.out"
                gh_empty.write_text("", encoding="utf-8")
                proc_empty = subprocess.run(
                    [
                        "bash",
                        str(FETCH_SCRIPT),
                        "--tool",
                        "ord",
                        "--dest",
                        str(tmp_path / "dest-empty"),
                        "--verify-attestation",
                        "false",
                        "--allow-fallback",
                    ],
                    env={
                        "PATH": "/usr/bin:/bin",
                        "RUNNER_OS": "Linux",
                        "RUNNER_ARCH": "X64",
                        "GITHUB_OUTPUT": str(gh_empty),
                        "ORD_GITHUB_API_URL": api_url,
                        "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_empty.returncode, 0, proc_empty.stderr)
                self.assertEqual(parse_github_output(gh_empty)["used-binary"], "false")
            finally:
                api_server.shutdown()
                api_server.server_close()


if __name__ == "__main__":
    unittest.main()

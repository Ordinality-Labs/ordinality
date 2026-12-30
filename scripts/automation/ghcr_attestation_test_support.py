"""Contract and behavioral test helpers for actions/push-and-attest-ghcr."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PUSH_AND_ATTEST_GHCR_ACTION = ROOT / "actions" / "push-and-attest-ghcr" / "action.yml"


def extract_push_step_bash_script(action_text: str) -> str:
    """Extract the bash run: block from the push step in actions/push-and-attest-ghcr/action.yml."""
    match = re.search(
        r"run:\s*\|\n(.*?)(?=\n    - name: |\Z)",
        action_text,
        flags=re.DOTALL,
    )
    if match is None:
        raise AssertionError("actions/push-and-attest-ghcr/action.yml missing push run: block")
    return textwrap.dedent(match.group(1))


def assert_push_and_attest_ghcr_action_contract(
    test_case: unittest.TestCase,
    action_text: str | None = None,
) -> None:
    """Assert actions/push-and-attest-ghcr/action.yml validates sha256 fail-closed and attests unconditionally."""
    if action_text is None:
        test_case.assertTrue(
            PUSH_AND_ATTEST_GHCR_ACTION.is_file(),
            "expected actions/push-and-attest-ghcr/action.yml to exist",
        )
        action_text = PUSH_AND_ATTEST_GHCR_ACTION.read_text(encoding="utf-8")

    for required in (
        "using: composite",
        "archive-path:",
        "image:",
        "tag:",
        "secondary-tag:",
        "ghcr-token:",
        "ghcr-actor:",
        "docker load -i",
        "docker login ghcr.io",
        "--password-stdin",
        "docker push",
        "docker inspect --format='{{range .RepoDigests}}{{println .}}{{end}}'",
        "${IMAGE}@sha256:",
        "^sha256:[0-9a-f]{64}$",
        "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
        "subject-name: ${{ inputs.image }}",
        "subject-digest: ${{ steps.push.outputs.digest }}",
        "push-to-registry: true",
    ):
        test_case.assertIn(required, action_text)

    test_case.assertNotIn("outputs.digest != ''", action_text)
    test_case.assertNotIn('outputs.digest != ""', action_text)
    test_case.assertNotIn("{{index .RepoDigests 0}}", action_text)

    attest_match = re.search(
        r"- name: Attest container build provenance\n(.*?)(?=\n    - name: |\Z)",
        action_text,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(attest_match, "missing Attest container build provenance step")
    assert attest_match is not None
    test_case.assertNotRegex(
        attest_match.group(1),
        r"(?m)^\s*if\s*:",
        "Attest container build provenance must run unconditionally without an if: gate",
    )


def assert_ghcr_publish_job_uses_shared_action(
    test_case: unittest.TestCase,
    job_body: str,
    *,
    step_name: str,
    archive_path: str,
    image: str,
    secondary_tag: str,
) -> None:
    """Assert a GHCR publish job delegates push + fail-closed attestation to ./actions/push-and-attest-ghcr."""
    test_case.assertIn("actions/checkout@", job_body)
    test_case.assertNotIn("outputs.digest != ''", job_body)
    test_case.assertNotIn('outputs.digest != ""', job_body)
    test_case.assertNotIn("{{index .RepoDigests 0}}", job_body)
    test_case.assertNotIn("docker load", job_body)
    test_case.assertNotIn("docker push", job_body)

    match = re.search(
        rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
        job_body,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(match, f"missing step '{step_name}'")
    assert match is not None
    step_body = match.group(1)

    for expected in (
        "if: needs.resolve.outputs.publish == 'true'",
        "uses: ./actions/push-and-attest-ghcr",
        f"archive-path: {archive_path}",
        f"image: {image}",
        "tag: ${{ needs.resolve.outputs.tag }}",
        f"secondary-tag: {secondary_tag}",
        "ghcr-token: ${{ github.token }}",
        "ghcr-actor: ${{ github.actor }}",
    ):
        test_case.assertIn(expected, step_body)


def run_push_and_attest_ghcr_behavioral_tests(
    test_case: unittest.TestCase,
    action_path: Path = PUSH_AND_ATTEST_GHCR_ACTION,
) -> None:
    """Execute the bash push+validation step from action.yml with a fake docker shim."""
    script = extract_push_step_bash_script(action_path.read_text(encoding="utf-8"))
    valid_digest = "sha256:" + ("a1b2c3d4" * 8)
    fallback_digest = "sha256:" + ("01234567" * 8)
    image = "ghcr.io/ordinality-labs/ordinality-appliance"

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        archive = tmp_path / "image.tar.gz"
        archive.write_bytes(b"fake-archive")
        fake_bin = tmp_path / "bin"
        fake_bin.mkdir()
        docker_log = tmp_path / "docker.log"
        fake_docker = fake_bin / "docker"
        fake_docker.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
printf 'CMD=%s\\n' "$*" >> "{docker_log}"
sub="${{1:-}}"
case "$sub" in
  load)
    exit 0
    ;;
  login)
    cat >/dev/null
    exit 0
    ;;
  push)
    if [[ -n "${{FAKE_PUSH_STDOUT:-}}" ]]; then
      printf '%s\\n' "$FAKE_PUSH_STDOUT"
    fi
    exit 0
    ;;
  inspect)
    if [[ -n "${{FAKE_INSPECT_STDOUT:-}}" ]]; then
      printf '%s\\n' "$FAKE_INSPECT_STDOUT"
    fi
    exit 0
    ;;
  *)
    echo "unexpected docker subcommand: $sub" >&2
    exit 2
    ;;
esac
""",
            encoding="utf-8",
        )
        fake_docker.chmod(fake_docker.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        def run_case(
            *,
            secondary_tag: str = "latest",
            inspect_stdout: str = "",
            push_stdout: str = "",
        ) -> tuple[subprocess.CompletedProcess[str], str]:
            gh_out = tmp_path / "github_output.txt"
            gh_out.write_text("", encoding="utf-8")
            docker_log.write_text("", encoding="utf-8")
            env = {
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "GITHUB_OUTPUT": str(gh_out),
                "ARCHIVE_PATH": str(archive),
                "IMAGE": image,
                "TAG": "v0.1.0",
                "SECONDARY_TAG": secondary_tag,
                "GHCR_TOKEN": "test-token",
                "GHCR_ACTOR": "octocat",
                "FAKE_INSPECT_STDOUT": inspect_stdout,
                "FAKE_PUSH_STDOUT": push_stdout,
            }
            proc = subprocess.run(
                ["bash", "-c", script],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            return proc, gh_out.read_text(encoding="utf-8")

        # 1. Valid RepoDigests with another repo listed first selects matching image prefix.
        proc, out = run_case(
            secondary_tag="latest",
            inspect_stdout=f"other.io/foo/bar@sha256:{'f' * 64}\n{image}@{valid_digest}",
            push_stdout="v0.1.0: pushed",
        )
        test_case.assertEqual(proc.returncode, 0, proc.stderr)
        test_case.assertEqual(out.strip(), f"digest={valid_digest}")
        log_text = docker_log.read_text(encoding="utf-8")
        test_case.assertIn(f"CMD=push {image}:v0.1.0", log_text)
        test_case.assertIn(f"CMD=push {image}:latest", log_text)

        # 2. Empty secondary-tag pushes only the primary tag.
        proc, out = run_case(
            secondary_tag="",
            inspect_stdout=f"{image}@{valid_digest}",
        )
        test_case.assertEqual(proc.returncode, 0, proc.stderr)
        test_case.assertEqual(out.strip(), f"digest={valid_digest}")
        log_text = docker_log.read_text(encoding="utf-8")
        test_case.assertIn(f"CMD=push {image}:v0.1.0", log_text)
        test_case.assertNotIn("latest", log_text)

        # 3. Empty RepoDigests falls back to docker push digest output.
        proc, out = run_case(
            inspect_stdout="",
            push_stdout=f"v0.1.0: digest: {fallback_digest} size: 1234",
        )
        test_case.assertEqual(proc.returncode, 0, proc.stderr)
        test_case.assertEqual(out.strip(), f"digest={fallback_digest}")

        # 4. Empty digest from both inspect and push fails closed without writing GITHUB_OUTPUT.
        proc, out = run_case(inspect_stdout="", push_stdout="v0.1.0: pushed")
        test_case.assertNotEqual(proc.returncode, 0)
        test_case.assertIn("Failed to resolve a valid sha256 digest", proc.stderr)
        test_case.assertEqual(out, "")

        # 5. Malformed digest in RepoDigests fails closed without writing GITHUB_OUTPUT.
        proc, out = run_case(inspect_stdout=f"{image}@sha256:not-a-valid-digest")
        test_case.assertNotEqual(proc.returncode, 0)
        test_case.assertIn("Failed to resolve a valid sha256 digest", proc.stderr)
        test_case.assertEqual(out, "")

        # 6. Mismatched repository prefix only in RepoDigests fails closed.
        proc, out = run_case(
            inspect_stdout=f"other.io/other/repo@{valid_digest}",
            push_stdout="v0.1.0: pushed",
        )
        test_case.assertNotEqual(proc.returncode, 0)
        test_case.assertIn("Failed to resolve a valid sha256 digest", proc.stderr)
        test_case.assertEqual(out, "")


def assert_push_and_attest_ghcr_regressions(
    test_case: unittest.TestCase,
    action_path: Path = PUSH_AND_ATTEST_GHCR_ACTION,
) -> None:
    """Verify action contract guards catch fail-open regressions and run behavioral tests."""
    action_text = action_path.read_text(encoding="utf-8")
    assert_push_and_attest_ghcr_action_contract(test_case, action_text)

    with test_case.assertRaises(AssertionError):
        assert_push_and_attest_ghcr_action_contract(
            test_case,
            action_text.replace(
                "    - name: Attest container build provenance\n",
                "    - name: Attest container build provenance\n      if: steps.push.outputs.digest != ''\n",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_push_and_attest_ghcr_action_contract(
            test_case,
            action_text.replace("^sha256:[0-9a-f]{64}$", "^sha256:.*$", 1),
        )

    run_push_and_attest_ghcr_behavioral_tests(test_case, action_path)

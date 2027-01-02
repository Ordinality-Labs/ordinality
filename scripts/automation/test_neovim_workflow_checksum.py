"""Workflow contract tests for Neovim tarball SHA-256 verification.

Ensures `.github/workflows/linux-neovim-plugin.yml` downloads the pinned Neovim
release archive to a temporary directory, verifies a 64-character hex SHA-256
digest with `sha256sum -c -` before creating the install directory or running
`tar`, never pipes `curl` directly into `tar`, and rotates the Neovim cache key
with a prefix of the pinned SHA-256 digest.
"""

from __future__ import annotations

import re
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NEOVIM_WORKFLOW = ROOT / ".github" / "workflows" / "linux-neovim-plugin.yml"

INSTALL_STEP_NAME = "Install Neovim 0.10.4"
RESTORE_CACHE_STEP_NAME = "Restore Neovim cache"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CURL_PIPE_TAR_RE = re.compile(r"\bcurl\b[^|]*\|\s*tar\b", flags=re.DOTALL)


@dataclass(frozen=True)
class ParsedStep:
    name: str
    env: dict[str, str]
    with_inputs: dict[str, str]
    run: str


def _strip_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


def _extract_indented_block(
    lines: list[str],
    header_index: int,
    header_indent: int,
) -> list[str]:
    block: list[str] = []
    for line in lines[header_index + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            block.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= header_indent:
            break
        block.append(line)
    return block


def _parse_mapping_block(block_lines: list[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for line in block_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, raw_val = stripped.split(":", 1)
        mapping[key.strip()] = _strip_yaml_scalar(raw_val)
    return mapping


def extract_named_steps(workflow_text: str) -> dict[str, ParsedStep]:
    """Extract named workflow steps with their `env`, `with`, and `run` blocks."""
    lines = workflow_text.splitlines()
    steps_by_name: dict[str, ParsedStep] = {}

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        step_match = re.match(r"^(?P<indent> *)- name:\s*(?P<name>.+?)\s*$", line)
        if not step_match:
            idx += 1
            continue

        step_indent = len(step_match.group("indent"))
        step_name = _strip_yaml_scalar(step_match.group("name"))
        step_block = _extract_indented_block(lines, idx, step_indent)
        idx += 1 + len(step_block)

        env_map: dict[str, str] = {}
        with_map: dict[str, str] = {}
        run_text = ""

        sub_idx = 0
        while sub_idx < len(step_block):
            sub_line = step_block[sub_idx]
            sub_stripped = sub_line.strip()
            if not sub_stripped or sub_stripped.startswith("#"):
                sub_idx += 1
                continue
            sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
            if re.match(r"^env:\s*(?:#.*)?$", sub_stripped):
                block = _extract_indented_block(step_block, sub_idx, sub_indent)
                env_map = _parse_mapping_block(block)
                sub_idx += 1 + len(block)
            elif re.match(r"^with:\s*(?:#.*)?$", sub_stripped):
                block = _extract_indented_block(step_block, sub_idx, sub_indent)
                with_map = _parse_mapping_block(block)
                sub_idx += 1 + len(block)
            elif re.match(r"^run:\s*[|>][-+]?\s*(?:#.*)?$", sub_stripped):
                block = _extract_indented_block(step_block, sub_idx, sub_indent)
                run_text = "\n".join(line.strip() for line in block)
                sub_idx += 1 + len(block)
            elif re.match(r"^run:\s*\S", sub_stripped):
                run_text = _strip_yaml_scalar(sub_stripped.split(":", 1)[1])
                sub_idx += 1
            else:
                sub_idx += 1

        steps_by_name[step_name] = ParsedStep(
            name=step_name,
            env=env_map,
            with_inputs=with_map,
            run=run_text,
        )

    return steps_by_name


def validate_neovim_checksum_contract(workflow_text: str) -> list[str]:
    """Return contract violation messages for Neovim tarball checksum verification."""
    violations: list[str] = []
    steps = extract_named_steps(workflow_text)

    install_step = steps.get(INSTALL_STEP_NAME)
    if install_step is None:
        return [f"missing step {INSTALL_STEP_NAME!r}"]

    for env_key in ("NEOVIM_VERSION", "NEOVIM_ARCHIVE", "NEOVIM_SHA256"):
        if not install_step.env.get(env_key):
            violations.append(f"{INSTALL_STEP_NAME}: missing env.{env_key}")

    sha256_digest = install_step.env.get("NEOVIM_SHA256", "")
    if sha256_digest and not _SHA256_RE.fullmatch(sha256_digest):
        violations.append(
            f"{INSTALL_STEP_NAME}: env.NEOVIM_SHA256 must be a 64-character lowercase hex digest"
        )

    run_script = install_step.run
    if _CURL_PIPE_TAR_RE.search(run_script):
        violations.append(f"{INSTALL_STEP_NAME}: must not pipe curl directly into tar")

    if "mktemp -d" not in run_script:
        violations.append(f"{INSTALL_STEP_NAME}: must download into a mktemp -d temporary directory")

    if not re.search(r"\btrap\b.*\bEXIT\b", run_script):
        violations.append(f"{INSTALL_STEP_NAME}: must clean up temporary directory with an EXIT trap")

    if not re.search(r"\bcurl\b[^\n]*--retry\s+\d+", run_script):
        violations.append(f"{INSTALL_STEP_NAME}: must invoke curl with --retry")

    sha_match = re.search(r"\bsha256sum\s+-c\s+-", run_script)
    tar_match = re.search(r"\btar\b", run_script)
    mkdir_match = re.search(r'mkdir\s+-p\s+"\$HOME/\.local/nvim-0\.10\.4"', run_script)

    if sha_match is None:
        violations.append(f"{INSTALL_STEP_NAME}: must verify archive with `sha256sum -c -`")
    if tar_match is None:
        violations.append(f"{INSTALL_STEP_NAME}: missing `tar` extraction command")
    if sha_match is not None and tar_match is not None and sha_match.start() >= tar_match.start():
        violations.append(f"{INSTALL_STEP_NAME}: `sha256sum -c -` must run before `tar`")
    if sha_match is not None and mkdir_match is not None and sha_match.start() >= mkdir_match.start():
        violations.append(
            f"{INSTALL_STEP_NAME}: `$HOME/.local/nvim-0.10.4` must be created only after `sha256sum -c -`"
        )

    restore_step = steps.get(RESTORE_CACHE_STEP_NAME)
    if restore_step is None:
        violations.append(f"missing step {RESTORE_CACHE_STEP_NAME!r}")
    else:
        cache_key = restore_step.with_inputs.get("key", "")
        if sha256_digest and _SHA256_RE.fullmatch(sha256_digest):
            expected_prefix = sha256_digest[:8]
            if expected_prefix not in cache_key:
                violations.append(
                    f"{RESTORE_CACHE_STEP_NAME}: cache key {cache_key!r} must include a prefix of NEOVIM_SHA256 ({expected_prefix}...)"
                )

    return violations


class TestNeovimWorkflowChecksum(unittest.TestCase):
    def test_linux_neovim_plugin_workflow_verifies_pinned_sha256(self) -> None:
        text = NEOVIM_WORKFLOW.read_text(encoding="utf-8")
        violations = validate_neovim_checksum_contract(text)
        self.assertEqual(violations, [], "\n".join(violations))

    def test_validator_rejects_curl_piped_into_tar(self) -> None:
        bad_workflow = """\
jobs:
  linux_neovim_plugin:
    steps:
      - name: Restore Neovim cache
        with:
          key: neovim-${{ runner.os }}-${{ runner.arch }}-v0.10.4
      - name: Install Neovim 0.10.4
        run: |
          set -euo pipefail
          mkdir -p "$HOME/.local/nvim-0.10.4"
          curl -fsSL https://example.com/nvim.tar.gz \\
            | tar -xz --strip-components=1 -C "$HOME/.local/nvim-0.10.4"
"""
        violations = validate_neovim_checksum_contract(bad_workflow)
        self.assertTrue(any("pipe curl directly into tar" in v for v in violations), violations)
        self.assertTrue(any("missing env.NEOVIM_SHA256" in v for v in violations), violations)
        self.assertTrue(any("sha256sum -c -" in v for v in violations), violations)

    def test_validator_rejects_tar_before_sha256sum_and_unrotated_cache_key(self) -> None:
        bad_workflow = """\
jobs:
  linux_neovim_plugin:
    steps:
      - name: Restore Neovim cache
        with:
          key: neovim-${{ runner.os }}-${{ runner.arch }}-v0.10.4
      - name: Install Neovim 0.10.4
        env:
          NEOVIM_VERSION: "v0.10.4"
          NEOVIM_ARCHIVE: "nvim-linux-x86_64.tar.gz"
          NEOVIM_SHA256: "95aaa8e89473f5421114f2787c13ae0ec6e11ebbd1a13a1bd6fcf63420f8073f"
        run: |
          set -euo pipefail
          tmp_dir="$(mktemp -d)"
          trap 'rm -rf "$tmp_dir"' EXIT
          curl -fsSL --retry 3 "https://example.com/${NEOVIM_ARCHIVE}" -o "${tmp_dir}/${NEOVIM_ARCHIVE}"
          mkdir -p "$HOME/.local/nvim-0.10.4"
          tar -xzf "${tmp_dir}/${NEOVIM_ARCHIVE}" --strip-components=1 -C "$HOME/.local/nvim-0.10.4"
          echo "${NEOVIM_SHA256}  ${tmp_dir}/${NEOVIM_ARCHIVE}" | sha256sum -c -
"""
        violations = validate_neovim_checksum_contract(bad_workflow)
        self.assertTrue(any("must run before `tar`" in v for v in violations), violations)
        self.assertTrue(any("created only after `sha256sum -c -`" in v for v in violations), violations)
        self.assertTrue(any("must include a prefix of NEOVIM_SHA256" in v for v in violations), violations)

    def test_validator_rejects_non_hex_sha256(self) -> None:
        bad_workflow = """\
jobs:
  linux_neovim_plugin:
    steps:
      - name: Restore Neovim cache
        with:
          key: neovim-${{ runner.os }}-${{ runner.arch }}-v0.10.4-nothex
      - name: Install Neovim 0.10.4
        env:
          NEOVIM_VERSION: "v0.10.4"
          NEOVIM_ARCHIVE: "nvim-linux-x86_64.tar.gz"
          NEOVIM_SHA256: "not-a-valid-sha256"
        run: |
          set -euo pipefail
          tmp_dir="$(mktemp -d)"
          trap 'rm -rf "$tmp_dir"' EXIT
          curl -fsSL --retry 3 "https://example.com/${NEOVIM_ARCHIVE}" -o "${tmp_dir}/${NEOVIM_ARCHIVE}"
          echo "${NEOVIM_SHA256}  ${tmp_dir}/${NEOVIM_ARCHIVE}" | sha256sum -c -
          mkdir -p "$HOME/.local/nvim-0.10.4"
          tar -xzf "${tmp_dir}/${NEOVIM_ARCHIVE}" --strip-components=1 -C "$HOME/.local/nvim-0.10.4"
"""
        violations = validate_neovim_checksum_contract(bad_workflow)
        self.assertTrue(any("64-character lowercase hex digest" in v for v in violations), violations)


if __name__ == "__main__":
    unittest.main()

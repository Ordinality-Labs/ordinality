#!/usr/bin/env python3
"""Appliance pin parity, preview disclaimer, and CLI help honesty checks."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts import doc_honesty_appliance_cli as _appliance_cli, doc_honesty_appliance_flags as _appliance_flags, doc_honesty_onboarding as _onboarding
except ModuleNotFoundError:
    import doc_honesty_appliance_cli as _appliance_cli, doc_honesty_appliance_flags as _appliance_flags, doc_honesty_onboarding as _onboarding  # type: ignore[import-not-found,no-redef]

REPO_ROOT = Path(__file__).resolve().parents[1]
scan_onboarding_hygiene = _onboarding.scan_onboarding_hygiene
APPLIANCE_README_REL_PATH = Path("deploy/appliance/README.md")
HELM_APPLIANCE_README_REL_PATH = Path("deploy/helm/ordinality-appliance/README.md")
APPLIANCE_PREVIEW_README_REL_PATHS = (APPLIANCE_README_REL_PATH, HELM_APPLIANCE_README_REL_PATH)
APPLIANCE_DOCKERFILE_REL_PATH = Path("deploy/appliance/Dockerfile")
RUST_TOOLCHAIN_REL_PATH = Path("rust-toolchain.toml")
PROTOTYPE_INDEX_REL_PATH = Path("docs/prototypes/index.html")
DEMO_CONTRACT_REL_PATH = Path("docs/m5/demo_contract.py")
CLI_HELP_SOURCE_FILES = (
    Path("crates/pqvcs-cli/src/cli.rs"), Path("crates/pqvcs-cli/src/cli/help.rs"),
    Path("crates/pqvcs-cli/src/cli/dispatch.rs"), Path("crates/pqvcs-cli-hosted/src/hosted.rs"),
)

EARLY_PREVIEW_DISCLAIMER_RE = re.compile(r"\bearly\s+(?:developer\s+)?preview\b", re.IGNORECASE)
RUST_TOOLCHAIN_CHANNEL_RE = re.compile(r'^\s*channel\s*=\s*"([^"]+)"', re.MULTILINE)
DOCKERFILE_RUST_IMAGE_RE = re.compile(
    r"^\s*ARG\s+RUST_IMAGE\s*=\s*(?:[^\s/]+/)*rust:(\d+\.\d+(?:\.\d+)?)(?:-[^\s]+)?\s*$",
    re.MULTILINE,
)
UNQUALIFIED_HOSTED_NEVER_CONTACTS_RE = re.compile(
    r"(?:"
    r"(?:`?ord\s+hosted`?|hosted\s+(?:commands?|subcommands?))[^.!?\n]{0,140}\bnever\s+contacts?\s+(?:a\s+)?(?:remote\s+)?(?:server|host)\b"
    r"|\bthese\s+(?:sub)?commands\b[^.!?\n]{0,120}\bnever\s+contacts?\s+(?:a\s+)?(?:remote\s+)?(?:server|host)\b"
    r"|\blocal-only\s+(?:offline\s+pins/policies|enrollment\s+pins)[^.!?\n]{0,80}\bno\s+remote\s+server\b"
    r")",
    re.IGNORECASE,
)
HOSTED_CLIENT_QUALIFIER_RE = re.compile(
    r"(?:\bhosted-client\b|\bin\s+default\s+(?:`?ord`?\s+)?builds?\b|\bdefault\s+(?:`?ord`?\s+)?builds?\b|\bby\s+default\b)",
    re.IGNORECASE,
)
INVALID_REHEARSE_GITHUB_SYNTAX_RE = re.compile(r"\bord\s+rehearse\s+--github\b")
HTML_TAG_RE = re.compile(r"<[^>]+>")
DEMO_DEMAND_TEST_RE = re.compile(r"\bdemand-test\b", re.IGNORECASE)
DEMO_PRODUCTION_EVIDENCE_RE = re.compile(r"\bproduction\s+evidence\b", re.IGNORECASE)
DEMO_MILESTONE_LABEL_RE = re.compile(r"\bM[1-9]\b")
FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*([A-Za-z0-9_-]*)\s*$")
SHELL_FENCE_LANGS = frozenset({"", "sh", "bash", "shell", "zsh"})
ORD_HOSTED_ENROLL_RE = re.compile(r"\bord\s+hosted\s+enroll\b")
CLIENT_CREDENTIALS_FLAG_RE = re.compile(r"(?:^|\s)--client-credentials(?:\s+|=)\S+")
APPLIANCE_TLS_CA_PEM_RE = re.compile(r"\btls/ca\.pem\b")
CURL_CMD_RE = re.compile(r"\bcurl\b")
BARE_LOOPBACK_ADMIN_URL_RE = re.compile(r"https://127\.0\.0\.1:8448(?:/|\b)")
HELM_UPGRADE_RE = re.compile(r"\bhelm\s+upgrade\b")
HELM_REUSE_VALUES_RE = re.compile(r"(?:^|\s)--reuse-values(?:\s|$)")
HELM_VALUES_FILE_RE = re.compile(r"(?:^|\s)(?:-f|--values)(?:\s+|=)\S+")
HELM_SET_POSTGRES_RE = re.compile(
    r"--set(?:-(?:string|file|json))?(?:\s+|=)[\"']?postgres\.[A-Za-z0-9_.-]+="
)
HELM_SET_LICENSE_RE = re.compile(
    r"--set(?:-(?:string|file|json))?(?:\s+|=)[\"']?license\.[A-Za-z0-9_.-]+="
)


def check_hosted_markdown_block(
    rel_path: str, block: list[tuple[int, str]], joined: str
) -> list[str]:
    """Reject unqualified `ord hosted` never-contacts-a-server claims in a markdown block."""
    if UNQUALIFIED_HOSTED_NEVER_CONTACTS_RE.search(joined) and not HOSTED_CLIENT_QUALIFIER_RE.search(joined):
        lineno = next(
            (ln for ln, line in block if UNQUALIFIED_HOSTED_NEVER_CONTACTS_RE.search(line)),
            block[0][0],
        )
        return [
            f"{rel_path}:{lineno}: unqualified `ord hosted` never-contacts-a-server claim; distinguish default offline builds from opt-in `--features hosted-client`"
        ]
    return []


def check_appliance_dockerfile_rust_pin(repo_root: Path) -> list[str]:
    """Verify deploy/appliance/Dockerfile RUST_IMAGE matches rust-toolchain.toml."""
    toolchain_path = repo_root / RUST_TOOLCHAIN_REL_PATH
    dockerfile_path = repo_root / APPLIANCE_DOCKERFILE_REL_PATH
    if not toolchain_path.is_file() or not dockerfile_path.is_file():
        return []
    toolchain_text = toolchain_path.read_text(encoding="utf-8")
    dockerfile_text = dockerfile_path.read_text(encoding="utf-8")
    tc_match = RUST_TOOLCHAIN_CHANNEL_RE.search(toolchain_text)
    if not tc_match:
        return [f'{RUST_TOOLCHAIN_REL_PATH.as_posix()}:1: missing pinned `channel = "..."`']
    expected = tc_match.group(1)
    df_match = DOCKERFILE_RUST_IMAGE_RE.search(dockerfile_text)
    if not df_match:
        return [
            f"{APPLIANCE_DOCKERFILE_REL_PATH.as_posix()}:1: missing `ARG RUST_IMAGE=rust:<version>-...` matching {expected}"
        ]
    actual = df_match.group(1)
    if actual != expected:
        lineno = dockerfile_text[: df_match.start()].count("\n") + 1
        return [
            f"{APPLIANCE_DOCKERFILE_REL_PATH.as_posix()}:{lineno}: RUST_IMAGE pins Rust {actual}, expected {expected} from {RUST_TOOLCHAIN_REL_PATH.as_posix()}"
        ]
    return []


def check_appliance_preview_disclaimer(repo_root: Path) -> list[str]:
    """Verify appliance READMEs include an explicit early-preview disclaimer."""
    violations: list[str] = []
    for rel_path in APPLIANCE_PREVIEW_README_REL_PATHS:
        readme_path = repo_root / rel_path
        if not readme_path.is_file():
            continue
        text = readme_path.read_text(encoding="utf-8")
        if not EARLY_PREVIEW_DISCLAIMER_RE.search(text):
            violations.append(
                f"{rel_path.as_posix()}:1: missing explicit early-preview disclaimer"
            )
    return violations


def _iter_shell_commands(markdown_text: str) -> list[tuple[int, str]]:
    """Extract logical shell commands (joining backslash continuations) from fenced code blocks."""
    commands: list[tuple[int, str]] = []
    fence_marker: str | None = None
    in_shell_fence = False
    cmd_start_line: int | None = None
    cmd_parts: list[str] = []

    def flush() -> None:
        nonlocal cmd_start_line, cmd_parts
        if cmd_start_line is not None and cmd_parts:
            commands.append((cmd_start_line, " ".join(cmd_parts)))
        cmd_start_line = None
        cmd_parts = []

    for lineno, raw_line in enumerate(markdown_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if fence_marker is None:
            match = FENCE_OPEN_RE.match(raw_line)
            if match:
                fence_marker = match.group(1)
                in_shell_fence = match.group(2).lower() in SHELL_FENCE_LANGS
            continue

        if stripped.startswith(fence_marker) and set(stripped) == {fence_marker[0]}:
            flush()
            fence_marker = None
            in_shell_fence = False
            continue

        if not in_shell_fence:
            continue

        if not stripped or stripped.startswith("#"):
            flush()
            continue

        if cmd_start_line is None:
            cmd_start_line = lineno

        if stripped.endswith("\\"):
            part = stripped[:-1].rstrip()
            if part:
                cmd_parts.append(part)
        else:
            cmd_parts.append(stripped)
            flush()

    flush()
    return commands


def check_appliance_enroll_credentials(repo_root: Path) -> list[str]:
    """Verify deploy/appliance/README.md passes --client-credentials in ord hosted enroll snippets."""
    readme_path = repo_root / APPLIANCE_README_REL_PATH
    if not readme_path.is_file():
        return []
    text = readme_path.read_text(encoding="utf-8")
    violations: list[str] = []
    for lineno, cmd in _iter_shell_commands(text):
        if ORD_HOSTED_ENROLL_RE.search(cmd) and not CLIENT_CREDENTIALS_FLAG_RE.search(cmd):
            violations.append(
                f"{APPLIANCE_README_REL_PATH.as_posix()}:{lineno}: "
                "`ord hosted enroll` snippet omits `--client-credentials`; "
                "pass `--client-credentials ./client-credentials.conf` so subsequent "
                "`ord hosted` sync commands have mTLS credentials"
            )
    return violations


def check_appliance_curl_tls_commands(repo_root: Path) -> list[str]:
    """Verify deploy/appliance/README.md avoids nonexistent tls/ca.pem and bare loopback curl TLS."""
    readme_path = repo_root / APPLIANCE_README_REL_PATH
    if not readme_path.is_file():
        return []
    text = readme_path.read_text(encoding="utf-8")
    violations: list[str] = []
    for lineno, cmd in _iter_shell_commands(text):
        if APPLIANCE_TLS_CA_PEM_RE.search(cmd):
            violations.append(
                f"{APPLIANCE_README_REL_PATH.as_posix()}:{lineno}: "
                "shell snippet references nonexistent `tls/ca.pem`; "
                "bootstrap writes `tls/ca.der` (convert DER to a temporary PEM file for `curl --cacert`)"
            )
        if CURL_CMD_RE.search(cmd) and BARE_LOOPBACK_ADMIN_URL_RE.search(cmd):
            violations.append(
                f"{APPLIANCE_README_REL_PATH.as_posix()}:{lineno}: "
                "`curl` snippet targets bare `https://127.0.0.1:8448`, which fails TLS SAN verification; "
                "use `https://appliance.ordinality.local:8448` with `--resolve appliance.ordinality.local:8448:127.0.0.1`"
            )
    return violations


def check_helm_upgrade_commands(repo_root: Path) -> list[str]:
    """Verify every helm upgrade snippet in the Helm README sets required upgrade/install flags."""
    readme_path = repo_root / HELM_APPLIANCE_README_REL_PATH
    if not readme_path.is_file():
        return []
    text = readme_path.read_text(encoding="utf-8")
    violations: list[str] = []
    for lineno, cmd in _iter_shell_commands(text):
        if not HELM_UPGRADE_RE.search(cmd):
            continue
        has_reuse = bool(HELM_REUSE_VALUES_RE.search(cmd))
        has_values_file = bool(HELM_VALUES_FILE_RE.search(cmd))
        has_explicit_guards = bool(
            HELM_SET_POSTGRES_RE.search(cmd) and HELM_SET_LICENSE_RE.search(cmd)
        )
        if not (has_reuse or has_values_file or has_explicit_guards):
            violations.append(
                f"{HELM_APPLIANCE_README_REL_PATH.as_posix()}:{lineno}: "
                "`helm upgrade` snippet must set `--reuse-values`, `-f`/`--values`, "
                "or both `postgres.*` and `license.*` overrides to satisfy fail-closed chart guards"
            )
    return violations


def check_appliance_readme_path(repo_root: Path, rel_path: Path) -> list[str]:
    """Run disclaimer and command honesty checks for a single appliance README path."""
    readme_path = repo_root / rel_path
    if not readme_path.is_file():
        return []
    violations: list[str] = []
    text = readme_path.read_text(encoding="utf-8")
    if not EARLY_PREVIEW_DISCLAIMER_RE.search(text):
        violations.append(f"{rel_path.as_posix()}:1: missing explicit early-preview disclaimer")
    if rel_path == APPLIANCE_README_REL_PATH:
        violations.extend(check_appliance_enroll_credentials(repo_root) + check_appliance_curl_tls_commands(repo_root))
        violations.extend(_appliance_cli.check_appliance_license_install_and_loopback(repo_root, _iter_shell_commands))
        violations.extend(_appliance_flags.check_appliance_cli_flags(repo_root, _iter_shell_commands, skip_subcommands=frozenset({"license-install"})))
    elif rel_path == HELM_APPLIANCE_README_REL_PATH:
        violations.extend(check_helm_upgrade_commands(repo_root))
    return violations


def scan_cli_help_and_prototype_sources(repo_root: Path) -> list[str]:
    """Scan CLI help sources and prototype HTML for stale hosted/rehearse network claims."""
    violations: list[str] = []
    for rel in CLI_HELP_SOURCE_FILES:
        abs_path = repo_root / rel
        if not abs_path.is_file():
            continue
        text = abs_path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if INVALID_REHEARSE_GITHUB_SYNTAX_RE.search(line):
                violations.append(
                    f"{rel.as_posix()}:{lineno}: invalid `ord rehearse --github` syntax; `--github` belongs on `ord rehearse` subcommands"
                )
            if (
                UNQUALIFIED_HOSTED_NEVER_CONTACTS_RE.search(line)
                and not HOSTED_CLIENT_QUALIFIER_RE.search(line)
            ):
                violations.append(
                    f"{rel.as_posix()}:{lineno}: unqualified `ord hosted` never-contacts-a-server claim; distinguish default offline builds from opt-in `--features hosted-client`"
                )
    proto_path = repo_root / PROTOTYPE_INDEX_REL_PATH
    if proto_path.is_file():
        text = proto_path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            plain = HTML_TAG_RE.sub("", line)
            if (
                UNQUALIFIED_HOSTED_NEVER_CONTACTS_RE.search(plain)
                and not HOSTED_CLIENT_QUALIFIER_RE.search(plain)
            ):
                violations.append(
                    f"{PROTOTYPE_INDEX_REL_PATH.as_posix()}:{lineno}: unqualified `ord hosted` never-contacts-a-server claim; distinguish default offline builds from opt-in `--features hosted-client`"
                )
    return violations


def scan_demo_output_text(source_label: str, text: str) -> list[str]:
    """Reject internal demand-test, production-evidence, or milestone labels in demo stdout/help."""
    violations: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if DEMO_DEMAND_TEST_RE.search(line):
            violations.append(
                f"{source_label}:{lineno}: internal `demand-test` label in preview demo output"
            )
        if DEMO_PRODUCTION_EVIDENCE_RE.search(line):
            violations.append(
                f"{source_label}:{lineno}: misleading `production evidence` label in preview demo output"
            )
        match = DEMO_MILESTONE_LABEL_RE.search(line)
        if match:
            violations.append(
                f"{source_label}:{lineno}: internal milestone label `{match.group(0)}` in preview demo output"
            )
    return violations


def _demo_sample_inputs(production_evidence: bool) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    mode = "implementation" if production_evidence else "self-test"
    summary: dict[str, object] = {
        "mode": mode,
        "production_evidence": production_evidence,
        "initial_state": {
            "repository_id": "0" * 64,
            "authoritative_revision": "1" * 64,
            "authoritative_tree": "2" * 64,
            "policy_digest": "sha384:" + "3" * 96,
        },
        "proof_digest": "sha384:" + "4" * 96,
        "capsule_digest": "sha384:" + "5" * 96,
        "negative_code": "ERR_ACW_SCOPE",
        "offline_identical": True,
        "offline_isolation": "unshare",
        "elapsed_seconds": 1.25,
        "time_budget_seconds": 300,
        "steps": [
            {"step": 1, "name": "fresh repository and disposable key store", "status": "passed"}
        ],
    }
    positive: dict[str, object] = {
        "warrant_path": ".ord/proofs/warrants/demo.acw",
        "proof_path": ".ord/proofs/demo.ocp",
    }
    negative: dict[str, object] = {
        "code": "ERR_ACW_SCOPE",
        "path": "demo/out-of-scope.txt",
    }
    return summary, positive, negative


def _render_demo_outputs_from_module(mod: object) -> list[tuple[str, str]]:
    outputs: list[tuple[str, str]] = []
    for label, production_evidence in (("implementation", True), ("self-test", False)):
        summary, positive, negative = _demo_sample_inputs(production_evidence)
        outputs.append(
            (
                f"{DEMO_CONTRACT_REL_PATH.as_posix()} ({label} transcript)",
                mod.render_demand_transcript(summary, positive, negative),  # type: ignore[attr-defined]
            )
        )
        outputs.append(
            (
                f"{DEMO_CONTRACT_REL_PATH.as_posix()} ({label} fallback)",
                mod.render_human(summary),  # type: ignore[attr-defined]
            )
        )
    outputs.append(
        (
            f"{DEMO_CONTRACT_REL_PATH.as_posix()} (--help)",
            mod.build_parser().format_help(),  # type: ignore[attr-defined]
        )
    )
    return outputs


def _render_demo_outputs_via_subprocess(repo_root: Path) -> list[tuple[str, str]]:
    script = (
        "import json, sys\n"
        "from docs.m5 import demo_contract as mod\n"
        "payload = json.loads(sys.stdin.read())\n"
        "outputs = []\n"
        "for label, summary, positive, negative in payload:\n"
        "    outputs.append((f'docs/m5/demo_contract.py ({label} transcript)', mod.render_demand_transcript(summary, positive, negative)))\n"
        "    outputs.append((f'docs/m5/demo_contract.py ({label} fallback)', mod.render_human(summary)))\n"
        "outputs.append(('docs/m5/demo_contract.py (--help)', mod.build_parser().format_help()))\n"
        "print(json.dumps(outputs))\n"
    )
    payload = [
        ("implementation", *_demo_sample_inputs(True)),
        ("self-test", *_demo_sample_inputs(False)),
    ]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root)
    proc = subprocess.run(
        [sys.executable, "-c", script],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        cwd=str(repo_root),
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"subprocess exited {proc.returncode}")
    return [(str(label), str(text)) for label, text in json.loads(proc.stdout)]


def scan_demo_contract_stdout(repo_root: Path) -> list[str]:
    """Inspect rendered five-minute demo stdout and CLI help text for preview honesty."""
    demo_path = repo_root / DEMO_CONTRACT_REL_PATH
    if not demo_path.is_file():
        return []
    outputs: list[tuple[str, str]]
    try:
        if repo_root.resolve() == REPO_ROOT:
            try:
                from docs.m5 import demo_contract as mod
                outputs = _render_demo_outputs_from_module(mod)
            except ModuleNotFoundError:
                outputs = _render_demo_outputs_via_subprocess(repo_root)
        else:
            outputs = _render_demo_outputs_via_subprocess(repo_root)
    except Exception as exc:
        return [f"{DEMO_CONTRACT_REL_PATH.as_posix()}:1: failed to render demo stdout for honesty scan: {exc}"]

    violations: list[str] = []
    for source_label, text in outputs:
        violations.extend(scan_demo_output_text(source_label, text))
    return violations


def scan_appliance_and_hosted(repo_root: Path, *, include_entry_points: bool = True) -> list[str]:
    """Run all repository-level appliance, onboarding, and hosted CLI/prototype honesty checks."""
    return [
        *check_appliance_dockerfile_rust_pin(repo_root),
        *check_appliance_preview_disclaimer(repo_root),
        *check_appliance_enroll_credentials(repo_root), *check_appliance_curl_tls_commands(repo_root),
        *_appliance_cli.check_appliance_license_install_and_loopback(repo_root, _iter_shell_commands),
        *_appliance_flags.check_appliance_cli_flags(repo_root, _iter_shell_commands, skip_subcommands=frozenset({"license-install"})), *_appliance_flags.check_appliance_help_flag_parity(repo_root),
        *check_helm_upgrade_commands(repo_root), *scan_cli_help_and_prototype_sources(repo_root),
        *scan_demo_contract_stdout(repo_root),
        *(_onboarding.check_ord_mcp_entry_points(repo_root) if include_entry_points else ()),
    ]


def make_appliance_honesty_test_case(scan_repository):
    """Build a unittest.TestCase covering appliance pin, preview, and CLI help honesty."""

    class ApplianceAndHostedHonestyTests(
        _onboarding.make_onboarding_honesty_test_case(scan_repository),
        _appliance_cli.make_appliance_cli_honesty_test_case(scan_repository, _iter_shell_commands),
    ):
        def test_enforces_appliance_dockerfile_rust_pin_parity(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "deploy/appliance").mkdir(parents=True)
                (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8")
                (root / "deploy/appliance/Dockerfile").write_text("ARG RUST_IMAGE=rust:1.86-bookworm\n", encoding="utf-8")
                violations = check_appliance_dockerfile_rust_pin(root)
                self.assertEqual(len(violations), 1)
                self.assertIn("deploy/appliance/Dockerfile:1:", violations[0])
                self.assertIn("1.86", violations[0])
                self.assertIn("1.100.1", violations[0])
                (root / "deploy/appliance/Dockerfile").write_text("ARG RUST_IMAGE=rust:1.100.1-bookworm\n", encoding="utf-8")
                self.assertEqual(check_appliance_dockerfile_rust_pin(root), [])
                (root / "deploy/appliance/Dockerfile").write_text(
                    "ARG RUST_IMAGE=docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d\n",
                    encoding="utf-8",
                )
                self.assertEqual(check_appliance_dockerfile_rust_pin(root), [])

        def test_requires_deploy_appliance_preview_disclaimer(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "deploy/appliance").mkdir(parents=True)
                (root / "deploy/appliance/README.md").write_text("# Appliance\nRuns PostgreSQL.\n", encoding="utf-8")
                violations = scan_repository(root)
                self.assertTrue(any(v.startswith("deploy/appliance/README.md:1:") and "early-preview" in v for v in violations), violations)
                (root / "deploy/appliance/README.md").write_text(
                    "# Appliance\n\n> **Early developer preview.** Not a production release.\n",
                    encoding="utf-8",
                )
                self.assertEqual(scan_repository(root), [])

        def test_requires_helm_appliance_preview_disclaimer(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "deploy/helm/ordinality-appliance").mkdir(parents=True)
                (root / "deploy/helm/ordinality-appliance/README.md").write_text(
                    "# Helm Chart\nDeploys appliance.\n", encoding="utf-8"
                )
                violations = scan_repository(root)
                self.assertTrue(
                    any(
                        v.startswith("deploy/helm/ordinality-appliance/README.md:1:")
                        and "early-preview" in v
                        for v in violations
                    ),
                    violations,
                )
                (root / "deploy/helm/ordinality-appliance/README.md").write_text(
                    "# Helm Chart\n\n> **Early developer preview.** Not a production release.\n",
                    encoding="utf-8",
                )
                self.assertEqual(scan_repository(root), [])

        def test_rejects_unqualified_hosted_offline_claims_and_invalid_rehearse_syntax(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel in (
                    "docs/guides",
                    "docs/prototypes",
                    "crates/pqvcs-cli/src/cli",
                    "crates/pqvcs-cli-hosted/src",
                ):
                    (root / rel).mkdir(parents=True)
                (root / "docs/guides/proofs-and-hosted.md").write_text(
                    "`ord hosted` commands operate strictly locally and never contact a server or remote host.\n",
                    encoding="utf-8",
                )
                (root / "docs/prototypes/index.html").write_text(
                    '<div class="notice-bar"><code class="mono">ord hosted</code> never contacts a remote server.</div>\n',
                    encoding="utf-8",
                )
                (root / "crates/pqvcs-cli/src/cli.rs").write_text(
                    "/// contacting the network only for `ord rehearse --github`.\n",
                    encoding="utf-8",
                )
                (root / "crates/pqvcs-cli/src/cli/help.rs").write_text(
                    '  Run `ord hosted --help` (local-only offline pins/policies; no remote server)\n',
                    encoding="utf-8",
                )
                (root / "crates/pqvcs-cli-hosted/src/hosted.rs").write_text(
                    "/// These subcommands manage local pins and policy state and never contact a remote host.\n",
                    encoding="utf-8",
                )
                violations = scan_repository(root)
                for prefix in (
                    "docs/guides/proofs-and-hosted.md:1:",
                    "docs/prototypes/index.html:1:",
                    "crates/pqvcs-cli/src/cli.rs:1:",
                    "crates/pqvcs-cli/src/cli/help.rs:1:",
                    "crates/pqvcs-cli-hosted/src/hosted.rs:1:",
                ):
                    self.assertTrue(any(v.startswith(prefix) for v in violations), violations)

                # Properly qualified offline-by-default vs --features hosted-client copy passes.
                (root / "docs/guides/proofs-and-hosted.md").write_text(
                    "Default `ord` builds keep `ord hosted` strictly offline and never contact a server; `--features hosted-client` opts into TLS sync.\n",
                    encoding="utf-8",
                )
                (root / "docs/prototypes/index.html").write_text(
                    '<div class="notice-bar">Default <code class="mono">ord</code> builds keep <code class="mono">ord hosted</code> strictly offline; opt-in <code class="mono">--features hosted-client</code> enables TLS sync.</div>\n',
                    encoding="utf-8",
                )
                (root / "crates/pqvcs-cli/src/cli.rs").write_text(
                    "/// `ord rehearse` subcommands with `--github` or `--forge`.\n",
                    encoding="utf-8",
                )
                (root / "crates/pqvcs-cli/src/cli/help.rs").write_text(
                    '  Run `ord hosted --help` (offline enrollment pins/policies by default; opt-in `--features hosted-client` adds TLS sync)\n',
                    encoding="utf-8",
                )
                (root / "crates/pqvcs-cli-hosted/src/hosted.rs").write_text(
                    "/// Default builds stay strictly offline; `--features hosted-client` enables TLS sync.\n",
                    encoding="utf-8",
                )
                self.assertEqual(scan_repository(root), [])

        def test_requires_client_credentials_in_appliance_enroll_snippet(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "deploy/appliance").mkdir(parents=True)
                readme = root / "deploy/appliance/README.md"
                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "4. Enroll a repository:\n\n"
                    "   ```sh\n"
                    "   ord hosted enroll \\\n"
                    "     --from-bundle ./enrollment-bundle.txt \\\n"
                    "     --approve-digest <DIGEST>\n"
                    "   ```\n",
                    encoding="utf-8",
                )
                violations = check_appliance_enroll_credentials(root)
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("deploy/appliance/README.md:8:", violations[0])
                self.assertIn("--client-credentials", violations[0])

                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "4. Enroll a repository:\n\n"
                    "   ```sh\n"
                    "   ord hosted enroll \\\n"
                    "     --from-bundle ./enrollment-bundle.txt \\\n"
                    "     --client-credentials ./client-credentials.conf \\\n"
                    "     --approve-digest <DIGEST>\n"
                    "   ```\n",
                    encoding="utf-8",
                )
                self.assertEqual(check_appliance_enroll_credentials(root), [])
                self.assertEqual(scan_repository(root), [])

        def test_requires_safe_helm_upgrade_flags_in_helm_readme(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "deploy/helm/ordinality-appliance").mkdir(parents=True)
                readme = root / "deploy/helm/ordinality-appliance/README.md"
                readme.write_text(
                    "# Helm Chart\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    "helm upgrade --install ordinality deploy/helm/ordinality-appliance \\\n"
                    "  --namespace ordinality-system \\\n"
                    "  --set admin.existingTokenSecret=ordinality-admin-tokens\n"
                    "```\n",
                    encoding="utf-8",
                )
                violations = check_helm_upgrade_commands(root)
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("deploy/helm/ordinality-appliance/README.md:6:", violations[0])
                self.assertIn("--reuse-values", violations[0])

                # Only postgres.* without license.* must still fail.
                readme.write_text(
                    "# Helm Chart\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    "helm upgrade --install ordinality deploy/helm/ordinality-appliance \\\n"
                    "  --set postgres.password=secret\n"
                    "```\n",
                    encoding="utf-8",
                )
                self.assertEqual(len(check_helm_upgrade_commands(root)), 1)

                # Valid forms: --reuse-values, -f / --values, or both postgres.* and license.*.
                readme.write_text(
                    "# Helm Chart\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    "helm upgrade ordinality deploy/helm/ordinality-appliance \\\n"
                    "  --reuse-values \\\n"
                    "  --set admin.existingTokenSecret=ordinality-admin-tokens\n"
                    "\n"
                    "helm upgrade --install ordinality deploy/helm/ordinality-appliance \\\n"
                    "  -f values.yaml\n"
                    "\n"
                    "helm upgrade --install ordinality deploy/helm/ordinality-appliance \\\n"
                    "  --values=values.yaml\n"
                    "\n"
                    "helm upgrade --install ordinality deploy/helm/ordinality-appliance \\\n"
                    "  --set postgres.password=secret \\\n"
                    "  --set license.existingSecret=ordinality-license\n"
                    "```\n",
                    encoding="utf-8",
                )
                self.assertEqual(check_helm_upgrade_commands(root), [])
                self.assertEqual(scan_repository(root), [])

        def test_rejects_missing_sidecar_readme_or_release_archive_prefix_in_docs(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel in (".github/workflows", "docs", "sidecars/ord-mcp", "sidecars/ord-tui"):
                    (root / rel).mkdir(parents=True)
                for sc in ("ord-mcp", "ord-tui"):
                    (root / f"sidecars/{sc}/README.md").write_text(f"# {sc}\n", encoding="utf-8")
                wf_body = "".join(f'tar -czf "dist/{p}-${{TAG}}-${{TARGET}}.tar.gz" {p}\n' for p in ("ord", "pqvcs-sign", "ord-tui", "ord-mcp"))
                for wf in ("release.yml", "preview-release.yml"):
                    (root / ".github/workflows" / wf).write_text(wf_body, encoding="utf-8")
                (root / "README.md").write_text("Ships `ord-<tag>-<target>`, `pqvcs-sign-<tag>-<target>`, `ord-tui-<tag>-<target>`.\n- [TUI](sidecars/ord-tui/README.md)\n", encoding="utf-8")
                (root / "docs/README.md").write_text("- [TUI](../sidecars/ord-tui/README.md)\n", encoding="utf-8")
                (root / "docs/index.md").write_text("- [TUI](https://github.com/Ordinality-Labs/ordinality/blob/main/sidecars/ord-tui/README.md)\n", encoding="utf-8")
                violations = check_release_and_sidecar_doc_parity(root)
                self.assertTrue(any("ord-mcp-<tag>-<target>" in v for v in violations), violations)
                for doc in ("README.md", "docs/README.md", "docs/index.md"):
                    self.assertTrue(any("sidecars/ord-mcp/README.md" in v and doc in v for v in violations), violations)
                (root / "README.md").write_text("Ships `ord-<tag>-<target>`, `pqvcs-sign-<tag>-<target>`, `ord-tui-<tag>-<target>`, `ord-mcp-<tag>-<target>`.\n- [TUI](sidecars/ord-tui/README.md)\n- [MCP](sidecars/ord-mcp/README.md)\n", encoding="utf-8")
                (root / "docs/README.md").write_text("- [TUI](../sidecars/ord-tui/README.md)\n- [MCP](../sidecars/ord-mcp/README.md)\n", encoding="utf-8")
                (root / "docs/index.md").write_text("- [TUI](https://github.com/Ordinality-Labs/ordinality/blob/main/sidecars/ord-tui/README.md)\n- [MCP](https://github.com/Ordinality-Labs/ordinality/blob/main/sidecars/ord-mcp/README.md)\n", encoding="utf-8")
                self.assertEqual(check_release_and_sidecar_doc_parity(root), [])

        def test_rejects_broken_appliance_curl_tls_snippets(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "deploy/appliance").mkdir(parents=True)
                readme = root / "deploy/appliance/README.md"

                # Nonexistent tls/ca.pem and bare loopback curl must both fail.
                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    "curl -sS --cacert /var/lib/ordinality/tls/ca.pem \\\n"
                    "  https://127.0.0.1:8448/v1/admin/license-status\n"
                    "```\n",
                    encoding="utf-8",
                )
                violations = check_appliance_curl_tls_commands(root)
                self.assertEqual(len(violations), 2, violations)
                self.assertTrue(any("tls/ca.pem" in v for v in violations), violations)
                self.assertTrue(any("https://127.0.0.1:8448" in v for v in violations), violations)
                self.assertEqual(
                    check_appliance_readme_path(root, APPLIANCE_README_REL_PATH),
                    violations,
                )
                self.assertEqual(len(scan_repository(root)), 2)

                # Bare curl to https://127.0.0.1:8448 without tls/ca.pem still fails.
                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    'curl -sS --cacert "${CA_PEM}" https://127.0.0.1:8448/v1/admin/license-status\n'
                    "```\n",
                    encoding="utf-8",
                )
                violations = check_appliance_curl_tls_commands(root)
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("https://127.0.0.1:8448", violations[0])

                # DER-to-PEM --resolve curl and pqvcs-appliance --admin-endpoint snippets pass.
                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    'CA_PEM="$(mktemp)"\n'
                    'openssl x509 -inform DER -in /var/lib/ordinality/tls/ca.der -out "${CA_PEM}"\n'
                    'curl -sS --cacert "${CA_PEM}" \\\n'
                    "  --resolve appliance.ordinality.local:8448:127.0.0.1 \\\n"
                    '  -H "Authorization: Bearer ${OPERATOR_TOKEN}" \\\n'
                    "  https://appliance.ordinality.local:8448/v1/admin/license-status\n"
                    'rm -f "${CA_PEM}"\n'
                    "\n"
                    "pqvcs-appliance repo-add \\\n"
                    "  --admin-endpoint https://127.0.0.1:8448 \\\n"
                    "  --server-name appliance.ordinality.local \\\n"
                    "  --ca-cert ./ca.der\n"
                    "```\n",
                    encoding="utf-8",
                )
                self.assertEqual(check_appliance_curl_tls_commands(root), [])
                self.assertEqual(check_appliance_readme_path(root, APPLIANCE_README_REL_PATH), [])
                self.assertEqual(scan_repository(root), [])

    return ApplianceAndHostedHonestyTests


_WORKFLOW_ARCHIVE_PREFIX_RE = re.compile(
    r"(?<![a-z0-9-])([a-z][a-z0-9-]*)-(?:\$\{?TAG\}?|\$\(\$env:TAG\)|\$Tag)-"
    r"(?:\$\{?TARGET\}?|\$Target|(?:x86_64|aarch64)-[a-z0-9-]+|<target>)\.(?:tar\.gz|zip)"
)


def extract_workflow_archive_prefixes(workflow_text: str) -> set[str]:
    """Extract shipped cross-platform binary archive prefixes from a release workflow."""
    return {
        m.group(1)
        for line in workflow_text.splitlines()
        if not line.lstrip().startswith("#")
        for m in _WORKFLOW_ARCHIVE_PREFIX_RE.finditer(line)
        if not m.group(1).endswith("-offline")
    }


def check_release_and_sidecar_doc_parity(repo_root: Path) -> list[str]:
    """Verify shipped release archive prefixes and sidecars/*/README.md are documented."""
    violations: list[str] = []
    prefixes: set[str] = set()
    for wf_rel in (".github/workflows/release.yml", ".github/workflows/preview-release.yml"):
        wf_path = repo_root / wf_rel
        if wf_path.is_file():
            prefixes.update(extract_workflow_archive_prefixes(wf_path.read_text(encoding="utf-8")))
    readme_path = repo_root / "README.md"
    if prefixes and readme_path.is_file():
        readme_text = readme_path.read_text(encoding="utf-8")
        violations.extend(
            f"README.md must document shipped release archive `{p}-<tag>-<target>`"
            for p in sorted(prefixes)
            if f"{p}-<tag>-<target>" not in readme_text
        )
    sidecars_dir = repo_root / "sidecars"
    if sidecars_dir.is_dir():
        sidecar_rels = [p.relative_to(repo_root).as_posix() for p in sorted(sidecars_dir.glob("*/README.md"))]
        for doc_rel in ("README.md", "docs/README.md", "docs/index.md"):
            doc_path = repo_root / doc_rel
            if doc_path.is_file():
                doc_text = doc_path.read_text(encoding="utf-8")
                violations.extend(f"{doc_rel} must link sidecar README `{sc}`" for sc in sidecar_rels if sc not in doc_text)
    return violations


def main() -> int:
    violations = scan_appliance_and_hosted(REPO_ROOT)
    if violations:
        for violation in violations:
            print(violation, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

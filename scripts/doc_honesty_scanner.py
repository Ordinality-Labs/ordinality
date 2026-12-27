#!/usr/bin/env python3
"""Scanner rules and helpers for Ordinality documentation and CLI help honesty.

Used by `scripts/test_doc_honesty.py` to enforce honesty guarantees across
public markdown documentation, GitHub issue templates, and `pqvcs-sign` Rust
CLI `///` doc comments.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import html
import json
from html.parser import HTMLParser
import re
import sys
from pathlib import Path

try:
    from scripts import doc_honesty_appliance as _appliance
except ModuleNotFoundError:
    import doc_honesty_appliance as _appliance  # type: ignore[import-not-found,no-redef]

REPO = Path(__file__).resolve().parents[1]

PUBLIC_DOC_FILES = tuple(Path(p) for p in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "AGENTS.md", "CLAUDE.md", "SUPPORT.md"))
PUBLIC_HTML_FILES = (Path("docs/prototypes/TryIt.html"),)
PUBLIC_ENTRY_POINT_FILES = (Path("README.md"), Path("docs/README.md"))
PUBLIC_DOC_DIRS = tuple(
    Path(p)
    for p in (
        "docs/format-spec", "docs/onramp", "docs/guides", "docs/reference", "docs/prototypes",
        "docs/m2", "docs/m3", "docs/m4", "docs/m5", "docs/m6", "docs/m7",
        "docs/m8", "docs/m9", "actions", "deploy", "examples", "infra", "sidecars",
    )
)
RUST_CLI_DOC_DIRS = (Path("crates/pqvcs-sign/src"),)
ISSUE_TEMPLATE_DIR = Path(".github/ISSUE_TEMPLATE")
BUG_REPORT_TEMPLATE_REL_PATH = ISSUE_TEMPLATE_DIR / "bug_report.yml"
LOCK_MODE_RE = re.compile(r"\bLockMode::\w+")
MERGE_CONFLICT_MARKER_RE = re.compile(r"^(?:<{7}\s|\|{7}\s|={7}\s*$|>{7}\s)")
DEMAND_TEST_KIT_RE = re.compile(r"demand-test-kit\.md", re.IGNORECASE)
INTERNAL_MILESTONE_LABEL_RE = re.compile(r"\bM[1-9]\b")
INTERNAL_PLANNING_NOTE_RE = re.compile(
    r"\bName\s+pending\s+decision\s+D\d+\b|docs/m9/(?:corpus_tool\.py|schemas/)",
    re.IGNORECASE,
)
SPEC_PATH_CHECK_FILES = (Path("README.md"),)
SPEC_PATH_CHECK_DIRS = tuple(Path(p) for p in (
    "docs/format-spec", "docs/guides", "docs/reference", "docs/m2", "docs/m3", "docs/m4",
    "docs/m5", "docs/m6", "docs/m7", "docs/m8", "docs/m9", "deploy", "actions", "examples",
))
BACKTICK_CRATE_PATH_RE = re.compile(r"`(crates/[^`\s]+)`")
MARKDOWN_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FORBIDDEN_SPEC_REF_RE = re.compile(r"(?:\.kiro/|docs/decisions-log\.md)")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
BRACE_GROUP_RE = re.compile(r"\{([^{}]+)\}")

# Published NIST algorithm standards allowed as factual algorithm citations.
# Intentionally excludes FIPS 140 / 140-2 / 140-3 (cryptographic module
# validation standards).
ALLOWED_FIPS_ALGORITHM_STD_RE = re.compile(r"\bFIPS\s+(?:180-4|186-5|197|198-1|202|203|204|205)\b", re.IGNORECASE)
CNSA_RE = re.compile(r"\bCNSA\s*2\.0\b", re.IGNORECASE)
FIPS_RE = re.compile(r"\bFIPS\b", re.IGNORECASE)

# Explicit non-compliance phrasing for CNSA 2.0.
CNSA_NEGATION_RE = re.compile(
    r"(?:\bneither\b[^.\n]{0,160}\b(?:represented|treated|claimed)\s+as\s+CNSA\s*2\.0\b"
    r"|\bnot\s+(?:represented|treated|claimed)\s+as\s+CNSA\s*2\.0\b"
    r"|\bno\s+(?:FIPS(?:\s+validation)?(?:,\s*|\s+or\s+))?CNSA\s*2\.0\s+compliance(?:\s+claim)?\b"
    r"|\bdo\s+not\s+claim\b[^.\n]{0,120}\bCNSA\s*2\.0\b)",
    re.IGNORECASE,
)

# Explicit non-compliance phrasing for FIPS-validated builds.
FIPS_NEGATION_RE = re.compile(
    r"(?:\bno\s+FIPS(?:-validated)?\s+build\b"
    r"|\bdoes\s+not\s+ship\s+(?:a\s+)?FIPS(?:-validated)?\s+build\b"
    r"|\bships\s+no\s+FIPS(?:-validated)?\s+build\b"
    r"|\bnot\s+(?:a\s+)?FIPS(?:-validated)?\s+build\b"
    r"|\bwithout\s+(?:a\s+)?FIPS(?:-validated)?\s+build\b"
    r"|\bno\s+FIPS(?:\s+or\s+CNSA\s*2\.0)?\s+(?:validation|compliance(?:\s+claim)?)\b"
    r"|\bdo\s+not\s+claim\b[^.\n]{0,120}\bFIPS\b)",
    re.IGNORECASE,
)

# Unqualified platform support claims (notarized packages or blanket macOS
# support claims). Intel macOS (`x86_64-apple-darwin`) is checked dynamically
# against targets parsed from the release workflows.
UNQUALIFIED_PLATFORM_RE = re.compile(
    r"(?:\bnotarized\s+packages?\b|\b(?:full|official|universal)\s+macOS\s+support\b"
    r"|\bmacOS\s+is\s+(?:fully\s+)?supported\b|\bsupports?\s+(?:all\s+macOS|Linux,\s*macOS,?\s*and\s*Windows)\b)",
    re.IGNORECASE,
)
UNQUALIFIED_INTEL_MACOS_RE = re.compile(
    r"(?:\bIntel\s+macOS\b|\bx86_64-apple-darwin\b|\bsupports?\s+Intel\s+macOS\b)", re.IGNORECASE
)
INTEL_MACOS_UNSUPPORTED_RE = re.compile(
    r"(?:\bIntel\s+macOS\b[^.!?;|\n]{0,80}\b(?:is\s+)?not\s+(?:a\s+)?supported\b"
    r"|\bIntel\s+macOS\b[^.!?;|\n]{0,80}\bunsupported\b"
    r"|\bx86_64-apple-darwin\b[^.!?;|\n]{0,80}\b(?:is\s+)?not\s+(?:a\s+)?supported\b)",
    re.IGNORECASE,
)

# Distribution and hosted walkthrough claims, rejected unless negated or backed
# by verified publication state in packaging/release-publication-state.json.
UNQUALIFIED_PREBUILT_DIST_RE = re.compile(r"\bprebuilt\s+(?:binaries|release\s+binaries)\b", re.IGNORECASE)
UNQUALIFIED_HOMEBREW_DIST_RE = re.compile(r"(?:\bHomebrew\s+(?:formulae?|tap|package)\b|\bbrew\s+(?:tap|install)\b)", re.IGNORECASE)

UNQUALIFIED_GHCR_DIST_RE = re.compile(
    r"(?:\bghcr\.io/ordinality-labs/ordinality\b|\bGHCR\s+evaluation\s+container\b)",
    re.IGNORECASE,
)

UNQUALIFIED_HOSTED_WALKTHROUGH_RE = re.compile(
    r"(?:\bordinality-labs\.github\.io/ordinality\b|\bLaunch\s+hosted\s+walkthrough\b)",
    re.IGNORECASE,
)

# Inverse staleness claims when verified release publication metadata records published channels.
STALE_SOURCE_ONLY_RE = re.compile(
    r"(?:\bsource-only\b|\bSOURCE\s+PREVIEW\b|\bno\s+(?:published\s+)?(?:release|prebuilt)\s+binaries\b"
    r"|\bprebuilt\s+(?:release\s+)?binaries\s+are\s+not\s+(?:yet\s+)?(?:published|available|provided|offered|shipped)\b)",
    re.IGNORECASE,
)
STALE_NO_HOMEBREW_RE = re.compile(
    r"(?:\bno\s+Homebrew\s+(?:formulae?|tap|package)s?\b"
    r"|\bHomebrew\s+(?:formulae?|tap|package)s?\s+(?:is|are)\s+not\s+(?:yet\s+)?(?:published|provided|offered|shipped)\b)",
    re.IGNORECASE,
)
PLATFORM_NEGATION_RE = re.compile(
    r"(?:\bare\s+not\s+(?:yet\s+)?(?:published|supported|offered|provided|shipped)\b"
    r"|\bis\s+not\s+(?:yet\s+)?(?:a\s+)?(?:published|supported|offered|provided|shipped)\b"
    r"|\bnot\s+(?:yet\s+)?(?:published|supported|offered|provided|shipped)\b"
    r"|\bno\s+(?:prebuilt\s+binaries|notarized\s+packages?|Homebrew|Intel\s+macOS)\b"
    r"|\bunsupported\b|\bdo\s+not\s+claim\b)",
    re.IGNORECASE,
)

# Unshipped capability claims (hardware-backed keys / HSMs / PKCS#11,
# unqualified cloud KMS, unqualified cross-platform OS keychain, third-party
# security certifications, unshipped `forge --port` server, or shipped daemon /
# multi-user landing service).
UNSHIPPED_HW_KEY_RE = re.compile(r"\b(?:HSMs?|YubiKeys?|PKCS#?11|hardware-backed\s+keys?)\b", re.IGNORECASE)
HW_KEY_QUALIFICATION_RE = re.compile(
    r"(?:\bexternal\b[^.\n]{0,60}\b(?:helper|bridge)\b|\bexternal-helper\b"
    r"|\bPQVCS_PKCS11_HELPER\b|\bno\s+native\b[^.\n]{0,60}\b(?:PKCS#?11|HSM)\b)",
    re.IGNORECASE,
)
UNQUALIFIED_CLOUD_KMS_RE = re.compile(
    r"(?:\bcloud\s+KMS\b|\b(?:awskms|gcpkms|azurekms)://|\bHTTPS\s+KMS\b)", re.IGNORECASE
)
CLOUD_KMS_QUALIFICATION_RE = re.compile(
    r"(?:\bPQVCS_KMS_(?:HELPER|ENDPOINT)\b|\bcustom\s+HTTPS\b[^.\n]{0,60}\b(?:bridge|proxy)\b"
    r"|\bexternal\b[^.\n]{0,40}\b(?:helper|bridge|cloud\s+KMS)\b|\bexternal(?:-helper)?/HTTPS-proxy\b"
    r"|\bHTTPS[- ]proxy\b|\bno\s+native\s+cloud\s+(?:KMS\s+)?SDKs?\b"
    r"|\brather\s+than\s+native\b[^.\n]{0,60}\bSDKs?\b|\bnot\s+a\s+native\s+cloud\s+SDK\b)",
    re.IGNORECASE,
)
UNQUALIFIED_KEYCHAIN_RE = re.compile(r"(?:\bOS\s+keychain\b|\boperating-system\s+keychain\b)", re.IGNORECASE)
KEYCHAIN_QUALIFICATION_RE = re.compile(
    r"(?:\bmacOS\s+and\s+Linux\s+only\b|\bmacOS/Linux\s+only\b|\bUnix-only\b"
    r"|\bno\s+native\s+Windows\b[^.\n]{0,40}\bkeychain\b|\bunsupported\s+on\s+Windows\b"
    r"|\bexternal\s+helper\s+on\s+Windows\b|\bWindows\s+Credential\s+Manager\b)",
    re.IGNORECASE,
)
UNSHIPPED_CERT_RE = re.compile(r"\b(?:SOC\s*2|ISO\s*27001|FedRAMP|Common\s+Criteria)\b", re.IGNORECASE)
UNSHIPPED_FORGE_SERVER_RE = re.compile(r"\bforge\s+--port\b", re.IGNORECASE)
UNSHIPPED_SERVICE_CLAIM_RE = re.compile(
    r"(?:\b(?:ships|includes|provides|runs)\s+(?:a\s+)?(?:background\s+daemon|multi-user\s+landing\s+service|production\s+hosted\s+service)\b"
    r"|\bproduction\s+(?:hosted\s+service|multi-user\s+landing\s+service)\b)",
    re.IGNORECASE,
)
CAPABILITY_NEGATION_RE = re.compile(
    r"(?:\bnot\s+(?:hardware-backed|a\s+production\s+(?:hosted\s+)?service|supported|shipped|offered|certified)\b"
    r"|\bno\s+(?:HSMs?|YubiKeys?|PKCS#?11|hardware-backed|background\s+daemon|multi-user\s+landing\s+service|server|SOC\s*2|ISO\s*27001|FedRAMP|Common\s+Criteria)\b"
    r"|\bno\b(?:(?!\.\s)[^\n]){0,120}\bhardware-backed\s+keys?(?:\s+support)?\b(?:(?!\.\s)[^\n]){0,80}\b(?:is|are)\s+(?:claimed|offered|supported|shipped)\b"
    r"|\bwithout\s+(?:HSMs?|hardware-backed|a\s+background\s+daemon)\b|\bdo\s+not\s+claim\b"
    r"|\bdoes\s+not\s+(?:ship|include|provide|support|offer|transmit)\b"
    r"|\bnon-goal\b|\bout\s+of\s+scope\b|\bdeferred\b|\boutside\s+M\d+\b)",
    re.IGNORECASE,
)
NON_GOAL_HEADING_RE = re.compile(r"\b(?:non-goals?|out\s+of\s+scope|deferrals?)\b", re.IGNORECASE)

BLOCK_START_RE = re.compile(r"^\s*(?:[-*+]\s+|\d+\.\s+|#|\|)")

CHECK_WORKFLOW_REL_PATH = Path(".github/workflows/check.yml")
RELEASE_PUBLICATION_STATE_REL_PATH = Path("packaging/release-publication-state.json")
RELEASE_WORKFLOW_REL_PATH = Path(".github/workflows/release.yml")
PREVIEW_RELEASE_WORKFLOW_REL_PATH = Path(".github/workflows/preview-release.yml")


def load_verified_publication_channels(repo_root: Path) -> dict[str, bool]:
    """Return verified publication flags from packaging/release-publication-state.json."""
    default = {"prebuilt_binaries": False, "homebrew": False, "ghcr": False, "hosted_walkthrough": False}
    state_path = repo_root / RELEASE_PUBLICATION_STATE_REL_PATH
    if not state_path.is_file():
        return default
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    channels = data.get("channels") if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or data.get("schema") != "ordinality.release-publication-state.v1"
        or not isinstance(data.get("verified_at"), str)
        or not data["verified_at"].strip()
        or not isinstance(channels, dict)
    ):
        return default

    def _ch(name: str) -> dict:
        val = channels.get(name)
        return val if isinstance(val, dict) else {}

    pb, hb, gc, hw = _ch("prebuilt_binaries"), _ch("homebrew"), _ch("ghcr"), _ch("hosted_walkthrough")
    return {
        "prebuilt_binaries": pb.get("published") is True and isinstance(pb.get("tag"), str) and pb["tag"].startswith("v") and isinstance(pb.get("release_url"), str) and pb["release_url"].startswith("https://github.com/"),
        "homebrew": hb.get("published") is True and isinstance(hb.get("formula_url"), str) and hb["formula_url"].startswith("https://"),
        "ghcr": gc.get("published") is True and isinstance(gc.get("digest"), str) and gc["digest"].startswith("sha256:"),
        "hosted_walkthrough": hw.get("published") is True and isinstance(hw.get("url"), str) and hw["url"].startswith("https://"),
    }

RUST_TARGET_TRIPLE_RE = re.compile(
    r"\b(?:x86_64|aarch64)-(?:unknown-linux-gnu|apple-darwin|pc-windows-msvc)\b"
)
WORKFLOW_TARGET_CONTEXT_RE = re.compile(
    r"(?:target:\s*|rustup\s+target\s+add\s+|--target\s+|(?:\{tool\}|ord|pqvcs-sign|ordinality)-(?:\$\{?TAG\}?|\{tag\})-)"
    r"((?:x86_64|aarch64)-(?:unknown-linux-gnu|apple-darwin|pc-windows-msvc))\b"
)

MACOS_MENTION_RE = re.compile(
    r"\b(?:macOS|macos-\d+|apple\s+silicon|aarch64-apple-darwin|x86_64-apple-darwin)\b",
    re.IGNORECASE,
)

# Claims that CI / GitHub Actions validates, tests, builds, or runs on a platform.
CI_VALIDATION_RE = re.compile(
    r"(?:"
    r"\bCI\b[^.!?;|\n]{0,120}\b(?:validat\w*|test\w*|build\w*|run\w*|check\w*|support\w*)\b"
    r"|\b(?:validat\w*|test\w*|build\w*|built|run\w*|check\w*|verified|supported)\b[^.!?;|\n]{0,40}\b(?:in|on|by)\s+CI\b"
    r"|\bCI-(?:validated|tested|backed|verified)\b"
    r"|\bGitHub\s+Actions\b[^.!?;|\n]{0,120}\b(?:validat\w*|test\w*|build\w*|run\w*|check\w*)\b"
    r")",
    re.IGNORECASE,
)

# Explicit statements that macOS is unsupported / not CI-validated / manual-dispatch only.
# Narrow "Intel macOS" disclaimers intentionally do not excuse general macOS CI claims.
MACOS_CI_NEGATION_RE = re.compile(
    r"(?:"
    r"(?<!\bIntel\s)\bmacOS\b[^.!?;|\n]{0,80}\b(?:is\s+)?not\s+(?:a\s+)?(?:supported|validated|tested|CI-validated|CI-tested)\b"
    r"|(?<!\bIntel\s)\bmacOS\b[^.!?;|\n]{0,80}\bunsupported\b"
    r"|\b(?:not|neither)\b[^.!?;|\n]{0,60}\b(?:supported|validated|tested)(?:\s+or\s+(?:validated|tested))?\s+(?:in|on)\s+CI\b"
    r"|\b(?:runs?\s+)?only\s+on\s+(?:manual\s+dispatch|`?workflow_dispatch`?)\b"
    r")",
    re.IGNORECASE,
)

BLANKET_MACOS_UNSUPPORTED_RE = re.compile(
    r"(?:"
    r"(?<!\bIntel\s)\bmacOS\b(?:(?!\bIntel\b)[^.!?;,|\n]){0,60}\b(?:is\s+)?not\s+(?:a\s+)?(?:supported|validated|tested|CI-validated|CI-tested)\b"
    r"|(?<!\bIntel\s)\bmacOS\b(?:(?!\bIntel\b)[^.!?;,|\n]){0,60}\bunsupported\b"
    r"|\bprebuilt\s+macOS\s+binaries\s+are\s+not\s+(?:published|supported|provided|offered)\b"
    r")",
    re.IGNORECASE,
)
APPLE_SILICON_MACOS_RE = re.compile(
    r"\bmacOS\s*\(Apple\s+Silicon\)|\bApple\s+Silicon\s+macOS\b",
    re.IGNORECASE,
)

CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+")

WORKFLOW_DISPATCH_EQ_RE = re.compile(
    r"\bgithub\.event_name\s*==\s*['\"]workflow_dispatch['\"]"
)

# Combined keyword prefilter covering all rules 1-5 in scan_markdown_text.
# Lowercase substring matching runs in C without regex backtracking, allowing
# blocks without any honesty keyword to skip the 15+ rule regexes safely.
HONESTY_PREFILTER_KEYWORDS = (
    "cnsa", "fips", "notarized", "macos", "silicon", "apple-darwin", "prebuilt",
    "homebrew", "brew", "ghcr", "github.io", "source-only", "preview", "binaries",
    "--port", "hsm", "yubikey", "pkcs", "hardware-backed", "kms", "keychain", "soc",
    "27001", "fedramp", "criteria", "daemon", "landing", "hosted", "never", "local-only",
)

RUST_DOC_COMMENT_RE = re.compile(r"^\s*///(?:\s?(.*))?$")


def _strip_yaml_inline_comment(value: str) -> str:
    """Strip a trailing YAML comment outside single or double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(value):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].rstrip()
    return value.rstrip()


def extract_workflow_job_if(workflow_text: str, job_name: str) -> str | None:
    """Return the job-level `if:` expression for `jobs.<job_name>` in a workflow."""
    in_jobs = False
    in_target_job = False
    job_indent: int | None = None
    prop_indent: int | None = None
    job_header_re = re.compile(rf"^(\s+){re.escape(job_name)}:\s*(?:#.*)?$")
    if_key_re = re.compile(r"^(\s+)if:\s*(.*)$")

    lines = workflow_text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        indent = len(line) - len(line.lstrip(" "))
        if not in_jobs:
            if indent == 0 and re.match(r"^jobs:\s*(?:#.*)?$", stripped):
                in_jobs = True
            i += 1
            continue

        if indent == 0:
            break

        if not in_target_job:
            match = job_header_re.match(line)
            if match:
                job_indent = len(match.group(1))
                in_target_job = True
            i += 1
            continue

        assert job_indent is not None
        if indent <= job_indent:
            break

        if prop_indent is None:
            prop_indent = indent
        if indent != prop_indent:
            i += 1
            continue

        if re.match(r"^steps:\s*(?:#.*)?$", stripped):
            # Do not inspect step-level `if:` conditions.
            break

        if_match = if_key_re.match(line)
        if if_match:
            raw_value = _strip_yaml_inline_comment(if_match.group(2)).strip()
            if raw_value in ("|", ">", "|-", ">-", "|+", ">+"):
                block_lines: list[str] = []
                block_indent = len(if_match.group(1))
                i += 1
                while i < len(lines):
                    sub = lines[i]
                    sub_stripped = sub.strip()
                    if not sub_stripped:
                        i += 1
                        continue
                    sub_indent = len(sub) - len(sub.lstrip(" "))
                    if sub_indent <= block_indent:
                        break
                    block_lines.append(sub_stripped)
                    i += 1
                raw_value = " ".join(block_lines)
            if (
                len(raw_value) >= 2
                and raw_value[0] == raw_value[-1]
                and raw_value[0] in ("'", '"')
            ):
                raw_value = raw_value[1:-1].strip()
            if raw_value.startswith("${{") and raw_value.endswith("}}"):
                raw_value = raw_value[3:-2].strip()
            return raw_value
        i += 1

    return None


def is_macos_ci_manual_only(workflow_text: str) -> bool:
    """Return True if the `macos` job in check.yml is gated exclusively to `workflow_dispatch`."""
    cond = extract_workflow_job_if(workflow_text, "macos")
    if not cond:
        return False
    branches = [branch.strip() for branch in cond.split("||") if branch.strip()]
    return bool(branches) and all(
        WORKFLOW_DISPATCH_EQ_RE.search(branch) for branch in branches
    )


def repo_macos_ci_is_manual_only(repo_root: Path) -> bool:
    """Inspect repo_root/.github/workflows/check.yml for manual-only macOS CI."""
    workflow_path = repo_root / CHECK_WORKFLOW_REL_PATH
    if not workflow_path.is_file():
        return False
    return is_macos_ci_manual_only(workflow_path.read_text(encoding="utf-8"))


def extract_workflow_targets(workflow_text: str) -> set[str]:
    """Extract shipped Rust target triples from a release workflow YAML file."""
    targets: set[str] = set()
    for line in workflow_text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        for match in WORKFLOW_TARGET_CONTEXT_RE.finditer(line):
            targets.add(match.group(1))
    return targets


def repo_release_targets(repo_root: Path) -> set[str]:
    """Return the union of Rust target triples built by release and preview workflows."""
    targets: set[str] = set()
    for rel in (RELEASE_WORKFLOW_REL_PATH, PREVIEW_RELEASE_WORKFLOW_REL_PATH):
        wf_path = repo_root / rel
        if wf_path.is_file():
            targets.update(extract_workflow_targets(wf_path.read_text(encoding="utf-8")))
    return targets


class _HtmlTextExtractor(HTMLParser):
    """Extract visible text and inline quickstart script strings with 1-based line numbers."""

    def __init__(self, total_lines: int) -> None:
        super().__init__(convert_charrefs=True)
        self._lines: list[list[str]] = [[] for _ in range(max(total_lines, 1))]
        self._in_style = False
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower == "style": self._in_style = True
        elif lower == "script": self._in_script = True

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower == "style": self._in_style = False
        elif lower == "script": self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_style or not data.strip():
            return
        start_line = max(self.getpos()[0], 1)
        for offset, raw_line in enumerate(data.splitlines()):
            text = re.sub(r"<[^>]+>", " ", html.unescape(raw_line)) if self._in_script else raw_line
            if text.strip():
                self._lines[min(start_line + offset - 1, len(self._lines) - 1)].append(text.strip())

    def render_lines(self) -> str:
        return "\n".join(" ".join(parts) for parts in self._lines)


def extract_html_text_lines(html_text: str) -> str:
    """Convert an HTML document into line-aligned plain text for honesty scanning."""
    parser = _HtmlTextExtractor(len(html_text.splitlines()))
    parser.feed(html_text)
    parser.close()
    return parser.render_lines()


def iter_public_markdown_files(repo_root: Path) -> list[Path]:
    """Return sorted public markdown paths relative to repo_root."""
    files = [rel for rel in PUBLIC_DOC_FILES if (repo_root / rel).is_file()]
    for rel_dir in PUBLIC_DOC_DIRS:
        if (repo_root / rel_dir).is_dir():
            files.extend(p.relative_to(repo_root) for p in sorted((repo_root / rel_dir).rglob("*.md")))
    return files


def iter_issue_template_files(repo_root: Path) -> list[Path]:
    """Return sorted GitHub issue template paths relative to repo_root."""
    abs_dir = repo_root / ISSUE_TEMPLATE_DIR
    if not abs_dir.is_dir():
        return []
    return [p.relative_to(repo_root) for p in sorted(abs_dir.iterdir()) if p.is_file() and p.suffix.lower() in (".yml", ".yaml", ".md")]


def iter_rust_cli_files(repo_root: Path) -> list[Path]:
    """Return sorted Rust CLI source paths relative to repo_root."""
    return [p.relative_to(repo_root) for d in RUST_CLI_DOC_DIRS if (repo_root / d).is_dir() for p in sorted((repo_root / d).rglob("*.rs"))]


def iter_logical_blocks(text: str) -> list[list[tuple[int, str]]]:
    """Group markdown lines into logical blocks while preserving 1-based line numbers."""
    blocks: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []

    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            if current:
                blocks.append(current)
                current = []
            continue

        stripped = line.lstrip()
        if stripped.startswith("|"):
            # Each markdown table row is evaluated independently.
            if current:
                blocks.append(current)
                current = []
            blocks.append([(lineno, line)])
            continue

        if BLOCK_START_RE.match(line):
            if current:
                blocks.append(current)
            current = [(lineno, line)]
        else:
            current.append((lineno, line))

    if current:
        blocks.append(current)
    return blocks


def iter_rust_doc_comment_blocks(text: str) -> list[list[tuple[int, str]]]:
    """Group contiguous `///` Rust doc comment paragraphs with 1-based line numbers."""
    blocks: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []

    for lineno, line in enumerate(text.splitlines(), start=1):
        match = RUST_DOC_COMMENT_RE.match(line)
        if not match:
            if current:
                blocks.append(current)
                current = []
            continue
        body = (match.group(1) or "").strip()
        if not body:
            if current:
                blocks.append(current)
                current = []
            continue
        current.append((lineno, body))

    if current:
        blocks.append(current)
    return blocks


def _first_matching_line(
    block: list[tuple[int, str]], pattern: re.Pattern[str]
) -> int:
    for lineno, line in block:
        if pattern.search(line):
            return lineno
    return block[0][0]


def _scan_signer_backend_claims(
    rel_path: str, block: list[tuple[int, str]], joined: str, *, in_non_goal_section: bool = False,
) -> list[str]:
    """Check a logical block for unqualified HSM/PKCS#11, cloud KMS, or OS keychain claims."""
    if in_non_goal_section or CAPABILITY_NEGATION_RE.search(joined):
        return []
    rules = (
        (UNSHIPPED_HW_KEY_RE, HW_KEY_QUALIFICATION_RE, "unqualified hardware-backed key, HSM, or PKCS#11 capability claim"),
        (UNQUALIFIED_CLOUD_KMS_RE, CLOUD_KMS_QUALIFICATION_RE, "unqualified cloud KMS claim without disclosing external helper or custom HTTPS proxy bridge"),
        (UNQUALIFIED_KEYCHAIN_RE, KEYCHAIN_QUALIFICATION_RE, "unqualified cross-platform OS keychain claim without disclosing macOS/Linux-only or Windows limitation"),
    )
    return [
        f"{rel_path}:{_first_matching_line(block, pat)}: {msg}"
        for pat, qual, msg in rules
        if pat.search(joined) and not qual.search(joined)
    ]


def scan_rust_cli_doc_comments(rel_path: str, text: str) -> list[str]:
    """Scan `///` CLI doc comments in a Rust file for unqualified signer backend claims."""
    violations: list[str] = []
    for block in iter_rust_doc_comment_blocks(text):
        joined = " ".join(line for _, line in block)
        violations.extend(
            _scan_signer_backend_claims(rel_path, block, joined, in_non_goal_section=False)
        )
    return violations


def _is_public_entry_or_guide(rel_path: str) -> bool:
    return rel_path in ("README.md", "docs/README.md") or rel_path.startswith("docs/guides/")


def _is_public_user_guide_or_onramp(rel_path: str) -> bool:
    return (
        rel_path in ("README.md", "docs/m2/README.md", "docs/m3/README.md")
        or rel_path.startswith(("docs/guides/", "docs/onramp/"))
    )


def scan_hygiene_lines(rel_path: str, text: str) -> list[str]:
    """Scan a markdown document for internal engineering leaks and merge markers."""
    violations: list[str] = []
    check_entry_or_guide = _is_public_entry_or_guide(rel_path)
    check_user_guide = _is_public_user_guide_or_onramp(rel_path)

    for lineno, line in enumerate(text.splitlines(), start=1):
        if (check_user_guide or check_entry_or_guide) and LOCK_MODE_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: exposes internal Rust identifier `LockMode::`; use plain-English lock descriptions")
        if MERGE_CONFLICT_MARKER_RE.match(line):
            violations.append(f"{rel_path}:{lineno}: stray merge conflict marker")
        if check_entry_or_guide and DEMAND_TEST_KIT_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: public entry point or guide links to internal `demand-test-kit.md`; link to `docs/guides/five-minute-demo.md` instead")
        if check_user_guide and INTERNAL_MILESTONE_LABEL_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: internal milestone label (`M1`–`M9`) in public user guide or on-ramp doc")
        if check_user_guide and INTERNAL_PLANNING_NOTE_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: internal planning note or internal `docs/m9/` tooling/schema reference in public user guide")

    return violations


def scan_markdown_text(
    rel_path: str,
    text: str,
    *,
    macos_ci_manual_only: bool = False,
    release_distribution_present: bool = False,
    homebrew_formula_present: bool = False,
    ghcr_published: bool = False,
    hosted_walkthrough_published: bool = False,
    release_targets: set[str] | frozenset[str] = frozenset(),
    _use_prefilter: bool = True,
) -> list[str]:
    """Scan a single markdown document and return human-readable violations."""
    violations: list[str] = []
    current_heading = ""
    in_non_goal_section = False
    platform_patterns = [UNQUALIFIED_PLATFORM_RE]
    if "x86_64-apple-darwin" not in release_targets:
        platform_patterns.append(UNQUALIFIED_INTEL_MACOS_RE)
    if not release_distribution_present:
        platform_patterns.append(UNQUALIFIED_PREBUILT_DIST_RE)
    if not homebrew_formula_present:
        platform_patterns.append(UNQUALIFIED_HOMEBREW_DIST_RE)
    if not ghcr_published:
        platform_patterns.append(UNQUALIFIED_GHCR_DIST_RE)
    if not hosted_walkthrough_published:
        platform_patterns.append(UNQUALIFIED_HOSTED_WALKTHROUGH_RE)

    for block in iter_logical_blocks(text):
        joined = " ".join(line.strip() for _, line in block)
        first_line = block[0][1].lstrip()

        if first_line.startswith("#"):
            current_heading = joined
            in_non_goal_section = bool(NON_GOAL_HEADING_RE.search(current_heading))

        if _use_prefilter:
            lower_joined = joined.lower()
            if not any(kw in lower_joined for kw in HONESTY_PREFILTER_KEYWORDS):
                continue

        # 1. Check CNSA 2.0 mentions.
        if CNSA_RE.search(joined):
            lineno = _first_matching_line(block, CNSA_RE)
            if first_line.startswith("|") or first_line.startswith("#"):
                violations.append(f"{rel_path}:{lineno}: unqualified CNSA 2.0 label in table or heading")
            elif not CNSA_NEGATION_RE.search(joined):
                violations.append(f"{rel_path}:{lineno}: unqualified CNSA 2.0 claim without explicit non-compliance disclaimer")
            else:
                has_default = bool(re.search(r"\bdefault\b", joined, re.IGNORECASE))
                has_strict = bool(re.search(r"\bstrict\b", joined, re.IGNORECASE))
                has_both_profiles = bool(re.search(r"\b(?:neither|no)\s+profile\b", joined, re.IGNORECASE))
                if has_default and not has_strict and not has_both_profiles:
                    violations.append(f"{rel_path}:{lineno}: narrow CNSA 2.0 disclaimer mentions default profile without covering the strict profile")

        # 2. Check FIPS mentions outside factual NIST algorithm standards.
        stripped_standards = ALLOWED_FIPS_ALGORITHM_STD_RE.sub("", joined)
        if FIPS_RE.search(stripped_standards):
            lineno = block[0][0]
            for cand_lineno, cand_line in block:
                if FIPS_RE.search(ALLOWED_FIPS_ALGORITHM_STD_RE.sub("", cand_line)):
                    lineno = cand_lineno
                    break
            if not FIPS_NEGATION_RE.search(joined):
                violations.append(f"{rel_path}:{lineno}: unqualified FIPS build/module reference without stating that no FIPS-validated build is shipped")

        # 3. Check bidirectional platform support and verified release distribution claims.
        if not PLATFORM_NEGATION_RE.search(joined):
            for pat in platform_patterns:
                if pat.search(joined):
                    lineno = _first_matching_line(block, pat)
                    violations.append(f"{rel_path}:{lineno}: unqualified platform support or distribution claim without explicit disclaimer")
                    break

        # 3b. Inverse distribution checks: reject stale source-only, no-Homebrew, or Intel-unsupported claims.
        if release_distribution_present and not in_non_goal_section and STALE_SOURCE_ONLY_RE.search(joined):
            lineno = _first_matching_line(block, STALE_SOURCE_ONLY_RE)
            violations.append(f"{rel_path}:{lineno}: stale source-only or no-release-binaries claim while packaging/release-publication-state.json records published release binaries")
        if homebrew_formula_present and not in_non_goal_section and STALE_NO_HOMEBREW_RE.search(joined):
            lineno = _first_matching_line(block, STALE_NO_HOMEBREW_RE)
            violations.append(f"{rel_path}:{lineno}: stale no-Homebrew claim while packaging/release-publication-state.json records a published Homebrew formula")
        if (
            "x86_64-apple-darwin" in release_targets
            and not rel_path.startswith("sidecars/")
            and not in_non_goal_section
            and INTEL_MACOS_UNSUPPORTED_RE.search(joined)
        ):
            lineno = _first_matching_line(block, INTEL_MACOS_UNSUPPORTED_RE)
            violations.append(f"{rel_path}:{lineno}: stale Intel macOS unsupported claim while release workflows ship x86_64-apple-darwin")

        # 4. Check unshipped capability and signer backend claims.
        if UNSHIPPED_FORGE_SERVER_RE.search(joined):
            lineno = _first_matching_line(block, UNSHIPPED_FORGE_SERVER_RE)
            violations.append(f"{rel_path}:{lineno}: unshipped `forge --port` server command reference")

        violations.extend(_scan_signer_backend_claims(rel_path, block, joined, in_non_goal_section=in_non_goal_section))

        if UNSHIPPED_CERT_RE.search(joined) and not CAPABILITY_NEGATION_RE.search(joined):
            lineno = _first_matching_line(block, UNSHIPPED_CERT_RE)
            violations.append(f"{rel_path}:{lineno}: unqualified third-party compliance certification claim")

        if UNSHIPPED_SERVICE_CLAIM_RE.search(joined) and not CAPABILITY_NEGATION_RE.search(joined) and not in_non_goal_section:
            lineno = _first_matching_line(block, UNSHIPPED_SERVICE_CLAIM_RE)
            violations.append(f"{rel_path}:{lineno}: unqualified claim of a shipped daemon or production multi-user service")

        violations.extend(_appliance.check_hosted_markdown_block(rel_path, block, joined))

        # 5. Check bidirectional macOS CI / platform honesty.
        if macos_ci_manual_only and MACOS_MENTION_RE.search(joined):
            for clause in CLAUSE_SPLIT_RE.split(joined):
                if MACOS_MENTION_RE.search(clause) and CI_VALIDATION_RE.search(clause) and not MACOS_CI_NEGATION_RE.search(clause):
                    lineno = _first_matching_line(block, MACOS_MENTION_RE)
                    violations.append(f"{rel_path}:{lineno}: claims CI validates or tests macOS while .github/workflows/check.yml gates the macos job to workflow_dispatch")
                    break
        elif not macos_ci_manual_only and not rel_path.startswith("sidecars/") and BLANKET_MACOS_UNSUPPORTED_RE.search(joined):
            lineno = _first_matching_line(block, BLANKET_MACOS_UNSUPPORTED_RE)
            violations.append(f"{rel_path}:{lineno}: blanket unsupported macOS disclaimer while .github/workflows/check.yml runs macos CI continuously")

    # 6. Check internal engineering leaks, merge markers, and public entry-point links.
    violations.extend(scan_hygiene_lines(rel_path, text))

    return violations


def _load_repo_workflow_state(repo_root: Path) -> tuple[bool, dict[str, object]]:
    macos_ci_manual_only = repo_macos_ci_is_manual_only(repo_root)
    channels = load_verified_publication_channels(repo_root)
    return macos_ci_manual_only, {
        "macos_ci_manual_only": macos_ci_manual_only,
        "release_distribution_present": channels["prebuilt_binaries"],
        "homebrew_formula_present": channels["homebrew"],
        "ghcr_published": channels["ghcr"],
        "hosted_walkthrough_published": channels["hosted_walkthrough"],
        "release_targets": repo_release_targets(repo_root),
    }


def scan_repository(repo_root: Path) -> list[str]:
    """Scan public markdown files, HTML walkthroughs, issue templates, and Rust CLI doc comments under repo_root."""
    macos_ci_manual_only, scan_kwargs = _load_repo_workflow_state(repo_root)
    violations: list[str] = []
    scanned: set[Path] = set()
    for rel in (*iter_public_markdown_files(repo_root), *iter_issue_template_files(repo_root)):
        scanned.add(rel)
        content = (repo_root / rel).read_text(encoding="utf-8")
        violations.extend(scan_markdown_text(rel.as_posix(), content, **scan_kwargs))
        if not macos_ci_manual_only and rel == BUG_REPORT_TEMPLATE_REL_PATH and not APPLE_SILICON_MACOS_RE.search(content):
            violations.append(f"{rel.as_posix()}:1: omits Apple Silicon macOS option while .github/workflows/check.yml runs macos CI continuously")
    for rel in PUBLIC_HTML_FILES:
        abs_path = repo_root / rel
        if abs_path.is_file():
            scanned.add(rel)
            extracted = extract_html_text_lines(abs_path.read_text(encoding="utf-8"))
            violations.extend(scan_markdown_text(rel.as_posix(), extracted, **scan_kwargs))
    for rel in PUBLIC_ENTRY_POINT_FILES:
        if rel not in scanned and (repo_root / rel).is_file():
            violations.extend(scan_hygiene_lines(rel.as_posix(), (repo_root / rel).read_text(encoding="utf-8")))
    for rel in iter_rust_cli_files(repo_root):
        violations.extend(scan_rust_cli_doc_comments(rel.as_posix(), (repo_root / rel).read_text(encoding="utf-8")))
    violations.extend(_appliance.scan_appliance_and_hosted(repo_root))
    return violations


def iter_spec_markdown_files(repo_root: Path) -> list[Path]:
    """Return sorted root, guide, spec, deploy, and action markdown paths relative to repo_root."""
    files = [rel for rel in SPEC_PATH_CHECK_FILES if (repo_root / rel).is_file()]
    files.extend(
        path.relative_to(repo_root)
        for rel_dir in SPEC_PATH_CHECK_DIRS
        if (repo_root / rel_dir).is_dir()
        for path in sorted((repo_root / rel_dir).rglob("*.md"))
    )
    return files


def _is_placeholder_path(raw: str) -> bool:
    return "<" in raw or ">" in raw or "*" in raw


def _expand_brace_path(raw: str) -> list[str]:
    """Expand a single `{a,b}` brace group into candidate paths."""
    match = BRACE_GROUP_RE.search(raw)
    if not match:
        return [raw]
    prefix = raw[: match.start()]
    suffix = raw[match.end() :]
    parts = [item.strip() for item in match.group(1).split(",") if item.strip()]
    if not parts:
        return [raw]
    return [f"{prefix}{part}{suffix}" for part in parts]


def scan_spec_paths_in_text(repo_root: Path, rel_path: Path, text: str) -> list[str]:
    """Check backticked crate paths, relative links, and forbidden refs outside code fences."""
    violations: list[str] = []
    rel_posix = rel_path.as_posix()
    fence_char: str | None = None
    fence_len = 0

    for lineno, line in enumerate(text.splitlines(), start=1):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and not line[fence_match.end():].strip():
                fence_char, fence_len = None, 0
            continue
        if fence_char is not None:
            continue

        forbidden = FORBIDDEN_SPEC_REF_RE.search(line)
        if forbidden:
            violations.append(f"{rel_posix}:{lineno}: forbidden dead spec reference `{forbidden.group(0)}`")

        for match in BACKTICK_CRATE_PATH_RE.finditer(line):
            raw = match.group(1)
            if _is_placeholder_path(raw):
                continue
            target = raw.split("#", 1)[0].rstrip(".,;:")
            for candidate in _expand_brace_path(target):
                if not (repo_root / candidate).exists():
                    violations.append(f"{rel_posix}:{lineno}: unresolved crate path `{raw}`")
                    break

        for match in MARKDOWN_LINK_RE.finditer(line):
            raw = match.group(1)
            if raw.startswith(("http://", "https://", "mailto:", "#")) or _is_placeholder_path(raw):
                continue
            target = raw.split("#", 1)[0]
            if target and not (repo_root / rel_path.parent / target).resolve().exists():
                violations.append(f"{rel_posix}:{lineno}: unresolved relative markdown link `{raw}`")

    return violations


def scan_spec_paths(repo_root: Path) -> list[str]:
    """Scan root, guide, spec, deploy, and action markdown files for dead paths, links, and forbidden refs."""
    return [
        violation
        for rel in iter_spec_markdown_files(repo_root)
        for violation in scan_spec_paths_in_text(repo_root, rel, (repo_root / rel).read_text(encoding="utf-8"))
    ]


def _normalize_repo_rel_path(repo_root: Path, raw: str | Path) -> Path | None:
    text = str(raw).strip().replace("\\", "/")
    if not text:
        return None
    while text.startswith("./"):
        text = text[2:]
    p = Path(text)
    if p.is_absolute():
        try:
            p = p.resolve().relative_to(repo_root.resolve())
        except ValueError:
            return None
    return p


def _is_under_any(rel: Path, dirs: Sequence[Path]) -> bool:
    rel_parts = rel.parts
    return any(rel_parts[: len(d.parts)] == d.parts and len(rel_parts) > len(d.parts) for d in dirs)


def scan_paths(repo_root: Path, paths: Sequence[str | Path]) -> list[str]:
    """Scan only the specified repo-relative files for honesty, hygiene, and spec path integrity."""
    macos_ci_manual_only, scan_kwargs = _load_repo_workflow_state(repo_root)
    violations: list[str] = []
    seen: set[Path] = set()
    check_dockerfile_pin = False
    check_cli_help = False
    for raw in paths:
        rel = _normalize_repo_rel_path(repo_root, raw)
        if rel is None or rel in seen:
            continue
        seen.add(rel)
        abs_path = repo_root / rel
        if not abs_path.is_file():
            continue
        if rel in (_appliance.APPLIANCE_DOCKERFILE_REL_PATH, _appliance.RUST_TOOLCHAIN_REL_PATH):
            check_dockerfile_pin = True
        if rel == _appliance.APPLIANCE_README_REL_PATH:
            violations.extend(_appliance.check_appliance_preview_disclaimer(repo_root))
        if rel == _appliance.PROTOTYPE_INDEX_REL_PATH or rel in _appliance.CLI_HELP_SOURCE_FILES:
            check_cli_help = True
        if rel == _appliance.DEMO_CONTRACT_REL_PATH:
            violations.extend(_appliance.scan_demo_contract_stdout(repo_root))
        rel_posix = rel.as_posix()
        suffix = rel.suffix.lower()
        is_public_md = rel in PUBLIC_DOC_FILES or (suffix == ".md" and _is_under_any(rel, PUBLIC_DOC_DIRS))
        is_issue_tpl = rel.parent == ISSUE_TEMPLATE_DIR and suffix in (".yml", ".yaml", ".md")
        is_spec_md = rel in SPEC_PATH_CHECK_FILES or (suffix == ".md" and _is_under_any(rel, SPEC_PATH_CHECK_DIRS))
        is_rust_cli = suffix == ".rs" and _is_under_any(rel, RUST_CLI_DOC_DIRS)
        is_public_html = rel in PUBLIC_HTML_FILES
        is_entry_point = rel in PUBLIC_ENTRY_POINT_FILES
        if not (is_public_md or is_issue_tpl or is_spec_md or is_rust_cli or is_public_html or is_entry_point):
            continue
        content = abs_path.read_text(encoding="utf-8")
        scanned_honesty = False
        if is_public_md or is_issue_tpl:
            scanned_honesty = True
            violations.extend(scan_markdown_text(rel_posix, content, **scan_kwargs))
            if not macos_ci_manual_only and rel == BUG_REPORT_TEMPLATE_REL_PATH and not APPLE_SILICON_MACOS_RE.search(content):
                violations.append(f"{rel_posix}:1: omits Apple Silicon macOS option while .github/workflows/check.yml runs macos CI continuously")
        elif is_public_html:
            scanned_honesty = True
            violations.extend(scan_markdown_text(rel_posix, extract_html_text_lines(content), **scan_kwargs))
        if is_entry_point and not scanned_honesty:
            violations.extend(scan_hygiene_lines(rel_posix, content))
        if is_rust_cli:
            violations.extend(scan_rust_cli_doc_comments(rel_posix, content))
        if is_spec_md:
            violations.extend(scan_spec_paths_in_text(repo_root, rel, content))
    if check_dockerfile_pin:
        violations.extend(_appliance.check_appliance_dockerfile_rust_pin(repo_root))
    if check_cli_help:
        violations.extend(_appliance.scan_cli_help_and_prototype_sources(repo_root))
    return violations


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan Ordinality documentation for honesty, hygiene, and spec path integrity.")
    parser.add_argument("--repo-root", type=Path, default=REPO, help="Repository root directory.")
    parser.add_argument("--paths-stdin", action="store_true", help="Read newline-delimited repo-relative paths from stdin.")
    parser.add_argument("paths", nargs="*", help="Repo-relative paths to scan (omit to scan full repository).")
    args = parser.parse_args(argv)
    target_paths: list[str] = list(args.paths)
    if args.paths_stdin:
        target_paths.extend(line.strip() for line in sys.stdin.read().splitlines() if line.strip())
    if args.paths_stdin or target_paths:
        violations = scan_paths(args.repo_root, target_paths)
        scope_label = f"{len(target_paths)} changed path(s)"
    else:
        violations = scan_repository(args.repo_root) + scan_spec_paths(args.repo_root)
        scope_label = "full repository"
    if violations:
        print("Documentation honesty check FAILED:", file=sys.stderr)
        for violation in violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1
    print(f"Documentation honesty check OK ({scope_label}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

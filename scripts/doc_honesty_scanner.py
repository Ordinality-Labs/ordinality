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
from html.parser import HTMLParser
import re
import sys
from pathlib import Path

try:
    from scripts import doc_honesty_appliance as _appliance, doc_honesty_billing as _billing, doc_honesty_homebrew as _homebrew, doc_honesty_onboarding as _onboarding
    from scripts.doc_honesty_spec_paths import (
        ALLOWED_CONTACT_EMAIL_DOMAINS, CONTACT_EMAIL_RE, SPEC_PATH_CHECK_DIRS, SPEC_PATH_CHECK_FILES,
        iter_spec_markdown_files, scan_contact_email_domains, scan_spec_paths, scan_spec_paths_in_text,
    )
except ModuleNotFoundError:
    import doc_honesty_appliance as _appliance, doc_honesty_billing as _billing, doc_honesty_homebrew as _homebrew, doc_honesty_onboarding as _onboarding  # type: ignore[import-not-found,no-redef]
    from doc_honesty_spec_paths import (  # type: ignore[import-not-found,no-redef]
        ALLOWED_CONTACT_EMAIL_DOMAINS, CONTACT_EMAIL_RE, SPEC_PATH_CHECK_DIRS, SPEC_PATH_CHECK_FILES,
        iter_spec_markdown_files, scan_contact_email_domains, scan_spec_paths, scan_spec_paths_in_text,
    )

REPO = Path(__file__).resolve().parents[1]

PUBLIC_DOC_FILES = tuple(Path(p) for p in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "AGENTS.md", "CLAUDE.md", "SUPPORT.md", "LICENSE-COMMERCIAL"))
TOP_LEVEL_DOCS_DIR = Path("docs")
EXCLUDED_TOP_LEVEL_DOCS = frozenset({Path("docs/decisions-log.md"), Path("docs/github-storefront-and-branch-hygiene.md")})
PROTOTYPE_HTML_FILES = tuple(Path(p) for p in ("docs/prototypes/TryIt.html", "docs/prototypes/index.html", "docs/prototypes/Home.html", "docs/prototypes/HowItWorks.html"))
SITE_HTML_DIR = Path("site")
PUBLIC_HTML_FILES = (*PROTOTYPE_HTML_FILES, *sorted(p.relative_to(REPO) for p in (REPO / SITE_HTML_DIR).glob("*.html") if p.is_file()))
APPLIANCE_README_REL_PATH = Path("deploy/appliance/README.md")
PUBLIC_ENTRY_POINT_FILES = _onboarding.APPLIANCE_ENTRY_POINT_FILES
PUBLIC_DOC_DIRS = tuple(
    Path(p) for p in (
        "docs/agent-context", "docs/format-spec", "docs/onramp", "docs/guides", "docs/reference", "docs/prototypes",
        "docs/m2", "docs/m3", "docs/m4", "docs/m5", "docs/m6", "docs/m7",
        "docs/m8", "docs/m9", "actions", "deploy", "editors", "examples", "infra", "sidecars", "site",
    )
)
RUST_CLI_DOC_DIRS = (
    Path("crates/pqvcs-sign/src"), Path("crates/pqvcs-sign-cli-schema/src"),
    Path("crates/pqvcs-cli/src"),
    *sorted(p.relative_to(REPO) for p in (REPO / "crates").glob("pqvcs-cli-*/src") if p.is_dir()),
    Path("crates/pqvcs-hosted-service/src"),
    Path("sidecars/ord-tui/src"), Path("sidecars/ord-mcp/src"), Path("sidecars/sentry-telemetry/src"),
)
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

# Published NIST algorithm standards allowed as factual algorithm citations.
# Intentionally excludes FIPS 140 / 140-2 / 140-3 (cryptographic module
# validation standards).
ALLOWED_FIPS_ALGORITHM_STD_RE = re.compile(r"\bFIPS\s+(?:180-4|186-5|197|198-1|202|203|204|205)\b", re.IGNORECASE)
CNSA_RE = re.compile(r"\bCNSA\s*2\.0\b", re.IGNORECASE)
FIPS_RE = re.compile(r"\bFIPS\b", re.IGNORECASE)

# Explicit non-compliance phrasing for CNSA 2.0.
CNSA_NEGATION_RE = re.compile(
    r"(?:\bneither\b[^.\n]{0,160}\b(?:(?:represented|treated|claimed)\s+as\s+CNSA\s*2\.0|(?:is|are)\s+CNSA\s*2\.0\s+compliant)\b"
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

# Prebuilt release binary and Homebrew distribution claims, rejected unless
# negated or backed by the repository's release workflow / Homebrew template.
UNQUALIFIED_PREBUILT_DIST_RE = re.compile(r"\bprebuilt\s+binaries\b", re.IGNORECASE)
UNQUALIFIED_HOMEBREW_DIST_RE = re.compile(r"(?:\bHomebrew\s+(?:formulae?|tap|package)\b|\bbrew\s+install\b)", re.IGNORECASE)

# Inverse staleness claims when release distribution / Homebrew packaging exists.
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
NATIVE_PKCS11_CLAIM_RE = re.compile(r"(?:\bcryptoki\b|\bnative\s+`?pkcs#?11`?\b|\bPKCS#?11\s+module\s+loading\b)", re.IGNORECASE)
PKCS11_FEATURE_QUALIFICATION_RE = re.compile(
    r"(?:--features\s+(?:[a-z0-9_-]+,)*pkcs11\b|\b(?:opt-in\s+)?`?pkcs11`?\s+(?:Cargo\s+)?feature\b)", re.IGNORECASE,
)
HW_KEY_QUALIFICATION_RE = re.compile(
    r"(?:\bexternal\b[^.\n]{0,60}\b(?:helper|bridge)\b|\bPQVCS_PKCS11_HELPER\b"
    r"|--features\s+(?:[a-z0-9_-]+,)*pkcs11\b|\b(?:opt-in\s+)?`?pkcs11`?\s+(?:Cargo\s+)?feature\b)", re.IGNORECASE,
)
UNQUALIFIED_CLOUD_KMS_RE = re.compile(
    r"(?:\bcloud\s+KMS\b|\b(?:awskms|gcpkms|azurekms)://|\bHTTPS\s+KMS\b)", re.IGNORECASE,
)
CLOUD_KMS_QUALIFICATION_RE = re.compile(
    r"(?:\bhttps-transport\b|\bnative\s+HTTPS\b[^.\n]{0,60}\b(?:cloud\s+)?KMS\b"
    r"|\bPQVCS_KMS_(?:HELPER|ENDPOINT)\b|\bcustom\s+HTTPS\b[^.\n]{0,60}\b(?:bridge|proxy)\b"
    r"|\bexternal\b[^.\n]{0,40}\b(?:helper|bridge|cloud\s+KMS)\b|\bHTTPS[- ]proxy\b)",
    re.IGNORECASE,
)
UNQUALIFIED_KEYCHAIN_RE = re.compile(r"(?:\bOS\s+keychain\b|\boperating-system\s+keychain\b)", re.IGNORECASE)
KEYCHAIN_QUALIFICATION_RE = re.compile(
    r"(?:\bWindows\s+Credential\s+Manager\b|\bmacOS/Linux/Windows\b)",
    re.IGNORECASE,
)
# Inverse staleness claims for shipped native signer backends.
STALE_UNIX_ONLY_KEYCHAIN_RE = re.compile(
    r"(?:\bUnix-only\b[^.\n]{0,40}`?(?:(?:OS|operating-system)\s+|os-)?keychain`?"
    r"|`?(?:(?:OS|operating-system)\s+|os-)?keychain`?[^.\n]{0,80}\b(?:Unix-only|macOS(?:\s+and\s+|/)Linux\s+only|unsupported\s+on\s+Windows|external\s+helper\s+on\s+Windows)\b"
    r"|\bno\s+native\s+Windows\b[^.\n]{0,40}\b(?:OS\s+)?keychain\b)",
    re.IGNORECASE,
)
STALE_NO_NATIVE_PKCS11_RE = re.compile(
    r"(?:\bno\s+native\b[^.\n]{0,60}\b(?:PKCS#?11|HSM)\b"
    r"|\bdoes\s+not\s+ship\s+native\b[^.\n]{0,60}\b(?:PKCS#?11|HSM)\b"
    r"|\bexternal-helper\s+`?pkcs11`?)",
    re.IGNORECASE,
)
STALE_NO_NATIVE_CLOUD_KMS_RE = re.compile(
    r"(?:\bno\s+native\s+cloud\s+(?:KMS\s+)?SDKs?\b"
    r"|\brather\s+than\s+native\b[^.\n]{0,60}\b(?:cloud\s+)?SDKs?\b"
    r"|\bnot\s+a\s+native\s+cloud\s+SDK\b"
    r"|\bexternal(?:-helper)?/HTTPS-proxy\s+`?cloud-kms`?)",
    re.IGNORECASE,
)
UNSHIPPED_CERT_RE = re.compile(r"\b(?:SOC\s*2|ISO\s*27001|FedRAMP|Common\s+Criteria)\b", re.IGNORECASE)
UNSHIPPED_FORGE_SERVER_RE = re.compile(r"\bforge\s+--port\b", re.IGNORECASE)
UNSHIPPED_SERVICE_CLAIM_RE = re.compile(
    r"(?:\b(?:ships|includes|provides|runs)\s+(?:a\s+)?(?:background\s+daemon|multi-user\s+landing\s+service|production\s+hosted\s+service)\b"
    r"|\bproduction\s+(?:hosted\s+service|multi-user\s+landing\s+service)\b)",
    re.IGNORECASE,
)
# Blanket claims that `ord hosted` never contacts a remote server or host,
# without qualifying default/offline builds or opt-in `--features hosted-client`.
BLANKET_HOSTED_OFFLINE_RE = re.compile(
    r"`?ord\s+hosted`?[^.\n]{0,200}\bnever\s+contacts?\s+(?:a\s+)?(?:remote\s+)?(?:server|host)\b",
    re.IGNORECASE,
)

HOSTED_OFFLINE_QUALIFICATION_RE = re.compile(
    r"(?:"
    r"\bdefault\s+(?:offline\s+)?builds?\b"
    r"|\bin\s+default\s+builds?\b"
    r"|\bwithout\s+`?--features\s+hosted-client`?\b"
    r"|\bhosted-client\b"
    r"|\bopt-in\b"
    r")",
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
RELEASE_WORKFLOW_REL_PATH = Path(".github/workflows/release.yml")
PREVIEW_RELEASE_WORKFLOW_REL_PATH = Path(".github/workflows/preview-release.yml")
HOMEBREW_FORMULA_REL_PATH = Path("packaging/homebrew/ordinality.rb.tmpl")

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
    "homebrew", "brew", "source-only", "preview", "binaries", "--port", "hsm", "cryptoki",
    "yubikey", "pkcs", "hardware-backed", "kms", "keychain", "sdk", "soc", "27001",
    "fedramp", "criteria", "daemon", "landing", "hosted", "never", "local-only", "sandboxing", "appcontainer",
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
        if lower == "style":
            self._in_style = True
        elif lower == "script":
            self._in_script = True
        for attr_name, attr_val in attrs:
            if attr_name.lower() == "placeholder" and attr_val and attr_val.strip():
                self._lines[min(max(self.getpos()[0], 1) - 1, len(self._lines) - 1)].append(attr_val.strip())

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower == "style":
            self._in_style = False
        elif lower == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_style or not data.strip():
            return
        start_line = max(self.getpos()[0], 1)
        if self._in_script:
            for offset, raw_line in enumerate(data.splitlines()):
                cleaned = re.sub(r"<[^>]+>", " ", html.unescape(raw_line))
                idx = min(start_line + offset - 1, len(self._lines) - 1)
                if cleaned.strip():
                    self._lines[idx].append(cleaned.strip())
            return
        for offset, raw_line in enumerate(data.splitlines()):
            idx = min(start_line + offset - 1, len(self._lines) - 1)
            if raw_line.strip():
                self._lines[idx].append(raw_line.strip())

    def render_lines(self) -> str:
        return "\n".join(" ".join(parts) for parts in self._lines)


def extract_html_text_lines(html_text: str) -> str:
    """Convert an HTML document into line-aligned plain text for honesty scanning."""
    total_lines = len(html_text.splitlines())
    parser = _HtmlTextExtractor(total_lines)
    parser.feed(html_text)
    parser.close()
    return parser.render_lines()


def iter_public_markdown_files(repo_root: Path) -> list[Path]:
    """Return sorted public markdown paths relative to repo_root."""
    files = [rel for rel in PUBLIC_DOC_FILES if (repo_root / rel).is_file()]
    top_docs_dir = repo_root / TOP_LEVEL_DOCS_DIR
    if top_docs_dir.is_dir():
        files.extend(
            rel for p in sorted(top_docs_dir.glob("*.md"))
            if (rel := p.relative_to(repo_root)) not in EXCLUDED_TOP_LEVEL_DOCS
        )
    for rel_dir in PUBLIC_DOC_DIRS:
        abs_dir = repo_root / rel_dir
        if abs_dir.is_dir():
            files.extend(p.relative_to(repo_root) for p in sorted(abs_dir.rglob("*.md")))
    return files


def iter_issue_template_files(repo_root: Path) -> list[Path]:
    """Return sorted GitHub issue template paths relative to repo_root."""
    abs_dir = repo_root / ISSUE_TEMPLATE_DIR
    if not abs_dir.is_dir():
        return []
    return [p.relative_to(repo_root) for p in sorted(abs_dir.iterdir()) if p.is_file() and p.suffix.lower() in (".yml", ".yaml", ".md")]


def iter_public_html_files(repo_root: Path) -> list[Path]:
    """Return sorted prototype and top-level `site/*.html` paths relative to repo_root."""
    site_dir = repo_root / SITE_HTML_DIR
    return [rel for rel in PROTOTYPE_HTML_FILES if (repo_root / rel).is_file()] + ([p.relative_to(repo_root) for p in sorted(site_dir.glob("*.html")) if p.is_file()] if site_dir.is_dir() else [])

def iter_rust_cli_files(repo_root: Path) -> list[Path]:
    """Return sorted Rust CLI source paths relative to repo_root."""
    dirs = list(dict.fromkeys([*RUST_CLI_DOC_DIRS, *(p.relative_to(repo_root) for p in sorted((repo_root / "crates").glob("pqvcs-cli-*/src")) if p.is_dir())]))
    return [p.relative_to(repo_root) for d in dirs if (abs_d := repo_root / d).is_dir() for p in sorted(abs_d.rglob("*.rs"))]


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
    rel_path: str,
    block: list[tuple[int, str]],
    joined: str,
    *,
    in_non_goal_section: bool = False,
) -> list[str]:
    """Check a logical block for unqualified HSM/PKCS#11, cloud KMS, or OS keychain claims."""
    violations: list[str] = []
    has_negation = bool(CAPABILITY_NEGATION_RE.search(joined))

    if NATIVE_PKCS11_CLAIM_RE.search(joined):
        if not has_negation and not PKCS11_FEATURE_QUALIFICATION_RE.search(joined) and not in_non_goal_section:
            lineno = _first_matching_line(block, NATIVE_PKCS11_CLAIM_RE)
            violations.append(f"{rel_path}:{lineno}: unqualified native cryptoki PKCS#11 claim without disclosing `--features pkcs11` requirement")
    elif UNSHIPPED_HW_KEY_RE.search(joined):
        if not has_negation and not HW_KEY_QUALIFICATION_RE.search(joined) and not in_non_goal_section:
            lineno = _first_matching_line(block, UNSHIPPED_HW_KEY_RE)
            violations.append(f"{rel_path}:{lineno}: unqualified hardware-backed key, HSM, or PKCS#11 capability claim")

    if UNQUALIFIED_CLOUD_KMS_RE.search(joined):
        if not has_negation and not CLOUD_KMS_QUALIFICATION_RE.search(joined) and not in_non_goal_section:
            lineno = _first_matching_line(block, UNQUALIFIED_CLOUD_KMS_RE)
            violations.append(
                f"{rel_path}:{lineno}: unqualified cloud KMS claim without disclosing native HTTPS (--features https-transport), custom HTTPS proxy, or external helper details"
            )

    if UNQUALIFIED_KEYCHAIN_RE.search(joined):
        if not has_negation and not KEYCHAIN_QUALIFICATION_RE.search(joined) and not in_non_goal_section:
            lineno = _first_matching_line(block, UNQUALIFIED_KEYCHAIN_RE)
            violations.append(
                f"{rel_path}:{lineno}: unqualified cross-platform OS keychain claim without disclosing macOS/Linux/Windows Credential Manager support"
            )

    if not in_non_goal_section:
        if STALE_UNIX_ONLY_KEYCHAIN_RE.search(joined):
            lineno = _first_matching_line(block, STALE_UNIX_ONLY_KEYCHAIN_RE)
            violations.append(
                f"{rel_path}:{lineno}: stale Unix-only OS keychain claim while native Windows Credential Manager support is shipped"
            )
        if STALE_NO_NATIVE_PKCS11_RE.search(joined):
            lineno = _first_matching_line(block, STALE_NO_NATIVE_PKCS11_RE)
            violations.append(
                f"{rel_path}:{lineno}: stale helper-only or no-native-driver PKCS#11 claim while native cryptoki PKCS#11 support is shipped"
            )
        if STALE_NO_NATIVE_CLOUD_KMS_RE.search(joined):
            lineno = _first_matching_line(block, STALE_NO_NATIVE_CLOUD_KMS_RE)
            violations.append(
                f"{rel_path}:{lineno}: stale no-native-SDK cloud KMS claim while native HTTPS cloud KMS signers are shipped"
            )

    return violations


def scan_rust_cli_doc_comments(
    rel_path: str,
    text: str,
    *,
    macos_ci_manual_only: bool = False,
    release_distribution_present: bool = False,
    homebrew_formula_present: bool = False,
    homebrew_stable_only: bool = False,
    release_targets: set[str] | frozenset[str] = frozenset(),
) -> list[str]:
    """Scan `///` CLI doc comments (plus hosted binary `//!` and `--help` blocks) with the full honesty rule set."""
    blocks = iter_rust_doc_comment_blocks(text)
    hosted_help_lines = _onboarding.extract_hosted_binary_help_lines(text) if _onboarding.is_hosted_service_binary(rel_path) else []
    if not blocks and not hosted_help_lines:
        return []
    aligned = [""] * len(text.splitlines())
    for block in blocks:
        for lineno, body in block:
            aligned[lineno - 1] = body
    for lineno, body in hosted_help_lines:
        if 1 <= lineno <= len(aligned) and not aligned[lineno - 1]:
            aligned[lineno - 1] = body
    return scan_markdown_text(
        rel_path, "\n".join(aligned),
        macos_ci_manual_only=macos_ci_manual_only, release_distribution_present=release_distribution_present,
        homebrew_formula_present=homebrew_formula_present, homebrew_stable_only=homebrew_stable_only, release_targets=release_targets,
    )


def _is_public_entry_or_guide(rel_path: str) -> bool:
    return rel_path in ("README.md", "docs/README.md", "docs/index.md") or rel_path.startswith("docs/guides/")


def _is_public_user_guide_or_onramp(rel_path: str) -> bool:
    return rel_path in ("README.md", "SUPPORT.md", "docs/prototypes/README.md", "docs/m2/README.md", "docs/m3/README.md") or rel_path.startswith(("docs/guides/", "docs/onramp/"))


def scan_hygiene_lines(rel_path: str, text: str) -> list[str]:
    """Scan a markdown document for internal engineering leaks and merge markers."""
    violations: list[str] = []
    check_entry_or_guide = _is_public_entry_or_guide(rel_path)
    check_user_guide = _is_public_user_guide_or_onramp(rel_path)
    check_action_readme = rel_path.startswith("actions/") and rel_path.endswith("/README.md") and rel_path.count("/") == 2

    for lineno, line in enumerate(text.splitlines(), start=1):
        if (check_user_guide or check_entry_or_guide or check_action_readme) and LOCK_MODE_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: exposes internal Rust identifier `LockMode::`; use plain-English lock descriptions")
        if MERGE_CONFLICT_MARKER_RE.match(line):
            violations.append(f"{rel_path}:{lineno}: stray merge conflict marker")
        if check_entry_or_guide and DEMAND_TEST_KIT_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: public entry point or guide links to internal `demand-test-kit.md`; link to `docs/guides/five-minute-demo.md` instead")
        if check_user_guide and INTERNAL_MILESTONE_LABEL_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: internal milestone label (`M1`–`M9`) in public user guide or on-ramp doc")
        if check_user_guide and INTERNAL_PLANNING_NOTE_RE.search(line):
            violations.append(f"{rel_path}:{lineno}: internal planning note or internal `docs/m9/` tooling/schema reference in public user guide")

    return violations + _appliance.scan_onboarding_hygiene(rel_path, text)


def scan_markdown_text(
    rel_path: str,
    text: str,
    *,
    macos_ci_manual_only: bool = False,
    release_distribution_present: bool = False,
    homebrew_formula_present: bool = False,
    homebrew_stable_only: bool = False,
    release_targets: set[str] | frozenset[str] = frozenset(),
    _use_prefilter: bool = True,
) -> list[str]:
    """Scan a single markdown document and return human-readable violations."""
    violations: list[str] = []
    current_heading = ""
    in_non_goal_section = False
    prev_homebrew_qualified = False
    platform_patterns = [UNQUALIFIED_PLATFORM_RE]
    if "x86_64-apple-darwin" not in release_targets:
        platform_patterns.append(UNQUALIFIED_INTEL_MACOS_RE)
    if not release_distribution_present:
        platform_patterns.append(UNQUALIFIED_PREBUILT_DIST_RE)
    if not homebrew_formula_present:
        platform_patterns.append(UNQUALIFIED_HOMEBREW_DIST_RE)

    for block in iter_logical_blocks(text):
        joined = " ".join(line.lstrip().lstrip(">").strip() for _, line in block)
        first_line = block[0][1].lstrip()

        if first_line.startswith("#"):
            current_heading = joined
            in_non_goal_section = bool(NON_GOAL_HEADING_RE.search(current_heading))

        if _use_prefilter:
            lower_joined = joined.lower()
            if not any(kw in lower_joined for kw in HONESTY_PREFILTER_KEYWORDS):
                prev_homebrew_qualified = False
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

        # 3. Check bidirectional platform support & release distribution claims.
        if not PLATFORM_NEGATION_RE.search(joined):
            for pat in platform_patterns:
                if pat.search(joined):
                    lineno = _first_matching_line(block, pat)
                    violations.append(f"{rel_path}:{lineno}: unqualified platform support or distribution claim without explicit disclaimer")
                    break

        # 3b. Inverse distribution checks: reject stale source-only, no-Homebrew, or Intel-unsupported claims.
        if release_distribution_present and not in_non_goal_section and STALE_SOURCE_ONLY_RE.search(joined):
            lineno = _first_matching_line(block, STALE_SOURCE_ONLY_RE)
            violations.append(f"{rel_path}:{lineno}: stale source-only or no-release-binaries claim while release workflows publish prebuilt binaries")
        if homebrew_formula_present and not in_non_goal_section and STALE_NO_HOMEBREW_RE.search(joined):
            lineno = _first_matching_line(block, STALE_NO_HOMEBREW_RE)
            violations.append(f"{rel_path}:{lineno}: stale no-Homebrew claim while packaging/homebrew/ordinality.rb.tmpl exists")
        violations.extend(_homebrew.check_homebrew_markdown_block(
            rel_path, block, joined,
            homebrew_stable_only=homebrew_stable_only, current_heading=current_heading,
            prev_block_qualified=prev_homebrew_qualified, in_non_goal_section=in_non_goal_section,
        ))
        prev_homebrew_qualified = _homebrew.block_qualifies_homebrew_stable_only(joined)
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
        violations.extend(_onboarding.check_os_sandbox_block(rel_path, block, joined, in_non_goal_section=in_non_goal_section))

        if not in_non_goal_section:
            appliance_hosted = _appliance.check_hosted_markdown_block(rel_path, block, joined)
            if appliance_hosted:
                violations.extend(appliance_hosted)
            elif (
                BLANKET_HOSTED_OFFLINE_RE.search(joined)
                and not HOSTED_OFFLINE_QUALIFICATION_RE.search(joined)
            ):
                lineno = _first_matching_line(block, BLANKET_HOSTED_OFFLINE_RE)
                violations.append(
                    f"{rel_path}:{lineno}: unqualified claim that `ord hosted` never contacts a remote server or host; qualify default offline builds vs opt-in `--features hosted-client`"
                )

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

    # 6. Check internal engineering leaks, merge markers, contact email domains, and public entry-point links.
    violations.extend(scan_hygiene_lines(rel_path, text))
    violations.extend(scan_contact_email_domains(rel_path, text))

    return violations


def _load_repo_workflow_state(repo_root: Path) -> tuple[bool, bool, bool, bool, set[str]]:
    macos_ci_manual_only = repo_macos_ci_is_manual_only(repo_root)
    release_dist = (repo_root / RELEASE_WORKFLOW_REL_PATH).is_file() or (repo_root / PREVIEW_RELEASE_WORKFLOW_REL_PATH).is_file()
    homebrew_present = (repo_root / HOMEBREW_FORMULA_REL_PATH).is_file()
    homebrew_stable_only = _homebrew.repo_homebrew_is_stable_only(repo_root)
    return macos_ci_manual_only, release_dist, homebrew_present, homebrew_stable_only, repo_release_targets(repo_root)


def scan_repository(repo_root: Path) -> list[str]:
    """Scan public markdown files, HTML walkthroughs, issue templates, and Rust CLI doc comments under repo_root."""
    macos_ci_manual_only, release_dist, homebrew_present, homebrew_stable_only, release_targets = _load_repo_workflow_state(repo_root)
    violations: list[str] = []
    scanned: set[Path] = set()
    for rel in (*iter_public_markdown_files(repo_root), *iter_issue_template_files(repo_root)):
        scanned.add(rel)
        content = (repo_root / rel).read_text(encoding="utf-8")
        violations.extend(scan_markdown_text(rel.as_posix(), content, macos_ci_manual_only=macos_ci_manual_only, release_distribution_present=release_dist, homebrew_formula_present=homebrew_present, homebrew_stable_only=homebrew_stable_only, release_targets=release_targets))
        if not macos_ci_manual_only and rel == BUG_REPORT_TEMPLATE_REL_PATH and not APPLE_SILICON_MACOS_RE.search(content):
            violations.append(f"{rel.as_posix()}:1: omits Apple Silicon macOS option while .github/workflows/check.yml runs macos CI continuously")
    for rel in iter_public_html_files(repo_root):
        abs_path = repo_root / rel
        if abs_path.is_file():
            scanned.add(rel)
            extracted = extract_html_text_lines(abs_path.read_text(encoding="utf-8"))
            violations.extend(scan_markdown_text(rel.as_posix(), extracted, macos_ci_manual_only=macos_ci_manual_only, release_distribution_present=release_dist, homebrew_formula_present=homebrew_present, homebrew_stable_only=homebrew_stable_only, release_targets=release_targets))
    for rel in PUBLIC_ENTRY_POINT_FILES:
        abs_path = repo_root / rel
        if abs_path.is_file() and rel not in scanned:
            violations.extend(scan_hygiene_lines(rel.as_posix(), abs_path.read_text(encoding="utf-8")))
    violations.extend(_onboarding.check_entry_point_links(repo_root))
    for rel in iter_rust_cli_files(repo_root):
        violations.extend(scan_rust_cli_doc_comments(rel.as_posix(), (repo_root / rel).read_text(encoding="utf-8"), macos_ci_manual_only=macos_ci_manual_only, release_distribution_present=release_dist, homebrew_formula_present=homebrew_present, homebrew_stable_only=homebrew_stable_only, release_targets=release_targets))
    violations.extend(_appliance.scan_appliance_and_hosted(repo_root, include_entry_points=False) + _billing.check_commercial_billing_doc_parity(repo_root))
    return violations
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
    macos_ci_manual_only, release_dist, homebrew_present, homebrew_stable_only, release_targets = _load_repo_workflow_state(repo_root)
    violations: list[str] = []
    seen: set[Path] = set()
    check_dockerfile_pin = check_cli_help = check_commercial_billing = False
    for raw in paths:
        rel = _normalize_repo_rel_path(repo_root, raw)
        if rel is None or rel in seen:
            continue
        seen.add(rel)
        abs_path = repo_root / rel
        if not abs_path.is_file():
            continue
        if rel in _billing.COMMERCIAL_BILLING_PARITY_TRIGGER_PATHS: check_commercial_billing = True
        if rel in (_appliance.APPLIANCE_DOCKERFILE_REL_PATH, _appliance.RUST_TOOLCHAIN_REL_PATH):
            check_dockerfile_pin = True
        if rel in _appliance.APPLIANCE_PREVIEW_README_REL_PATHS:
            violations.extend(_appliance.check_appliance_readme_path(repo_root, rel))
        if rel == _appliance.PROTOTYPE_INDEX_REL_PATH or rel in _appliance.CLI_HELP_SOURCE_FILES:
            check_cli_help = True
        if rel == _appliance.DEMO_CONTRACT_REL_PATH:
            violations.extend(_appliance.scan_demo_contract_stdout(repo_root))
        rel_posix = rel.as_posix()
        suffix = rel.suffix.lower()
        is_public_md = rel in PUBLIC_DOC_FILES or (suffix == ".md" and (_is_under_any(rel, PUBLIC_DOC_DIRS) or (rel.parent == TOP_LEVEL_DOCS_DIR and rel not in EXCLUDED_TOP_LEVEL_DOCS)))
        is_issue_tpl = rel.parent == ISSUE_TEMPLATE_DIR and suffix in (".yml", ".yaml", ".md")
        is_spec_md = rel in SPEC_PATH_CHECK_FILES or (suffix == ".md" and _is_under_any(rel, SPEC_PATH_CHECK_DIRS))
        is_rust_cli = suffix == ".rs" and (_is_under_any(rel, RUST_CLI_DOC_DIRS) or (len(rel.parts) >= 4 and rel.parts[0] == "crates" and (rel.parts[1] == "pqvcs-cli" or rel.parts[1].startswith("pqvcs-cli-")) and rel.parts[2] == "src"))
        is_public_html = rel in PROTOTYPE_HTML_FILES or (rel.parent == SITE_HTML_DIR and suffix == ".html")
        is_entry_point = rel in PUBLIC_ENTRY_POINT_FILES
        if not (is_public_md or is_issue_tpl or is_spec_md or is_rust_cli or is_public_html or is_entry_point):
            continue
        content = abs_path.read_text(encoding="utf-8")
        scanned_honesty = False
        if is_public_md or is_issue_tpl:
            scanned_honesty = True
            violations.extend(scan_markdown_text(rel_posix, content, macos_ci_manual_only=macos_ci_manual_only, release_distribution_present=release_dist, homebrew_formula_present=homebrew_present, homebrew_stable_only=homebrew_stable_only, release_targets=release_targets))
            if not macos_ci_manual_only and rel == BUG_REPORT_TEMPLATE_REL_PATH and not APPLE_SILICON_MACOS_RE.search(content):
                violations.append(f"{rel_posix}:1: omits Apple Silicon macOS option while .github/workflows/check.yml runs macos CI continuously")
        elif is_public_html:
            scanned_honesty = True
            violations.extend(scan_markdown_text(rel_posix, extract_html_text_lines(content), macos_ci_manual_only=macos_ci_manual_only, release_distribution_present=release_dist, homebrew_formula_present=homebrew_present, homebrew_stable_only=homebrew_stable_only, release_targets=release_targets))
        if is_entry_point and not scanned_honesty:
            violations.extend(scan_hygiene_lines(rel_posix, content))
        if is_rust_cli:
            violations.extend(scan_rust_cli_doc_comments(rel_posix, content, macos_ci_manual_only=macos_ci_manual_only, release_distribution_present=release_dist, homebrew_formula_present=homebrew_present, homebrew_stable_only=homebrew_stable_only, release_targets=release_targets))
        if is_spec_md:
            violations.extend(scan_spec_paths_in_text(repo_root, rel, content))
    violations.extend(_onboarding.check_entry_point_links(repo_root, seen))
    if check_dockerfile_pin: violations.extend(_appliance.check_appliance_dockerfile_rust_pin(repo_root))
    if check_cli_help:
        violations.extend(_appliance.scan_cli_help_and_prototype_sources(repo_root))
    if check_commercial_billing: violations.extend(_billing.check_commercial_billing_doc_parity(repo_root))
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

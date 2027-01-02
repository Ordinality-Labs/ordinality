#!/usr/bin/env python3
"""Commercial doc billing-mode parity checks against .github/workflows/site-deploy.yml."""

from __future__ import annotations

from pathlib import Path
import re
import tempfile
import unittest

SITE_DEPLOY_WORKFLOW_REL_PATH = Path(".github/workflows/site-deploy.yml")
COMMERCIAL_BILLING_DOC_REL_PATHS = (
    Path("deploy/appliance/README.md"),
    Path("LICENSE-COMMERCIAL"),
    Path("SUPPORT.md"),
)
COMMERCIAL_BILLING_PARITY_TRIGGER_PATHS = frozenset(
    (*COMMERCIAL_BILLING_DOC_REL_PATHS, SITE_DEPLOY_WORKFLOW_REL_PATH)
)

_BUILD_SITE_RE = re.compile(r"\bnode\s+site/build\.mjs\b")
_ENV_KV_RE = re.compile(r"^(\s+)(ORD_BILLING_ORIGIN|ORD_BILLING_ENABLED)\s*:\s*(.*)$")
_INLINE_ENV_RE = re.compile(
    r"(?:^|[\s;&(])(?:export\s+)?(ORD_BILLING_ORIGIN|ORD_BILLING_ENABLED)=(\"[^\"]*\"|'[^']*'|[^\s;&|]+)"
)
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_BLOCK_START_RE = re.compile(r"^\s*(?:[-*+]\s+|\d+\.\s+|#|\|)")

# Claims of active online self-serve checkout, automated online Pilot issuance,
# or Stripe Customer Portal / License Portal sign-in.
LIVE_SELF_SERVE_BILLING_RE = re.compile(
    r"(?:"
    r"https://ordinality\.dev/(?:pricing|portal)/?"
    r"|\bself-serve\s+(?:checkout|team\s+license|pilot/team|licensing|portal|billing)\b"
    r"|\bautomated\s+(?:30-day\s+|online\s+)?pilot\b"
    r"|\bstripe\s+(?:checkout|customer\s+portal)\b"
    r"|\b(?:customer\s+)?license\s+portal\b"
    r")",
    re.IGNORECASE,
)

# Explicit preview-mode or live-billing-activation qualifiers.
PREVIEW_BILLING_QUALIFIER_RE = re.compile(
    r"(?:"
    r"\bpreview\s+contact\s+mode\b"
    r"|\bgated\s+(?:in|during)\s+(?:early\s+developer\s+)?preview\b"
    r"|\bdisabled\s+(?:in|during)\s+(?:early\s+developer\s+)?preview\b"
    r"|\b(?:when|once)\s+live\s+(?:self-serve\s+)?billing\s+is\s+enabled\b"
    r"|\bactivate[sd]?\s+(?:when|once)\s+live\s+(?:self-serve\s+)?billing\s+is\s+enabled\b"
    r"|\bnot\s+(?:yet\s+)?(?:active|enabled|live)\s+(?:in|during)\s+(?:early\s+developer\s+)?preview\b"
    r")",
    re.IGNORECASE,
)


def _strip_yaml_comment_and_quotes(raw: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(raw):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw[idx - 1].isspace():
                raw = raw[:idx]
                break
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    return value.strip()


def _is_live_env(env_map: dict[str, str]) -> bool:
    origin = env_map.get("ORD_BILLING_ORIGIN", "").strip()
    if origin:
        return True
    return env_map.get("ORD_BILLING_ENABLED", "").strip() == "1"


def _parse_env_block(lines: list[str], start_idx: int, parent_indent: int) -> tuple[dict[str, str], int]:
    env_map: dict[str, str] = {}
    idx = start_idx
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= parent_indent:
            break
        match = _ENV_KV_RE.match(line)
        if match:
            env_map[match.group(2)] = _strip_yaml_comment_and_quotes(match.group(3))
        idx += 1
    return env_map, idx


def _parse_run_block(lines: list[str], start_idx: int, key_indent: int, first_value: str) -> tuple[str, int]:
    value = first_value.strip()
    if value not in ("|", ">", "|-", ">-", "|+", ">+"):
        return _strip_yaml_comment_and_quotes(first_value), start_idx
    body_lines: list[str] = []
    idx = start_idx
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if not stripped:
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= key_indent:
            break
        if not stripped.startswith("#"):
            body_lines.append(stripped)
        idx += 1
    return "\n".join(body_lines), idx


def _extract_inline_billing_env(run_script: str) -> dict[str, str]:
    env_map: dict[str, str] = {}
    for line in run_script.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for match in _INLINE_ENV_RE.finditer(stripped):
            env_map[match.group(1)] = _strip_yaml_comment_and_quotes(match.group(2))
    return env_map


def site_deploy_billing_mode(workflow_text: str) -> str:
    """Return 'live' if site-deploy.yml runs `node site/build.mjs` with live billing env, else 'preview'."""
    lines = workflow_text.splitlines()
    workflow_env: dict[str, str] = {}
    in_jobs = False
    current_job: str | None = None
    job_indent: int | None = None
    job_env: dict[str, str] = {}
    step_indent: int | None = None
    step_env: dict[str, str] = {}
    step_run: str = ""
    found_builds: list[tuple[str, bool]] = []

    def flush_step() -> None:
        nonlocal step_env, step_run
        if current_job is not None and _BUILD_SITE_RE.search(step_run):
            merged = {**workflow_env, **job_env, **step_env, **_extract_inline_billing_env(step_run)}
            found_builds.append((current_job, _is_live_env(merged)))
        step_env = {}
        step_run = ""

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))

        if indent == 0:
            flush_step()
            current_job = None
            job_indent = None
            job_env = {}
            step_indent = None
            if re.match(r"^env:\s*(?:#.*)?$", stripped):
                parsed, idx = _parse_env_block(lines, idx + 1, 0)
                workflow_env.update(parsed)
                continue
            in_jobs = bool(re.match(r"^jobs:\s*(?:#.*)?$", stripped))
            idx += 1
            continue

        if not in_jobs:
            idx += 1
            continue

        if job_indent is None or indent <= job_indent:
            flush_step()
            job_match = re.match(r"^(\s+)([A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
            if job_match:
                job_indent = len(job_match.group(1))
                current_job = job_match.group(2)
                job_env = {}
                step_indent = None
            idx += 1
            continue

        if step_indent is None and re.match(r"^env:\s*(?:#.*)?$", stripped):
            parsed, idx = _parse_env_block(lines, idx + 1, indent)
            job_env.update(parsed)
            continue

        if re.match(r"^steps:\s*(?:#.*)?$", stripped):
            step_indent = indent
            idx += 1
            continue

        if step_indent is not None:
            if stripped.startswith("- "):
                flush_step()
                rest = stripped[2:].strip()
                item_key_indent = indent + 2
                run_match = re.match(r"^run:\s*(.*)$", rest)
                if run_match:
                    step_run, idx = _parse_run_block(lines, idx + 1, item_key_indent, run_match.group(1))
                    continue
                if re.match(r"^env:\s*(?:#.*)?$", rest):
                    parsed, idx = _parse_env_block(lines, idx + 1, item_key_indent)
                    step_env.update(parsed)
                    continue
                idx += 1
                continue
            if re.match(r"^env:\s*(?:#.*)?$", stripped):
                parsed, idx = _parse_env_block(lines, idx + 1, indent)
                step_env.update(parsed)
                continue
            run_match = re.match(r"^run:\s*(.*)$", stripped)
            if run_match:
                step_run, idx = _parse_run_block(lines, idx + 1, indent, run_match.group(1))
                continue

        idx += 1

    flush_step()
    deploy_builds = [is_live for job, is_live in found_builds if job == "deploy"]
    if deploy_builds:
        return "live" if any(deploy_builds) else "preview"
    return "live" if any(is_live for _, is_live in found_builds) else "preview"


def repo_site_billing_mode(repo_root: Path) -> str:
    """Inspect repo_root/.github/workflows/site-deploy.yml for site billing mode."""
    workflow_path = repo_root / SITE_DEPLOY_WORKFLOW_REL_PATH
    if not workflow_path.is_file():
        return "preview"
    return site_deploy_billing_mode(workflow_path.read_text(encoding="utf-8"))


def _iter_non_fenced_blocks(text: str) -> list[list[tuple[int, str]]]:
    blocks: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []
    fence_marker: str | None = None

    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if fence_marker is None:
            fence_match = _FENCE_OPEN_RE.match(line)
            if fence_match:
                if current:
                    blocks.append(current)
                    current = []
                fence_marker = fence_match.group(1)
                continue
        else:
            if stripped.startswith(fence_marker) and set(stripped) == {fence_marker[0]}:
                fence_marker = None
            continue

        if not stripped:
            if current:
                blocks.append(current)
                current = []
            continue

        if stripped.startswith("|"):
            if current:
                blocks.append(current)
                current = []
            blocks.append([(lineno, line)])
            continue

        if _BLOCK_START_RE.match(line):
            if current:
                blocks.append(current)
            current = [(lineno, line)]
        else:
            current.append((lineno, line))

    if current:
        blocks.append(current)
    return blocks


def check_commercial_billing_text(
    rel_path: str,
    text: str,
    *,
    billing_mode: str = "preview",
) -> list[str]:
    """Reject unqualified live self-serve billing claims while site-deploy.yml builds in preview mode."""
    if billing_mode != "preview":
        return []
    violations: list[str] = []
    for block in _iter_non_fenced_blocks(text):
        joined = " ".join(line.lstrip().lstrip(">").strip() for _, line in block)
        if not LIVE_SELF_SERVE_BILLING_RE.search(joined):
            continue
        if PREVIEW_BILLING_QUALIFIER_RE.search(joined):
            continue
        lineno = next(
            (ln for ln, ln_text in block if LIVE_SELF_SERVE_BILLING_RE.search(ln_text)),
            block[0][0],
        )
        violations.append(
            f"{rel_path}:{lineno}: unqualified live self-serve billing or License Portal claim while "
            f"{SITE_DEPLOY_WORKFLOW_REL_PATH.as_posix()} builds in preview mode; note preview contact "
            f"mode (or activation when live billing is enabled) and direct requests to enterprise@ordinality.dev"
        )
    return violations


def check_commercial_billing_doc_parity(repo_root: Path) -> list[str]:
    """Verify commercial docs match the billing mode configured in .github/workflows/site-deploy.yml."""
    billing_mode = repo_site_billing_mode(repo_root)
    if billing_mode != "preview":
        return []
    violations: list[str] = []
    for rel in COMMERCIAL_BILLING_DOC_REL_PATHS:
        abs_path = repo_root / rel
        if not abs_path.is_file():
            continue
        violations.extend(
            check_commercial_billing_text(
                rel.as_posix(),
                abs_path.read_text(encoding="utf-8"),
                billing_mode=billing_mode,
            )
        )
    return violations


def make_commercial_billing_honesty_test_case(repo_root: Path) -> type[unittest.TestCase]:
    """Build unit tests for site-deploy.yml billing-mode detection and commercial doc parity."""

    PREVIEW_WORKFLOW = (
        "name: Deploy Site Worker\n"
        "jobs:\n"
        "  deploy:\n"
        "    steps:\n"
        "      - name: Build Cloudflare Worker bundle\n"
        "        run: node site/build.mjs\n"
    )
    LIVE_ORIGIN_STEP_ENV_WORKFLOW = (
        "name: Deploy Site Worker\n"
        "jobs:\n"
        "  deploy:\n"
        "    steps:\n"
        "      - name: Build Cloudflare Worker bundle\n"
        "        env:\n"
        "          ORD_BILLING_ORIGIN: https://billing.ordinality.dev\n"
        "        run: node site/build.mjs\n"
    )
    LIVE_ENABLED_INLINE_WORKFLOW = (
        "name: Deploy Site Worker\n"
        "jobs:\n"
        "  deploy:\n"
        "    steps:\n"
        "      - name: Build Cloudflare Worker bundle\n"
        "        run: ORD_BILLING_ENABLED=1 node site/build.mjs\n"
    )

    class CommercialBillingParityTests(unittest.TestCase):
        def test_repo_commercial_docs_match_site_deploy_billing_mode(self) -> None:
            self.assertEqual(repo_site_billing_mode(repo_root), "preview")
            violations = check_commercial_billing_doc_parity(repo_root)
            self.assertEqual(violations, [], "Commercial billing parity violations:\n" + "\n".join(violations))
            for rel in COMMERCIAL_BILLING_DOC_REL_PATHS:
                text = (repo_root / rel).read_text(encoding="utf-8")
                self.assertIn("enterprise@ordinality.dev", text, rel.as_posix())
                self.assertRegex(text, PREVIEW_BILLING_QUALIFIER_RE, rel.as_posix())

        def test_detects_site_deploy_billing_mode(self) -> None:
            self.assertEqual(site_deploy_billing_mode(PREVIEW_WORKFLOW), "preview")
            self.assertEqual(site_deploy_billing_mode(LIVE_ORIGIN_STEP_ENV_WORKFLOW), "live")
            self.assertEqual(site_deploy_billing_mode(LIVE_ENABLED_INLINE_WORKFLOW), "live")
            disabled_wf = (
                "env:\n"
                "  ORD_BILLING_ENABLED: '0'\n"
                "  ORD_BILLING_ORIGIN: ''\n"
                "jobs:\n"
                "  deploy:\n"
                "    steps:\n"
                "      - run: node site/build.mjs\n"
            )
            self.assertEqual(site_deploy_billing_mode(disabled_wf), "preview")
            job_env_wf = (
                "jobs:\n"
                "  deploy:\n"
                "    env:\n"
                "      ORD_BILLING_ENABLED: '1'\n"
                "    steps:\n"
                "      - run: |\n"
                "          set -euo pipefail\n"
                "          node site/build.mjs\n"
            )
            self.assertEqual(site_deploy_billing_mode(job_env_wf), "live")

        def test_rejects_unqualified_self_serve_billing_and_accepts_preview_caveats(self) -> None:
            bad_appliance = (
                "To obtain an automated 30-day Pilot trial or purchase a self-serve Team license, "
                "visit https://ordinality.dev/pricing/. Existing billing owners can renew and "
                "expand seats via Stripe Customer Portal at https://ordinality.dev/portal/.\n"
            )
            bad_license = (
                "For self-serve Pilot/Team licensing and renewals, visit "
                "`https://ordinality.dev/pricing/` and `https://ordinality.dev/portal/`.\n"
            )
            self.assertEqual(len(check_commercial_billing_text("deploy/appliance/README.md", bad_appliance)), 1)
            self.assertEqual(len(check_commercial_billing_text("LICENSE-COMMERCIAL", bad_license)), 1)

            good_preview = (
                "While Ordinality is in early developer preview, online self-serve checkout and "
                "License Portal sign-in on `https://ordinality.dev/pricing/` and "
                "`https://ordinality.dev/portal/` are gated in preview contact mode. "
                "Email `enterprise@ordinality.dev` for signed Pilot or Team licenses.\n\n"
                "- **When live self-serve billing is enabled:** `/pricing/` and `/portal/` expose "
                "automated 30-day Pilot issuance, Stripe Checkout for Team plans, and Stripe Customer Portal.\n"
            )
            self.assertEqual(check_commercial_billing_text("deploy/appliance/README.md", good_preview), [])
            self.assertEqual(check_commercial_billing_text("LICENSE-COMMERCIAL", bad_license, billing_mode="live"), [])

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / ".github/workflows").mkdir(parents=True)
                (root / "deploy/appliance").mkdir(parents=True)
                wf = root / SITE_DEPLOY_WORKFLOW_REL_PATH
                wf.write_text(PREVIEW_WORKFLOW, encoding="utf-8")
                (root / "deploy/appliance/README.md").write_text(bad_appliance, encoding="utf-8")
                (root / "LICENSE-COMMERCIAL").write_text(bad_license, encoding="utf-8")
                (root / "SUPPORT.md").write_text(good_preview, encoding="utf-8")
                repo_violations = check_commercial_billing_doc_parity(root)
                self.assertEqual(len(repo_violations), 2, repo_violations)
                self.assertTrue(any(v.startswith("deploy/appliance/README.md:1:") for v in repo_violations))
                self.assertTrue(any(v.startswith("LICENSE-COMMERCIAL:1:") for v in repo_violations))
                wf.write_text(LIVE_ORIGIN_STEP_ENV_WORKFLOW, encoding="utf-8")
                self.assertEqual(check_commercial_billing_doc_parity(root), [])

    return CommercialBillingParityTests

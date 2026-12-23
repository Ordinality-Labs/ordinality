#!/usr/bin/env python3
"""Zero-clutter, CLI naming, and core workflow coverage audit gate for 1280px Ordinality prototypes.

Checks:
  1. HTML prototype clutter classes (`backdrop-blur*`, `animate-pulse-dot`, `bg-hero-aura`, `shadow-2xl`),
     legacy `sor` naming, unshipped `forge --port` commands, and unverified compliance labels.
  2. Core workflow prototype suite (`index.html`, `styles.css`, `fixtures.js`, `app.js`, `README.md`):
     - Zero legacy naming mentions.
     - Zero unsupported compliance claims.
     - Zero decorative clutter patterns (gradients, box-shadow, backdrop-filter, animations, emojis).
     - 100% (5/5) core view prototype coverage across `ord` workflows.
     - Baseline accessibility landmarks and semantic attributes.

Usage:
    python3 docs/prototypes/prototype_audit.py [PATH ...]
    python3 docs/prototypes/prototype_audit.py --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

PROTOTYPE_DIR = Path(__file__).resolve().parent
ASSET_FILES = ("index.html", "styles.css", "fixtures.js", "app.js", "live-announcer.js", "README.md")
HOME_WORKBENCH_FILES = ("Home.html", "home-fixtures.js", "home-workbench.js")
LIVE_ANNOUNCER_PAGES = ("Home.html", "HowItWorks.html", "TryIt.html", "index.html")

CANNED_SWAP_PATTERNS = (
    ("canned_sim_tab", re.compile(r"(?<![a-zA-Z0-9-])sim-tab(?![a-zA-Z0-9-])")),
    ("canned_verb_btn", re.compile(r"(?<![a-zA-Z0-9-])verb-btn(?![a-zA-Z0-9-])")),
    ("canned_graph_toggle", re.compile(r"(?<![a-zA-Z0-9-])graph-toggle-btn(?![a-zA-Z0-9-])")),
    ("canned_sim_data", re.compile(r"\bsimData\b")),
    ("canned_verb_copy", re.compile(r"\bverbCopy\b")),
)

HOME_DIRECT_CONTROLS = (
    ("repo-selector", 'id="repo-selector"'),
    ("command-palette", 'id="command-palette-input"'),
    ("working-copy-list", 'id="file-tree-list"'),
    ("unified-diff-view", 'id="diff-container"'),
    ("ord-verb-toolbar", 'class="ord-verb-btn'),
    ("clickable-dag-nodes", 'class="dag-node'),
    ("timeline-scrubber", 'id="timeline-scrubber"'),
)

CLUTTER_PATTERNS: dict[str, re.Pattern[str]] = {
    "backdrop-blur": re.compile(r"backdrop-blur[\w-]*"),
    "animate-pulse-dot": re.compile(r"animate-pulse-dot"),
    "bg-hero-aura": re.compile(r"bg-hero-aura"),
    "shadow-2xl": re.compile(r"shadow-2xl"),
}

_LEGACY_TOKEN = "s" + "or"
LEGACY_SOR_PATTERN = re.compile(
    rf"(?:\b{_LEGACY_TOKEN}\b|\.{_LEGACY_TOKEN}\b|refs/{_LEGACY_TOKEN}/|{_LEGACY_TOKEN}-change|successor-ordinal|ordinalitylabs)",
    re.IGNORECASE,
)

UNSHIPPED_PATTERNS: dict[str, re.Pattern[str]] = {
    "forge-server": re.compile(r"\bforge\s+--port\b", re.IGNORECASE),
    "unverified-compliance": re.compile(
        r"\b(?:CNSA\s*2\.0|FIPS\s*140|BSI\s*&amp;\s*ANSSI)\b",
        re.IGNORECASE,
    ),
}

LEGACY_PATTERNS = (
    (f"legacy_{_LEGACY_TOKEN}_word", re.compile(rf"\b{_LEGACY_TOKEN}\b", re.IGNORECASE)),
    (f"legacy_dot_{_LEGACY_TOKEN}", re.compile(rf"\.{_LEGACY_TOKEN}\b", re.IGNORECASE)),
    (f"legacy_refs_{_LEGACY_TOKEN}", re.compile(rf"refs/{_LEGACY_TOKEN}", re.IGNORECASE)),
    (f"legacy_{_LEGACY_TOKEN}_change", re.compile(rf"{_LEGACY_TOKEN}-change", re.IGNORECASE)),
    ("legacy_successor_ordinal", re.compile(r"successor-ordinal", re.IGNORECASE)),
    ("legacy_ordinalitylabs", re.compile(r"ordinalitylabs", re.IGNORECASE)),
)

HONESTY_PATTERNS = (
    ("unsupported_fips", re.compile(r"\bFIPS\b", re.IGNORECASE)),
    ("unsupported_cnsa", re.compile(r"\bCNSA\b", re.IGNORECASE)),
    ("unsupported_hsm", re.compile(r"\bHSM\b|\bhardware-backed\b", re.IGNORECASE)),
    ("unsupported_soc2", re.compile(r"\bSOC\s*2\b|\bISO\s*27001\b|\bFedRAMP\b", re.IGNORECASE)),
)

SUITE_CLUTTER_PATTERNS = (
    ("css_gradient", re.compile(r"(?:linear|radial|conic)-gradient\s*\(", re.IGNORECASE)),
    ("css_box_shadow", re.compile(r"box-shadow\s*:", re.IGNORECASE)),
    ("css_backdrop_filter", re.compile(r"backdrop-filter\s*:", re.IGNORECASE)),
    ("css_keyframes", re.compile(r"@keyframes\b|\banimation\s*:", re.IGNORECASE)),
    (
        "emoji_glyph",
        re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]"),
    ),
)

CORE_VIEWS = (
    ("action-log", 'data-view-panel="action-log"'),
    ("conflict-resolver", 'data-view-panel="conflict-resolver"'),
    ("offline-proofs", 'data-view-panel="offline-proofs"'),
    ("git-bridge", 'data-view-panel="git-bridge"'),
    ("cli-command-drawer", 'id="cli-drawer"'),
)


@dataclass(frozen=True)
class FileAudit:
    path: Path
    clutter_counts: dict[str, int]
    legacy_sor: int
    unshipped_counts: dict[str, int]
    findings: list[str]

    @property
    def clutter_total(self) -> int:
        return sum(self.clutter_counts.values())

    @property
    def unshipped_total(self) -> int:
        return sum(self.unshipped_counts.values())


def audit_html_text(path: Path, text: str) -> FileAudit:
    clutter_counts = {
        name: len(pattern.findall(text))
        for name, pattern in CLUTTER_PATTERNS.items()
    }
    legacy_sor = len(LEGACY_SOR_PATTERN.findall(text))
    unshipped_counts = {
        name: len(pattern.findall(text))
        for name, pattern in UNSHIPPED_PATTERNS.items()
    }

    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern in CLUTTER_PATTERNS.items():
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: clutter[{name}]: {match.group(0)}")
        for match in LEGACY_SOR_PATTERN.finditer(line):
            findings.append(f"{path}:{line_no}: legacy_sor: {match.group(0)}")
        for name, pattern in UNSHIPPED_PATTERNS.items():
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: unshipped[{name}]: {match.group(0)}")

    return FileAudit(
        path=path,
        clutter_counts=clutter_counts,
        legacy_sor=legacy_sor,
        unshipped_counts=unshipped_counts,
        findings=findings,
    )


def collect_html_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_dir():
            files.extend(sorted(target.glob("*.html"), key=lambda path: path.name))
        elif target.is_file():
            files.append(target)
        else:
            raise FileNotFoundError(f"Prototype path not found: {target}")
    return files


def run_audit(targets: list[Path]) -> tuple[list[FileAudit], int, int, int]:
    files = collect_html_files(targets)
    if not files:
        raise ValueError("No HTML prototype files found to audit.")

    results: list[FileAudit] = []
    for html_path in files:
        text = html_path.read_text(encoding="utf-8")
        results.append(audit_html_text(html_path, text))

    total_clutter = sum(r.clutter_total for r in results)
    total_sor = sum(r.legacy_sor for r in results)
    total_unshipped = sum(r.unshipped_total for r in results)
    return results, total_clutter, total_sor, total_unshipped


def audit_home_workbench(prototype_dir: Path = PROTOTYPE_DIR) -> dict[str, object]:
    legacy_hits: list[dict[str, object]] = []
    honesty_hits: list[dict[str, object]] = []
    clutter_hits: list[dict[str, object]] = []
    canned_swap_hits: list[dict[str, object]] = []
    missing_files: list[str] = []

    for rel_name in HOME_WORKBENCH_FILES:
        path = prototype_dir / rel_name
        if not path.exists():
            missing_files.append(rel_name)
            continue
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in LEGACY_PATTERNS:
                if pattern.search(line):
                    legacy_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in HONESTY_PATTERNS:
                if pattern.search(line):
                    honesty_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in CANNED_SWAP_PATTERNS:
                if pattern.search(line):
                    canned_swap_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            if rel_name == "Home.html":
                for rule, pattern in SUITE_CLUTTER_PATTERNS:
                    if pattern.search(line):
                        clutter_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    home_path = prototype_dir / "Home.html"
    home_text = home_path.read_text(encoding="utf-8") if home_path.exists() else ""
    present_controls = [name for name, marker in HOME_DIRECT_CONTROLS if marker in home_text]
    missing_controls = [name for name, marker in HOME_DIRECT_CONTROLS if marker not in home_text]

    passed = (
        len(missing_files) == 0
        and len(legacy_hits) == 0
        and len(honesty_hits) == 0
        and len(clutter_hits) == 0
        and len(canned_swap_hits) == 0
        and len(missing_controls) == 0
    )

    return {
        "passed": passed,
        "missing_files": missing_files,
        "direct_controls_present": present_controls,
        "direct_controls_missing": missing_controls,
        "canned_swap_count": len(canned_swap_hits),
        "canned_swap_hits": canned_swap_hits,
        "legacy_naming_count": len(legacy_hits),
        "honesty_violation_count": len(honesty_hits),
        "decorative_clutter_count": len(clutter_hits),
    }


def audit() -> dict[str, object]:
    legacy_hits: list[dict[str, object]] = []
    honesty_hits: list[dict[str, object]] = []
    clutter_hits: list[dict[str, object]] = []
    a11y_errors: list[str] = []

    for rel_name in ASSET_FILES:
        path = PROTOTYPE_DIR / rel_name
        if not path.exists():
            a11y_errors.append(f"missing required prototype file: {rel_name}")
            continue
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in LEGACY_PATTERNS:
                if pattern.search(line):
                    legacy_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in HONESTY_PATTERNS:
                if pattern.search(line):
                    honesty_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            if rel_name in ("index.html", "styles.css"):
                for rule, pattern in SUITE_CLUTTER_PATTERNS:
                    if pattern.search(line):
                        clutter_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    html_path = PROTOTYPE_DIR / "index.html"
    html_text = html_path.read_text(encoding="utf-8") if html_path.exists() else ""

    covered_views = [name for name, marker in CORE_VIEWS if marker in html_text]
    missing_views = [name for name, marker in CORE_VIEWS if marker not in html_text]

    for required_token in (
        '<html lang="en">',
        "<header",
        '<nav aria-label="Primary"',
        "<main>",
        'aria-current="page"',
    ):
        if required_token not in html_text:
            a11y_errors.append(f"missing accessibility/semantic token in index.html: {required_token}")

    sync_feedback_match = re.search(r'<[^>]*\bid="sync-rail-feedback"[^>]*>', html_text)
    if not sync_feedback_match:
        a11y_errors.append("missing #sync-rail-feedback element in index.html")
    else:
        sync_tag = sync_feedback_match.group(0)
        if 'role="status"' not in sync_tag or 'aria-live="polite"' not in sync_tag:
            a11y_errors.append(
                'index.html #sync-rail-feedback must include role="status" and aria-live="polite"'
            )

    announcer_path = PROTOTYPE_DIR / "live-announcer.js"
    if announcer_path.exists():
        announcer_text = announcer_path.read_text(encoding="utf-8")
        for token in (
            "OrdLiveAnnouncer",
            "announceStatus",
            "announceAlert",
            "'status'",
            "'polite'",
            "'alert'",
            "'assertive'",
            "aria-atomic",
        ):
            if token not in announcer_text:
                a11y_errors.append(f"live-announcer.js missing required live-region token: {token}")

    for page_name in LIVE_ANNOUNCER_PAGES:
        page_path = PROTOTYPE_DIR / page_name
        if not page_path.exists():
            a11y_errors.append(f"missing prototype page for live-announcer check: {page_name}")
            continue
        page_text = page_path.read_text(encoding="utf-8")
        if "live-announcer.js" not in page_text:
            a11y_errors.append(f"{page_name} must load live-announcer.js")

    home_report = audit_home_workbench(PROTOTYPE_DIR)

    passed = (
        len(legacy_hits) == 0
        and len(honesty_hits) == 0
        and len(clutter_hits) == 0
        and len(missing_views) == 0
        and len(a11y_errors) == 0
        and bool(home_report["passed"])
    )

    return {
        "passed": passed,
        "core_view_prototype_coverage": {
            "covered": len(covered_views),
            "total": len(CORE_VIEWS),
            "percent": round(100.0 * len(covered_views) / len(CORE_VIEWS), 1),
            "views": covered_views,
            "missing": missing_views,
        },
        "home_workbench": home_report,
        "legacy_naming_count": len(legacy_hits),
        "legacy_naming_hits": legacy_hits,
        "honesty_violation_count": len(honesty_hits),
        "honesty_violations": honesty_hits,
        "decorative_clutter_count": len(clutter_hits),
        "decorative_clutter_hits": clutter_hits,
        "a11y_error_count": len(a11y_errors),
        "a11y_errors": a11y_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit 1280px Ordinality HTML prototypes for decorative clutter, legacy naming, and core workflow coverage."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the JSON audit report for the core workflow prototype suite.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="HTML files or directories to audit (defaults to docs/prototypes/).",
    )
    args = parser.parse_args(argv)

    if args.json:
        report = audit()
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

    targets = args.paths if args.paths else [PROTOTYPE_DIR]

    results, total_clutter, total_sor, total_unshipped = run_audit(targets)
    for res in results:
        print(
            f"{res.path.name}: clutter={res.clutter_total} "
            f"(backdrop-blur={res.clutter_counts['backdrop-blur']}, "
            f"animate-pulse-dot={res.clutter_counts['animate-pulse-dot']}, "
            f"bg-hero-aura={res.clutter_counts['bg-hero-aura']}, "
            f"shadow-2xl={res.clutter_counts['shadow-2xl']}), "
            f"legacy_sor={res.legacy_sor}, unshipped={res.unshipped_total}"
        )
        for finding in res.findings:
            print(f"  FAIL: {finding}", file=sys.stderr)

    print(f"TOTAL: clutter={total_clutter}, legacy_sor={total_sor}")
    assert total_clutter == 0, f"Expected total_clutter == 0, found {total_clutter}"
    assert total_sor == 0, f"Expected total_sor == 0, found {total_sor}"
    assert total_unshipped == 0, f"Expected total_unshipped == 0, found {total_unshipped}"

    if any(target.resolve() == PROTOTYPE_DIR for target in targets):
        report = audit()
        cov = report["core_view_prototype_coverage"]
        print(
            f"CORE SUITE: coverage={cov['covered']}/{cov['total']} ({cov['percent']}%), "
            f"legacy={report['legacy_naming_count']}, "
            f"honesty={report['honesty_violation_count']}, "
            f"clutter={report['decorative_clutter_count']}, "
            f"a11y={report['a11y_error_count']}"
        )
        assert report["passed"], f"Core workflow prototype suite audit failed: {json.dumps(report)}"

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"AUDIT FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)

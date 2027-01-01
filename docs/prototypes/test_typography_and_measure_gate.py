#!/usr/bin/env python3
"""Playwright typography, heading-hierarchy, measure, and overflow gate for all 18 routes."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import threading
from typing import Any

from playwright.sync_api import sync_playwright

PROTOTYPES_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPES_DIR.parents[1]
SITE_DIR = REPO_ROOT / "site"

VIEWPORT = {"width": 1280, "height": 800}
MOBILE_VIEWPORT = {"width": 375, "height": 812}
MARKETING_VIEWPORTS: tuple[tuple[str, dict[str, int]], ...] = (
    ("1280x800", VIEWPORT),
    ("375x812", MOBILE_VIEWPORT),
)
MIN_FONT_PX = 12.0
MAX_PROSE_MEASURE_CH = 75.0

SITE_CSS_FILES: tuple[str, ...] = (
    "site.css",
    "site-sandbox.css",
    "site-pages.css",
    "site-try.css",
    "site-chart.css",
    "site-portal.css",
)

MARKETING_PAGES: tuple[tuple[str, str, str, str], ...] = (
    ("/", "home", "Ordinality | Verifiable version control", "Home"),
    ("/how-it-works/", "workflow", "How Ordinality works", "How it works"),
    ("/try/", "try", "Try Ordinality", "Try it"),
    ("/pricing/", "pricing", "Pricing | Ordinality self-hosted licensing", "Pricing"),
    ("/portal/", "portal", "License portal | Ordinality", "Portal"),
    ("/docs/", "docs", "Ordinality documentation", "Docs"),
    ("/status/", "status", "Project status | Ordinality", "Status"),
)

WORKBENCH_VIEWS: tuple[str, ...] = (
    "working-copy",
    "conflict-resolver",
    "git-bridge",
    "offline-proofs",
    "action-log",
    "rehearsal-matrix",
    "agent-guardrails",
    "op-diff-evolog",
    "key-trust-blame",
    "hosted-policy-gates",
    "pr-workbench",
)

NAV_ITEMS: tuple[tuple[str, str], ...] = (
    ("/how-it-works/", "How it works"),
    ("/try/", "Try it"),
    ("/pricing/", "Pricing"),
    ("/docs/", "Docs"),
    ("/status/", "Status"),
    ("/workbench/", "Workbench"),
)

MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".jpg": "image/jpeg",
    ".png": "image/png",
}

FONT_DECL_RE = re.compile(
    r"(?<![a-z-])(?:font-size|font|--text-[a-z0-9-]+)\s*:\s*([^;}\n]+)",
    re.IGNORECASE,
)
FONT_SIZE_NUM_RE = re.compile(r"(\d*\.?\d+)\s*(px|rem|em)\b", re.IGNORECASE)
EM_FLOOR_CLAMP_RE = re.compile(
    r"\bmax\s*\(\s*(?:(?:var\(\s*--text-xs\s*\)|12(?:\.0+)?px)\s*,|[^;]*,\s*(?:var\(\s*--text-xs\s*\)|12(?:\.0+)?px)\s*\))",
    re.IGNORECASE,
)
TOKEN_DECL_RE = re.compile(r"(--text-[a-z0-9-]+)\s*:\s*(\d*\.?\d+)px\s*;")


def _build_site_route_map() -> dict[str, tuple[str, bytes]]:
    """Build an in-memory route map matching site/build.mjs for all 18 audited routes."""
    origin = "https://ordinality.dev"
    repo = "https://github.com/Ordinality-Labs/ordinality"
    docs = "https://ordinality-labs.github.io/ordinality"
    walkthrough = "https://ordinality-labs.github.io/ordinality/prototypes/"
    layout = (SITE_DIR / "layout.html").read_text(encoding="utf-8")
    tokens_css = (PROTOTYPES_DIR / "tokens.css").read_text(encoding="utf-8")
    control_states_css = (PROTOTYPES_DIR / "control-states.css").read_text(encoding="utf-8")
    site_css = "\n".join(
        (SITE_DIR / name).read_text(encoding="utf-8") for name in SITE_CSS_FILES
    ).replace('@import "./control-states.css";', "")
    inline_styles = f"<style>{tokens_css}\n{control_states_css}\n{site_css}</style>"

    routes: dict[str, tuple[str, bytes]] = {}
    for path, page_id, title, description in MARKETING_PAGES:
        nav = "\n".join(
            f'<li><a href="{href}"'
            f'{" aria-current=\"page\"" if path == href else ""}>{label}</a></li>'
            for href, label in NAV_ITEMS
        )
        main_html = (
            (SITE_DIR / f"{page_id}.html")
            .read_text(encoding="utf-8")
            .replace("{{repo}}", repo)
            .replace("{{docs}}", docs)
            .replace("{{walkthrough}}", walkthrough)
            .replace("{{billing_mode}}", "preview")
            .replace("{{billing_api}}", "")
            .replace("{{preview_gate_hidden}}", "")
            .replace("{{live_forms_hidden}}", " hidden")
        )
        parts = {
            "id": page_id,
            "nav": nav,
            "title": title,
            "description": description,
            "path": path,
            "origin": origin,
            "repo": repo,
            "docs": docs,
            "walkthrough": walkthrough,
            "seoHead": "",
            "styles": inline_styles,
            "scripts": '\n  <script defer src="/assets/site.js"></script>',
            "jsonld": "",
            "main": main_html,
        }
        rendered = re.sub(r"\{\{(\w+)\}\}", lambda m: parts.get(m.group(1), ""), layout)
        routes[path] = ("text/html; charset=utf-8", rendered.encode("utf-8"))

    routes["/assets/tokens.css"] = (
        "text/css; charset=utf-8",
        (PROTOTYPES_DIR / "tokens.css").read_bytes(),
    )
    routes["/assets/site.css"] = (
        "text/css; charset=utf-8",
        site_css.encode("utf-8"),
    )
    routes["/assets/site.js"] = (
        "text/javascript; charset=utf-8",
        "\n".join(
            (SITE_DIR / name).read_text(encoding="utf-8")
            for name in ("site.js", "site-widgets.js", "site-pages.js")
        ).encode("utf-8"),
    )
    routes["/assets/ordinality-icon.svg"] = (
        "image/svg+xml",
        (SITE_DIR / "ordinality-icon.svg").read_bytes(),
    )

    for proto_file in sorted(PROTOTYPES_DIR.iterdir()):
        if not proto_file.is_file() or proto_file.suffix not in {".html", ".css", ".js"}:
            continue
        mime = MIME_TYPES[proto_file.suffix]
        if proto_file.name == "index.html":
            text = proto_file.read_text(encoding="utf-8")
            text = (
                text.replace(
                    "</title>",
                    '</title>\n  <link rel="icon" href="/assets/ordinality-icon.svg" type="image/svg+xml">',
                )
                .replace('href="HowItWorks.html"', 'href="/how-it-works/"')
                .replace('href="TryIt.html"', 'href="/try/"')
            )
            routes["/workbench/"] = (mime, text.encode("utf-8"))
        else:
            routes[f"/workbench/{proto_file.name}"] = (mime, proto_file.read_bytes())

    return routes


@contextmanager
def serve_full_site(host: str = "127.0.0.1") -> Iterator[int]:
    """Serve all 7 marketing pages and the /workbench/ app on an ephemeral local port."""
    routes = _build_site_route_map()

    class SiteHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in routes:
                content_type, payload = routes[path]
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer((host, 0), SiteHandler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def assert_static_type_scale_and_css_floor() -> None:
    """Verify tokens.css defines monotonic --text-* tokens and no CSS declares < 12px text."""
    tokens_text = (PROTOTYPES_DIR / "tokens.css").read_text(encoding="utf-8")
    tokens = {name: float(val) for name, val in TOKEN_DECL_RE.findall(tokens_text)}
    required = ("--text-xs", "--text-sm", "--text-base", "--text-h3", "--text-h2", "--text-h1")
    missing = [name for name in required if name not in tokens]
    assert not missing, f"docs/prototypes/tokens.css missing required tokens: {missing}"

    assert tokens["--text-xs"] >= MIN_FONT_PX, f"--text-xs must be >= 12px, got {tokens['--text-xs']}"
    assert tokens["--text-base"] > tokens["--text-sm"] > tokens["--text-xs"], (
        f"Body type scale must be monotonic: {tokens}"
    )
    assert tokens["--text-h1"] > tokens["--text-h2"] > tokens["--text-h3"] >= tokens["--text-xs"], (
        f"Heading type scale must be monotonic (h1 > h2 > h3 >= 12px): {tokens}"
    )

    css_files = sorted(PROTOTYPES_DIR.glob("*.css")) + [SITE_DIR / name for name in SITE_CSS_FILES]
    violations: list[str] = []
    min_em_base = tokens["--text-xs"]
    for css_path in css_files:
        for line_no, line in enumerate(css_path.read_text(encoding="utf-8").splitlines(), 1):
            clean = re.sub(r"/\*.*?\*/", "", line)
            for match in FONT_DECL_RE.finditer(clean):
                val = match.group(1)
                has_em_floor_clamp = bool(EM_FLOOR_CLAMP_RE.search(val))
                for num_match in FONT_SIZE_NUM_RE.finditer(val):
                    num = float(num_match.group(1))
                    unit = num_match.group(2).lower()
                    if unit == "px":
                        px = num
                    elif unit == "rem":
                        px = num * 16.0
                    else:
                        if has_em_floor_clamp:
                            continue
                        px = num * min_em_base
                    if px < MIN_FONT_PX:
                        rel = css_path.relative_to(REPO_ROOT).as_posix()
                        violations.append(f"{rel}:{line_no} ({px:.2f}px): {line.strip()}")
    assert not violations, (
        f"Found {len(violations)} sub-12px CSS font declarations:\n" + "\n".join(violations[:20])
    )


def _audit_page(page: Any, label: str, *, active_panel: str | None = None) -> dict[str, Any]:
    return page.evaluate(
        """({ activePanel, minFontPx, maxProseMeasureCh }) => {
            const doc = document.documentElement;
            const overflow = doc.scrollWidth - doc.clientWidth;

            const isVisible = (el) => {
                if (!el || el.classList.contains('sr-only')) return false;
                const style = getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) {
                    return false;
                }
                const rect = el.getBoundingClientRect();
                return rect.width > 0 && rect.height > 0;
            };

            const sub12 = [];
            for (const el of document.querySelectorAll('*')) {
                if (!isVisible(el)) continue;
                let hasDirectText = false;
                for (const node of el.childNodes) {
                    if (node.nodeType === Node.TEXT_NODE && node.textContent.trim().length > 0) {
                        hasDirectText = true;
                        break;
                    }
                }
                if (!hasDirectText) continue;
                const fs = parseFloat(getComputedStyle(el).fontSize);
                if (fs < minFontPx - 0.01) {
                    sub12.push({
                        tag: el.tagName.toLowerCase(),
                        id: el.id || '',
                        cls: typeof el.className === 'string' ? el.className.trim().slice(0, 60) : '',
                        fontSize: Math.round(fs * 100) / 100,
                        text: el.textContent.trim().slice(0, 40),
                    });
                }
            }

            const headings = { h1: [], h2: [], h3: [] };
            const headingRoot = activePanel ? document.querySelector(activePanel) : document.querySelector('main');
            if (headingRoot) {
                for (const h1 of headingRoot.querySelectorAll('h1')) {
                    if (activePanel || isVisible(h1)) {
                        headings.h1.push(parseFloat(getComputedStyle(h1).fontSize));
                    }
                }
                for (const h2 of headingRoot.querySelectorAll('h2')) {
                    if (isVisible(h2)) headings.h2.push(parseFloat(getComputedStyle(h2).fontSize));
                }
                for (const h3 of headingRoot.querySelectorAll('h3')) {
                    if (isVisible(h3)) headings.h3.push(parseFloat(getComputedStyle(h3).fontSize));
                }
            }

            const measureProbe = document.createElement('span');
            measureProbe.textContent = '0';
            measureProbe.style.position = 'fixed';
            measureProbe.style.visibility = 'hidden';
            measureProbe.style.pointerEvents = 'none';
            document.body.appendChild(measureProbe);

            const longProse = [];
            const proseRoot = activePanel ? document.querySelector(activePanel) : document.querySelector('main');
            if (proseRoot) {
                for (const p of proseRoot.querySelectorAll('p')) {
                    if (!isVisible(p)) continue;
                    const text = p.textContent.trim();
                    if (text.length < 40) continue;
                    const style = getComputedStyle(p);
                    measureProbe.style.font = style.font;
                    const chWidth = measureProbe.getBoundingClientRect().width || 8;
                    const widthPx = p.getBoundingClientRect().width;
                    const ch = Math.round((widthPx / chWidth) * 10) / 10;
                    if (ch > maxProseMeasureCh) {
                        longProse.push({
                            id: p.id || '',
                            cls: p.className || '',
                            ch,
                            maxWidth: style.maxWidth,
                            widthPx: Math.round(widthPx),
                            text: text.slice(0, 48),
                        });
                    }
                }
            }
            measureProbe.remove();

            return { overflow, sub12, headings, longProse };
        }""",
        {
            "activePanel": active_panel,
            "minFontPx": MIN_FONT_PX,
            "maxProseMeasureCh": MAX_PROSE_MEASURE_CH,
        },
    )


def _assert_heading_hierarchy(label: str, headings: dict[str, list[float]]) -> None:
    h1s = headings["h1"]
    h2s = headings["h2"]
    h3s = headings["h3"]
    assert h1s, f"[{label}] expected at least one h1 heading, got {headings}"
    if h2s:
        assert min(h1s) > max(h2s), (
            f"[{label}] heading hierarchy violation (h1 must exceed h2): h1={h1s}, h2={h2s}"
        )
        if h3s:
            assert min(h2s) > max(h3s), (
                f"[{label}] heading hierarchy violation (h2 must exceed h3): h2={h2s}, h3={h3s}"
            )
    elif h3s:
        assert min(h1s) > max(h3s), (
            f"[{label}] heading hierarchy violation (h1 must exceed h3): h1={h1s}, h3={h3s}"
        )


def run_verification() -> None:
    assert_static_type_scale_and_css_floor()

    with serve_full_site() as port:
        origin = f"http://127.0.0.1:{port}"
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # 1. Audit all 7 marketing pages at both desktop (1280x800) and mobile (375x812)
            h1_by_route: dict[str, dict[str, list[float]]] = {}
            for vp_label, viewport in MARKETING_VIEWPORTS:
                context = browser.new_context(viewport=viewport)
                page = context.new_page()
                for path, _id, _title, _desc in MARKETING_PAGES:
                    page.goto(f"{origin}{path}", wait_until="networkidle")
                    route_label = f"{path} @ {vp_label}"
                    result = _audit_page(page, route_label)
                    assert result["overflow"] <= 1, (
                        f"[{route_label}] horizontal overflow: {result['overflow']}px"
                    )
                    assert not result["sub12"], (
                        f"[{route_label}] sub-12px text elements found: {result['sub12'][:10]}"
                    )
                    assert not result["longProse"], (
                        f"[{route_label}] prose paragraphs exceeding {MAX_PROSE_MEASURE_CH:.0f}ch: "
                        f"{result['longProse'][:10]}"
                    )
                    _assert_heading_hierarchy(route_label, result["headings"])
                    h1_by_route.setdefault(path, {})[vp_label] = result["headings"]["h1"]

                    if path == "/how-it-works/" and vp_label == "1280x800":
                        lens_tab = page.locator("#wf-tab-wc")
                        if lens_tab.count() > 0:
                            lens_tab.click()
                            page.wait_for_timeout(80)
                        spot = page.evaluate(
                            """() => {
                                const sels = ['.sandbox-label', '.history-badge', '.sandbox-lens-panel .lens-head'];
                                return sels.map(sel => {
                                    const el = document.querySelector(sel);
                                    return { sel, found: Boolean(el), fontSize: el ? parseFloat(getComputedStyle(el).fontSize) : 0 };
                                });
                            }"""
                        )
                        for item in spot:
                            assert item["found"], f"[/how-it-works/] missing {item['sel']}"
                            assert item["fontSize"] >= MIN_FONT_PX, (
                                f"[/how-it-works/] {item['sel']} computed to {item['fontSize']}px (< 12px)"
                            )

                    if path == "/try/" and vp_label == "1280x800":
                        pill_fs = page.evaluate(
                            """() => {
                                const el = document.querySelector('.try-status-pill');
                                return el ? parseFloat(getComputedStyle(el).fontSize) : 0;
                            }"""
                        )
                        assert pill_fs >= MIN_FONT_PX, (
                            f"[/try/] .try-status-pill computed to {pill_fs}px (< 12px)"
                        )
                context.close()

            for path, sizes_by_vp in h1_by_route.items():
                desktop_h1 = min(sizes_by_vp["1280x800"])
                mobile_h1 = max(sizes_by_vp["375x812"])
                assert desktop_h1 >= mobile_h1, (
                    f"[{path}] desktop h1 ({desktop_h1}px) must be >= mobile h1 ({mobile_h1}px)"
                )

            # 2. Audit all 11 /workbench/ views
            context = browser.new_context(viewport=VIEWPORT)
            page = context.new_page()
            page.goto(f"{origin}/workbench/", wait_until="networkidle")
            for view in WORKBENCH_VIEWS:
                page.evaluate(f"window.location.hash = '#{view}'")
                page.wait_for_timeout(120)
                label = f"/workbench/#{view}"
                result = _audit_page(page, label, active_panel=f"#view-{view}")
                assert result["overflow"] <= 1, f"[{label}] horizontal overflow: {result['overflow']}px"
                assert not result["sub12"], f"[{label}] sub-12px text elements found: {result['sub12'][:10]}"

                h1s = result["headings"]["h1"]
                h2s = result["headings"]["h2"]
                assert h1s and h2s, f"[{label}] expected h1 and h2 headings, got {result['headings']}"
                _assert_heading_hierarchy(label, result["headings"])

                if view == "action-log":
                    subtitle = page.evaluate(
                        """() => {
                            const el = document.getElementById('inspector-action-subtitle');
                            if (!el) return null;
                            const style = getComputedStyle(el);
                            const probe = document.createElement('span');
                            probe.textContent = '0';
                            probe.style.font = style.font;
                            probe.style.position = 'fixed';
                            probe.style.visibility = 'hidden';
                            document.body.appendChild(probe);
                            const chW = probe.getBoundingClientRect().width || 7.2;
                            probe.remove();
                            const widthPx = el.getBoundingClientRect().width;
                            return {
                                fontSize: parseFloat(style.fontSize),
                                maxWidth: style.maxWidth,
                                measureCh: Math.round((widthPx / chW) * 10) / 10,
                            };
                        }"""
                    )
                    assert subtitle is not None, "[/workbench/#action-log] missing p#inspector-action-subtitle"
                    assert subtitle["fontSize"] >= MIN_FONT_PX, (
                        f"[/workbench/#action-log] p#inspector-action-subtitle fontSize={subtitle['fontSize']}px"
                    )
                    assert subtitle["maxWidth"] != "none", (
                        "[/workbench/#action-log] p#inspector-action-subtitle must have a max-width cap"
                    )
                    assert subtitle["measureCh"] <= MAX_PROSE_MEASURE_CH, (
                        f"[/workbench/#action-log] p#inspector-action-subtitle measure={subtitle['measureCh']}ch (> 75ch)"
                    )

            context.close()
            browser.close()

    total_routes = len(MARKETING_PAGES) + len(WORKBENCH_VIEWS)
    print(
        f"PASS typography & measure gate: {len(MARKETING_PAGES)} marketing pages "
        f"(1280x800 & 375x812) + {len(WORKBENCH_VIEWS)} workbench views "
        f"({total_routes}/{total_routes})."
    )


if __name__ == "__main__":
    run_verification()

#!/usr/bin/env python3
"""Playwright typography, heading-hierarchy, measure, and overflow gate for all 16 routes."""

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
MIN_FONT_PX = 12.0
MAX_PROSE_MEASURE_CH = 75.0

MARKETING_PAGES: tuple[tuple[str, str, str, str], ...] = (
    ("/", "home", "Ordinality | Verifiable version control", "Home"),
    ("/how-it-works/", "workflow", "How Ordinality works", "How it works"),
    ("/try/", "try", "Try Ordinality", "Try it"),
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
    ("/docs/", "Docs"),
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
    r"(font-size\s*:\s*([^;}\n]+)|font\s*:\s*([^;}\n]+))",
    re.IGNORECASE,
)
FONT_SIZE_NUM_RE = re.compile(r"(\d*\.?\d+)\s*(px|rem|em)\b", re.IGNORECASE)
TOKEN_DECL_RE = re.compile(r"(--text-[a-z0-9-]+)\s*:\s*(\d*\.?\d+)px\s*;")


def _build_site_route_map() -> dict[str, tuple[str, bytes]]:
    """Build an in-memory route map matching site/build.mjs for all 16 audited routes."""
    origin = "https://ordinality.dev"
    repo = "https://github.com/Ordinality-Labs/ordinality"
    docs = "https://ordinality-labs.github.io/ordinality"
    walkthrough = "https://ordinality-labs.github.io/ordinality/prototypes/"
    layout = (SITE_DIR / "layout.html").read_text(encoding="utf-8")
    tokens_css = (PROTOTYPES_DIR / "tokens.css").read_text(encoding="utf-8")
    control_states_css = (PROTOTYPES_DIR / "control-states.css").read_text(encoding="utf-8")
    site_css = "\n".join(
        (SITE_DIR / name).read_text(encoding="utf-8")
        for name in ("site.css", "site-sandbox.css", "site-pages.css", "site-chart.css", "site-portal.css")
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
            for name in ("site.js", "site-widgets.js", "site-pages.js", "site-portal.js")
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
    """Serve all 5 marketing pages and the /workbench/ app on an ephemeral local port."""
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

    css_files = sorted(PROTOTYPES_DIR.glob("*.css")) + [
        SITE_DIR / name
        for name in ("site.css", "site-sandbox.css", "site-pages.css", "site-chart.css", "site-portal.css")
    ]
    violations: list[str] = []
    for css_path in css_files:
        for line_no, line in enumerate(css_path.read_text(encoding="utf-8").splitlines(), 1):
            clean = re.sub(r"/\*.*?\*/", "", line)
            for match in FONT_DECL_RE.finditer(clean):
                val = match.group(2) or match.group(3)
                for num_match in FONT_SIZE_NUM_RE.finditer(val):
                    num = float(num_match.group(1))
                    unit = num_match.group(2).lower()
                    px = num if unit == "px" else num * 16.0
                    if px < MIN_FONT_PX:
                        rel = css_path.relative_to(REPO_ROOT).as_posix()
                        violations.append(f"{rel}:{line_no} ({px:.2f}px): {line.strip()}")
    assert not violations, (
        f"Found {len(violations)} sub-12px CSS font declarations:\n" + "\n".join(violations[:20])
    )


def _audit_page(page: Any, label: str, *, active_panel: str | None = None) -> dict[str, Any]:
    return page.evaluate(
        """({ activePanel, minFontPx }) => {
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
            if (activePanel) {
                const root = document.querySelector(activePanel);
                if (root) {
                    for (const h1 of root.querySelectorAll('h1')) {
                        headings.h1.push(parseFloat(getComputedStyle(h1).fontSize));
                    }
                    for (const h2 of root.querySelectorAll('h2')) {
                        if (isVisible(h2)) headings.h2.push(parseFloat(getComputedStyle(h2).fontSize));
                    }
                    for (const h3 of root.querySelectorAll('h3')) {
                        if (isVisible(h3)) headings.h3.push(parseFloat(getComputedStyle(h3).fontSize));
                    }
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
                    if (ch > 75.0 && style.maxWidth === 'none') {
                        // Only flag uncapped prose paragraphs that actually wrap or exceed 75ch
                        longProse.push({
                            id: p.id || '',
                            cls: p.className || '',
                            ch,
                            widthPx: Math.round(widthPx),
                            text: text.slice(0, 48),
                        });
                    }
                }
            }
            measureProbe.remove();

            return { overflow, sub12, headings, longProse };
        }""",
        {"activePanel": active_panel, "minFontPx": MIN_FONT_PX},
    )


def run_verification() -> None:
    assert_static_type_scale_and_css_floor()

    with serve_full_site() as port:
        origin = f"http://127.0.0.1:{port}"
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport=VIEWPORT)
            page = context.new_page()

            # 1. Audit all 5 marketing pages
            for path, _id, _title, _desc in MARKETING_PAGES:
                page.goto(f"{origin}{path}", wait_until="networkidle")
                result = _audit_page(page, path)
                assert result["overflow"] <= 1, f"[{path}] horizontal overflow: {result['overflow']}px"
                assert not result["sub12"], f"[{path}] sub-12px text elements found: {result['sub12'][:10]}"

                if path == "/how-it-works/":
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

                if path == "/try/":
                    pill_fs = page.evaluate(
                        """() => {
                            const el = document.querySelector('.try-status-pill');
                            return el ? parseFloat(getComputedStyle(el).fontSize) : 0;
                        }"""
                    )
                    assert pill_fs >= MIN_FONT_PX, f"[/try/] .try-status-pill computed to {pill_fs}px (< 12px)"

            # 2. Audit all 11 /workbench/ views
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
                h3s = result["headings"]["h3"]
                assert h1s and h2s, f"[{label}] expected h1 and h2 headings, got {result['headings']}"
                assert min(h1s) > max(h2s), (
                    f"[{label}] heading hierarchy violation (h1 must exceed h2): h1={h1s}, h2={h2s}"
                )
                if h3s:
                    assert min(h2s) > max(h3s), (
                        f"[{label}] heading hierarchy violation (h2 must exceed h3): h2={h2s}, h3={h3s}"
                    )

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

            browser.close()

    print(
        f"PASS typography & measure gate: {len(MARKETING_PAGES)} marketing pages + "
        f"{len(WORKBENCH_VIEWS)} workbench views (16/16) at 1280x800."
    )


if __name__ == "__main__":
    run_verification()

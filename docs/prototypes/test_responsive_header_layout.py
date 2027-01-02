#!/usr/bin/env python3
"""Playwright audit for responsive header wrapping, scoped Repo Doctor inset, and mobile icon mode."""

from __future__ import annotations

from playwright.sync_api import Browser, Page, sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
    from docs.prototypes.test_workbench_lazy_boot_and_recovery import serve_built_worker
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes
    from test_workbench_lazy_boot_and_recovery import serve_built_worker

LAZY_GRID_SELECTORS: dict[str, str] = {
    "git-bridge": ".bridge-grid",
    "offline-proofs": ".proofs-grid",
    "rehearsal-matrix": ".rehearsal-grid",
    "agent-guardrails": ".agent-grid",
    "op-diff-evolog": ".opdiff-grid",
    "key-trust-blame": ".keytrust-grid",
    "hosted-policy-gates": ".hosted-grid",
}

ALL_VIEWS: tuple[str, ...] = (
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

HEADER_OVERLAP_JS = """() => {
    const header = document.querySelector('header.unified-header');
    if (!header) return { error: 'missing header.unified-header' };
    const hr = header.getBoundingClientRect();
    const els = Array.from(
        header.querySelectorAll('a[href], button, select, input, summary')
    ).filter((el) => {
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    });

    const items = els.map((el) => {
        const r = el.getBoundingClientRect();
        return {
            label: el.id ? `${el.tagName.toLowerCase()}#${el.id}` : `${el.tagName.toLowerCase()}.${(el.className || '').toString().trim().split(/\\s+/).join('.')}`,
            left: r.left,
            right: r.right,
            top: r.top,
            bottom: r.bottom,
            width: r.width,
            height: r.height,
        };
    });

    const overlaps = [];
    const eps = 0.5;
    for (let i = 0; i < items.length; i++) {
        for (let j = i + 1; j < items.length; j++) {
            const a = items[i];
            const b = items[j];
            const dx = Math.min(a.right, b.right) - Math.max(a.left, b.left);
            const dy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
            if (dx > eps && dy > eps) {
                overlaps.push({
                    a: a.label,
                    b: b.label,
                    dx: Math.round(dx * 10) / 10,
                    dy: Math.round(dy * 10) / 10,
                });
            }
        }
    }

    const rootStyle = window.getComputedStyle(document.documentElement);
    return {
        headerWidth: Math.round(hr.width),
        bodyWidth: Math.round(document.body.clientWidth),
        headerHeight: Math.round(hr.height),
        headerBottom: Math.round(hr.bottom),
        shellHeaderH: rootStyle.getPropertyValue('--shell-header-h').trim(),
        doctorDrawerTop: rootStyle.getPropertyValue('--doctor-drawer-top').trim(),
        controlCount: items.length,
        overlaps,
    };
}"""


def _assert_no_header_overlaps(page: Page, context: str) -> dict[str, object]:
    result = page.evaluate(HEADER_OVERLAP_JS)
    assert "error" not in result, f"{context}: {result}"
    assert result["controlCount"] >= 4, f"{context}: unexpectedly few visible header controls: {result}"
    assert not result["overlaps"], f"{context}: header control overlap(s) detected: {result['overlaps']}"
    return result


def _wait_for_view_ready(page: Page, view: str) -> None:
    """Wait until the target view panel is active and all lazy CSS links have loaded."""
    page.wait_for_function(
        """(viewId) => {
            const panel = document.getElementById(`view-${viewId}`);
            if (!panel || !panel.classList.contains('is-active')) return false;
            const links = Array.from(document.querySelectorAll('link[rel="stylesheet"]'));
            return links.every((link) => Boolean(link.sheet));
        }""",
        arg=view,
        timeout=10000,
    )
    page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")


def _assert_zero_overflow_across_views(
    browser: Browser,
    base_url: str,
    label_prefix: str,
    viewports: tuple[tuple[int, int], ...],
) -> None:
    """Assert zero horizontal overflow and responsive grid column counts across all 11 views."""
    for width, height in viewports:
        page = browser.new_page(viewport={"width": width, "height": height})
        for view in ALL_VIEWS:
            page.goto(f"{base_url}#{view}", wait_until="networkidle")
            _wait_for_view_ready(page, view)
            metrics = page.evaluate(
                """(gridSelector) => {
                    const doc = document.documentElement;
                    const grid = gridSelector ? document.querySelector(`.view-panel.is-active ${gridSelector}`) : null;
                    const cols = grid ? window.getComputedStyle(grid).gridTemplateColumns.trim() : null;
                    return {
                        scrollWidth: doc.scrollWidth,
                        innerWidth: window.innerWidth,
                        overflow: doc.scrollWidth - window.innerWidth,
                        gridColumns: cols,
                        gridTrackCount: cols && cols !== 'none' ? cols.split(/\\s+/).length : 0,
                    };
                }""",
                LAZY_GRID_SELECTORS.get(view),
            )
            assert metrics["scrollWidth"] <= metrics["innerWidth"] + 1, (
                f"{label_prefix} {width}x{height} #{view}: horizontal overflow detected: {metrics}"
            )
            if view in LAZY_GRID_SELECTORS:
                if width <= 960:
                    expected_tracks = 1
                elif view == "git-bridge" and width < 1200:
                    expected_tracks = 2
                else:
                    expected_tracks = 3
                assert metrics["gridTrackCount"] == expected_tracks, (
                    f"{label_prefix} {width}x{height} #{view}: expected {expected_tracks} grid track(s) "
                    f"for {LAZY_GRID_SELECTORS[view]}, got {metrics['gridColumns']!r}"
                )
        page.close()


def _assert_workbench_settings_popover_clearance(browser: Browser, workbench_url: str) -> None:
    """Assert #settings-popover clears sticky masthead and workbench sub-bar on desktop/mobile and stays scrollable on short viewports."""
    for width, height, expect_sticky in ((1280, 800, True), (375, 812, True), (1280, 360, False)):
        page = browser.new_page(viewport={"width": width, "height": height})
        page.goto(f"{workbench_url}#working-copy", wait_until="load")
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        page.locator("#toggle-settings-btn").click()
        page.wait_for_selector("#settings-popover.is-open", state="visible", timeout=5000)
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")

        geom = page.evaluate(
            """() => {
                const masthead = document.querySelector('header.masthead.sticky');
                const subbar = document.querySelector('.workbench-subbar.unified-header');
                const popover = document.getElementById('settings-popover');
                const heading = popover ? popover.querySelector('h2.section-label') : null;
                if (!masthead || !subbar || !popover || !heading) {
                    return { error: 'missing masthead, workbench sub-bar, settings-popover, or scope heading' };
                }
                const mr = masthead.getBoundingClientRect();
                const sr = subbar.getBoundingClientRect();
                const pr = popover.getBoundingClientRect();
                const hr = heading.getBoundingClientRect();
                const ms = window.getComputedStyle(masthead);
                const ps = window.getComputedStyle(popover);
                const cx = hr.left + hr.width / 2;
                const cy = hr.top + hr.height / 2;
                const hit = document.elementFromPoint(cx, cy);
                const subbarOverlapDx = Math.max(0, Math.min(sr.right, pr.right) - Math.max(sr.left, pr.left));
                const subbarOverlapDy = Math.max(0, Math.min(sr.bottom, pr.bottom) - Math.max(sr.top, pr.top));
                const toggleControls = {};
                for (const id of ['toggle-settings-btn', 'toggle-doctor-btn', 'toggle-cli-btn']) {
                    const btn = document.getElementById(id);
                    if (!btn) {
                        toggleControls[id] = { missing: true };
                        continue;
                    }
                    const br = btn.getBoundingClientRect();
                    const bx = br.left + br.width / 2;
                    const by = br.top + br.height / 2;
                    const btnHit = document.elementFromPoint(bx, by);
                    toggleControls[id] = {
                        hitPasses: Boolean(btnHit && (btnHit === btn || btn.contains(btnHit))),
                        hitId: btnHit ? (btnHit.id || null) : null,
                        hitTag: btnHit ? btnHit.tagName.toLowerCase() : null,
                        hitClass: btnHit ? String(btnHit.className || '') : null,
                    };
                }
                return {
                    mastheadPosition: ms.position,
                    mastheadZ: Number.parseInt(ms.zIndex || '0', 10),
                    popoverZ: Number.parseInt(ps.zIndex || '0', 10),
                    popoverOverflowY: ps.overflowY,
                    mastheadBottom: Math.round(mr.bottom * 10) / 10,
                    subbarBottom: Math.round(sr.bottom * 10) / 10,
                    popoverTop: Math.round(pr.top * 10) / 10,
                    popoverBottom: Math.round(pr.bottom * 10) / 10,
                    popoverLeft: Math.round(pr.left * 10) / 10,
                    popoverRight: Math.round(pr.right * 10) / 10,
                    overlapPx: Math.max(0, Math.round((mr.bottom - pr.top) * 10) / 10),
                    subbarOverlapPx:
                        subbarOverlapDx > 0 && subbarOverlapDy > 0
                            ? Math.round(subbarOverlapDy * 10) / 10
                            : 0,
                    headingHitPasses: Boolean(hit && (hit === heading || heading.contains(hit))),
                    hitTag: hit ? hit.tagName.toLowerCase() : null,
                    hitClass: hit ? String(hit.className || '') : null,
                    toggleControls,
                    innerWidth: window.innerWidth,
                    innerHeight: window.innerHeight,
                };
            }"""
        )
        assert "error" not in geom, f"worker-bundle {width}x{height} settings-popover: {geom}"
        assert geom["popoverZ"] > geom["mastheadZ"], (
            f"worker-bundle {width}x{height}: #settings-popover z-index ({geom['popoverZ']}) "
            f"must exceed masthead z-index ({geom['mastheadZ']}): {geom}"
        )
        assert geom["popoverLeft"] >= 0 and geom["popoverRight"] <= geom["innerWidth"] + 1, (
            f"worker-bundle {width}x{height}: #settings-popover overflows horizontally: {geom}"
        )
        assert geom["popoverBottom"] <= geom["innerHeight"] + 1, (
            f"worker-bundle {width}x{height}: #settings-popover clips below viewport: {geom}"
        )
        assert geom["headingHitPasses"], (
            f"worker-bundle {width}x{height}: scope heading hit test failed: {geom}"
        )
        if expect_sticky:
            assert geom["mastheadPosition"] == "sticky", (
                f"worker-bundle {width}x{height}: expected sticky masthead: {geom}"
            )
            assert geom["overlapPx"] == 0, (
                f"worker-bundle {width}x{height}: #settings-popover overlaps sticky masthead by {geom['overlapPx']}px: {geom}"
            )
            assert geom["subbarOverlapPx"] == 0, (
                f"worker-bundle {width}x{height}: #settings-popover overlaps .workbench-subbar.unified-header "
                f"by {geom['subbarOverlapPx']}px: {geom}"
            )
            for btn_id, ctrl in geom["toggleControls"].items():
                assert not ctrl.get("missing"), f"worker-bundle {width}x{height}: missing #{btn_id}: {geom}"
                assert ctrl["hitPasses"], (
                    f"worker-bundle {width}x{height}: #{btn_id} center hit-test blocked while #settings-popover open: {ctrl}"
                )
        else:
            assert geom["mastheadPosition"] == "static", (
                f"worker-bundle {width}x{height}: expected static masthead on short viewport: {geom}"
            )
            assert geom["popoverOverflowY"] == "auto", (
                f"worker-bundle {width}x{height}: expected scrollable #settings-popover: {geom}"
            )
        page.close()


def _assert_workbench_doctor_drawer_stacking(browser: Browser, workbench_url: str) -> None:
    """Assert #repo-doctor-drawer stacks above .workbench-subbar and below sticky masthead/settings popover on <=960px."""
    hit_check_js = """() => {
        const masthead = document.querySelector('header.masthead.sticky');
        const subbar = document.querySelector('.workbench-subbar.unified-header');
        const drawer = document.getElementById('repo-doctor-drawer');
        const closeBtn = document.getElementById('close-doctor-btn');
        const title = drawer ? drawer.querySelector('.doctor-drawer-head .section-label') : null;
        if (!masthead || !subbar || !drawer || !closeBtn || !title) {
            return { error: 'missing masthead, subbar, drawer, close button, or drawer title' };
        }
        const mr = masthead.getBoundingClientRect();
        const dr = drawer.getBoundingClientRect();
        const cr = closeBtn.getBoundingClientRect();
        const tr = title.getBoundingClientRect();
        const closeHit = document.elementFromPoint(cr.left + cr.width / 2, cr.top + cr.height / 2);
        const titleHit = document.elementFromPoint(tr.left + tr.width / 2, tr.top + tr.height / 2);
        return {
            mastheadZ: Number.parseInt(window.getComputedStyle(masthead).zIndex || '0', 10),
            subbarZ: Number.parseInt(window.getComputedStyle(subbar).zIndex || '0', 10),
            drawerZ: Number.parseInt(window.getComputedStyle(drawer).zIndex || '0', 10),
            mastheadBottom: Math.round(mr.bottom),
            drawerTop: Math.round(dr.top),
            scrollY: Math.round(window.scrollY),
            closeHitPasses: Boolean(closeHit && (closeHit === closeBtn || closeBtn.contains(closeHit))),
            closeHitId: closeHit ? (closeHit.id || null) : null,
            closeHitTag: closeHit ? closeHit.tagName.toLowerCase() : null,
            titleHitPasses: Boolean(titleHit && (titleHit === title || title.contains(titleHit))),
            titleHitId: titleHit ? (titleHit.id || null) : null,
            titleHitClass: titleHit ? String(titleHit.className || '') : null,
        };
    }"""

    for width, height in ((320, 568), (375, 812), (480, 800), (768, 1024)):
        page = browser.new_page(viewport={"width": width, "height": height})
        page.goto(f"{workbench_url}#working-copy", wait_until="load")
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")

        page.locator("#toggle-doctor-btn").click()
        page.wait_for_selector("#repo-doctor-drawer.is-open #close-doctor-btn", state="visible", timeout=5000)
        page.wait_for_function(
            """() => {
                const drawer = document.getElementById('repo-doctor-drawer');
                return Boolean(drawer && window.getComputedStyle(drawer).position === 'fixed');
            }""",
            timeout=5000,
        )
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")

        for label, scroll_y in (("top", 0), ("scrolled", 240)):
            if scroll_y > 0:
                page.evaluate("(y) => window.scrollTo(0, y)", scroll_y)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
            metrics = page.evaluate(hit_check_js)
            assert "error" not in metrics, f"worker-bundle {width}x{height} ({label}): {metrics}"
            assert metrics["subbarZ"] < metrics["drawerZ"] < metrics["mastheadZ"], (
                f"worker-bundle {width}x{height} ({label}): expected subbarZ < drawerZ < mastheadZ, got {metrics}"
            )
            assert abs(metrics["drawerTop"] - metrics["mastheadBottom"]) <= 1, (
                f"worker-bundle {width}x{height} ({label}): drawer not docked under sticky masthead: {metrics}"
            )
            assert metrics["closeHitPasses"], (
                f"worker-bundle {width}x{height} ({label}): #close-doctor-btn hit-test blocked: {metrics}"
            )
            assert metrics["titleHitPasses"], (
                f"worker-bundle {width}x{height} ({label}): .doctor-drawer-head .section-label hit-test blocked: {metrics}"
            )

        page.evaluate("() => window.scrollTo(0, 0)")
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")

        # Clicking #close-doctor-btn closes the drawer and restores focus to #toggle-doctor-btn.
        page.locator("#close-doctor-btn").click()
        page.wait_for_function(
            "() => !document.getElementById('repo-doctor-drawer')?.classList.contains('is-open')",
            timeout=5000,
        )
        active_id = page.evaluate("() => document.activeElement ? document.activeElement.id : null")
        assert active_id == "toggle-doctor-btn", (
            f"worker-bundle {width}x{height}: expected focus restored to #toggle-doctor-btn after closing drawer, got {active_id!r}"
        )
        page.close()

    # Edge case: #settings-popover (z-index 55) stays above #repo-doctor-drawer (z-index 45),
    # and resizing across the 960px breakpoint keeps --doctor-drawer-top synced.
    edge_page = browser.new_page(viewport={"width": 768, "height": 1024})
    edge_page.goto(f"{workbench_url}#working-copy", wait_until="load")
    edge_page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
    edge_page.locator("#toggle-doctor-btn").click()
    edge_page.wait_for_selector("#repo-doctor-drawer.is-open #close-doctor-btn", state="visible", timeout=5000)
    edge_page.wait_for_function(
        "() => window.getComputedStyle(document.getElementById('repo-doctor-drawer')).position === 'fixed'",
        timeout=5000,
    )
    z_order = edge_page.evaluate(
        """() => {
            const drawer = document.getElementById('repo-doctor-drawer');
            const popover = document.getElementById('settings-popover');
            return {
                drawerZ: Number.parseInt(window.getComputedStyle(drawer).zIndex || '0', 10),
                popoverZ: Number.parseInt(window.getComputedStyle(popover).zIndex || '0', 10),
            };
        }"""
    )
    assert z_order["popoverZ"] > z_order["drawerZ"], (
        f"worker-bundle 768x1024: expected #settings-popover z-index > #repo-doctor-drawer z-index, got {z_order}"
    )
    edge_page.set_viewport_size({"width": 1024, "height": 768})
    edge_page.wait_for_timeout(120)
    desktop_top = edge_page.evaluate(
        """() => {
            const masthead = document.querySelector('header.masthead');
            const drawer = document.getElementById('repo-doctor-drawer');
            return {
                mastheadBottom: Math.round(masthead.getBoundingClientRect().bottom),
                drawerTop: Math.round(drawer.getBoundingClientRect().top),
            };
        }"""
    )
    assert abs(desktop_top["drawerTop"] - desktop_top["mastheadBottom"]) <= 1, (
        f"worker-bundle resize 768->1024: drawer top did not sync to masthead bottom: {desktop_top}"
    )
    edge_page.set_viewport_size({"width": 375, "height": 812})
    edge_page.wait_for_timeout(120)
    mobile_top = edge_page.evaluate(
        """() => {
            const masthead = document.querySelector('header.masthead.sticky');
            const drawer = document.getElementById('repo-doctor-drawer');
            return {
                mastheadBottom: Math.round(masthead.getBoundingClientRect().bottom),
                drawerTop: Math.round(drawer.getBoundingClientRect().top),
            };
        }"""
    )
    assert abs(mobile_top["drawerTop"] - mobile_top["mastheadBottom"]) <= 1, (
        f"worker-bundle resize 1024->375: drawer top did not sync to masthead bottom: {mobile_top}"
    )
    edge_page.close()


def _assert_workbench_desktop_height_budget(browser: Browser, workbench_url: str) -> None:
    """Assert /workbench/ desktop views fit within window.innerHeight with zero outer vertical overflow."""
    view_containers = {
        "conflict-resolver": ".resolver-workbench",
        "action-log": ".al-workbench-grid",
        "offline-proofs": ".proofs-grid",
    }
    for width, height in ((1024, 768), (1280, 800), (1440, 900)):
        page = browser.new_page(viewport={"width": width, "height": height})
        for view, container_sel in view_containers.items():
            page.goto(f"{workbench_url}#{view}", wait_until="networkidle")
            _wait_for_view_ready(page, view)
            metrics = page.evaluate(
                """([viewId, sel]) => {
                    const doc = document.documentElement;
                    const container = document.querySelector(sel);
                    const footer = document.querySelector('footer.shell-footer-disclosure');
                    const cr = container ? container.getBoundingClientRect() : null;
                    const fr = footer ? footer.getBoundingClientRect() : null;
                    const extra = {};
                    if (viewId === 'conflict-resolver') {
                        for (const s of ['.rail-footer', '.resolver-right-footer']) {
                            const el = document.querySelector(s);
                            extra[s] = el ? Math.ceil(el.getBoundingClientRect().bottom) : null;
                        }
                    } else if (viewId === 'offline-proofs') {
                        extra['.card-footer'] = Array.from(
                            document.querySelectorAll('#view-offline-proofs .card-footer')
                        ).map((el) => Math.ceil(el.getBoundingClientRect().bottom));
                    }
                    return {
                        innerHeight: window.innerHeight,
                        scrollHeight: doc.scrollHeight,
                        containerBottom: cr ? Math.ceil(cr.bottom) : null,
                        footerBottom: fr ? Math.ceil(fr.bottom) : null,
                        footerHeight: fr ? Math.ceil(fr.height) : 0,
                        extra,
                    };
                }""",
                [view, container_sel],
            )
            assert metrics["scrollHeight"] <= metrics["innerHeight"], (
                f"worker-bundle {width}x{height} #{view}: outer vertical overflow: {metrics}"
            )
            assert metrics["containerBottom"] is not None and metrics["containerBottom"] <= metrics["innerHeight"], (
                f"worker-bundle {width}x{height} #{view}: {container_sel} extends below fold: {metrics}"
            )
            assert metrics["footerHeight"] > 0 and metrics["footerBottom"] <= metrics["innerHeight"], (
                f"worker-bundle {width}x{height} #{view}: footer extends below fold: {metrics}"
            )
            if view == "conflict-resolver":
                for sel in (".rail-footer", ".resolver-right-footer"):
                    bottom = metrics["extra"].get(sel)
                    assert bottom is not None and bottom <= metrics["innerHeight"], (
                        f"worker-bundle {width}x{height} #{view}: {sel} extends below fold: {metrics}"
                    )
            elif view == "offline-proofs":
                card_footers = metrics["extra"].get(".card-footer") or []
                assert card_footers and all(b <= metrics["innerHeight"] for b in card_footers), (
                    f"worker-bundle {width}x{height} #{view}: .card-footer extends below fold: {metrics}"
                )

        # Opening and closing Repo Doctor must preserve --desktop-view-h and 0px outer vertical overflow.
        page.goto(f"{workbench_url}#conflict-resolver", wait_until="networkidle")
        _wait_for_view_ready(page, "conflict-resolver")
        page.locator("#toggle-doctor-btn").click()
        page.wait_for_selector("#repo-doctor-drawer.is-open", state="visible", timeout=5000)
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        open_metrics = page.evaluate(
            """() => ({
                scrollHeight: document.documentElement.scrollHeight,
                innerHeight: window.innerHeight,
                inlineHeaderH: document.documentElement.style.getPropertyValue('--shell-header-h'),
                doctorDrawerTop: window.getComputedStyle(document.documentElement).getPropertyValue('--doctor-drawer-top').trim(),
            })"""
        )
        assert open_metrics["scrollHeight"] <= open_metrics["innerHeight"], (
            f"worker-bundle {width}x{height} repo-doctor open overflow: {open_metrics}"
        )
        assert open_metrics["inlineHeaderH"] == "", (
            f"worker-bundle {width}x{height} repo-doctor overwrote --shell-header-h: {open_metrics}"
        )
        assert open_metrics["doctorDrawerTop"] == "65px", (
            f"worker-bundle {width}x{height} repo-doctor --doctor-drawer-top != 65px: {open_metrics}"
        )
        page.locator("#close-doctor-btn").click()
        page.wait_for_selector("#repo-doctor-drawer.is-open", state="hidden", timeout=5000)
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        closed_metrics = page.evaluate(
            """() => ({
                scrollHeight: document.documentElement.scrollHeight,
                innerHeight: window.innerHeight,
            })"""
        )
        assert closed_metrics["scrollHeight"] <= closed_metrics["innerHeight"], (
            f"worker-bundle {width}x{height} repo-doctor closed overflow: {closed_metrics}"
        )
        page.close()


def run_suite() -> None:
    with serve_prototypes() as port:
        base_url = f"http://127.0.0.1:{port}/index.html"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()

            # 1. Mobile widths (320px, 356px, 375px): compact 32x32 doctor icon & positive wordmark clearance.
            for width, height in ((320, 640), (356, 640), (375, 812)):
                page = browser.new_page(viewport={"width": width, "height": height})
                page.goto(f"{base_url}#working-copy", wait_until="load")
                _assert_no_header_overlaps(page, f"mobile {width}x{height} #working-copy")

                mobile_info = page.evaluate(
                    """() => {
                        const brand = document.querySelector('a.wordmark.brand');
                        const cliBtn = document.getElementById('toggle-cli-btn');
                        const docBtn = document.getElementById('toggle-doctor-btn');
                        const docSpan = docBtn ? docBtn.querySelector('span') : null;
                        const br = brand.getBoundingClientRect();
                        const cr = cliBtn.getBoundingClientRect();
                        const dr = docBtn.getBoundingClientRect();
                        return {
                            clearance: Math.round((cr.left - br.right) * 10) / 10,
                            docWidth: Math.round(dr.width),
                            docHeight: Math.round(dr.height),
                            spanDisplay: docSpan ? window.getComputedStyle(docSpan).display : null,
                            ariaLabel: docBtn.getAttribute('aria-label') || '',
                            title: docBtn.getAttribute('title') || '',
                        };
                    }"""
                )
                assert mobile_info["clearance"] > 0, (
                    f"mobile {width}x{height}: wordmark collides with #toggle-cli-btn: {mobile_info}"
                )
                assert mobile_info["docWidth"] == 32 and mobile_info["docHeight"] == 32, (
                    f"mobile {width}x{height}: expected 32x32 #toggle-doctor-btn: {mobile_info}"
                )
                assert mobile_info["spanDisplay"] == "none", (
                    f"mobile {width}x{height}: expected hidden label span on #toggle-doctor-btn: {mobile_info}"
                )
                assert "Repo Doctor" in mobile_info["ariaLabel"], f"missing aria-label: {mobile_info}"
                assert "Repo Doctor" in mobile_info["title"], f"missing title: {mobile_info}"

                # Keyboard focus and activation remain intact on mobile.
                page.locator("#toggle-doctor-btn").focus()
                assert page.evaluate("() => document.activeElement && document.activeElement.id") == "toggle-doctor-btn"
                page.close()

            # 2. Narrow desktop widths (961px, 1024px, 1100px, 1113px) and wide desktop (1280px, 1440px):
            # zero header overlap, height budget, unclipped default command input, and compact two-row header.
            for width, height in (
                (961, 768),
                (1024, 768),
                (1100, 800),
                (1113, 768),
                (1280, 800),
                (1440, 900),
            ):
                page = browser.new_page(viewport={"width": width, "height": height})
                for view in ALL_VIEWS:
                    page.goto(f"{base_url}#{view}", wait_until="load")
                    page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                    info = _assert_no_header_overlaps(page, f"desktop {width}x{height} #{view}")
                    assert info["headerWidth"] == info["bodyWidth"] and 0 <= width - info["bodyWidth"] <= 20, (
                        f"desktop {width}x{height} #{view}: header width {info['headerWidth']} != bodyWidth {info['bodyWidth']} (viewport {width})"
                    )
                    header_h_px = int(str(info["shellHeaderH"]).replace("px", "") or "0")
                    assert abs(header_h_px - int(info["headerHeight"])) <= 2, (
                        f"desktop {width}x{height} #{view}: --shell-header-h ({info['shellHeaderH']}) != headerHeight ({info['headerHeight']})"
                    )
                    if width >= 1024:
                        assert int(info["headerHeight"]) < 96, (
                            f"desktop {width}x{height} #{view}: expected compact two-row header < 96px, got {info['headerHeight']}px"
                        )
                        cmd_metrics = page.evaluate(
                            """() => {
                                const inp = document.getElementById('command-palette-input');
                                return inp ? {
                                    value: inp.value,
                                    clientWidth: inp.clientWidth,
                                    scrollWidth: inp.scrollWidth,
                                } : null;
                            }"""
                        )
                        assert cmd_metrics is not None, f"desktop {width}x{height} #{view}: missing #command-palette-input"
                        assert cmd_metrics["clientWidth"] >= cmd_metrics["scrollWidth"], (
                            f"desktop {width}x{height} #{view}: command input clipped ({cmd_metrics})"
                        )
                    budget = page.evaluate(
                        """() => {
                            const shell = document.querySelector('.app-shell');
                            const main = document.querySelector('.app-shell > main');
                            const footer = document.querySelector('footer.shell-footer-disclosure');
                            const mr = main ? main.getBoundingClientRect() : null;
                            const fr = footer ? footer.getBoundingClientRect() : null;
                            const sr = shell ? shell.getBoundingClientRect() : null;
                            return {
                                shellHeight: sr ? Math.ceil(sr.height) : null,
                                mainBottom: mr ? Math.floor(mr.bottom) : null,
                                footerTop: fr ? Math.ceil(fr.top) : null,
                                footerHeight: fr ? Math.ceil(fr.height) : 0,
                                docScrollWidth: document.documentElement.scrollWidth,
                            };
                        }"""
                    )
                    assert budget["shellHeight"] is not None and budget["shellHeight"] >= height, (
                        f"desktop {width}x{height} #{view}: app-shell shorter than viewport {budget}"
                    )
                    assert budget["docScrollWidth"] <= width, (
                        f"desktop {width}x{height} #{view}: horizontal overflow {budget}"
                    )
                    assert budget["footerHeight"] > 0 and budget["footerTop"] >= budget["mainBottom"] - 1, (
                        f"desktop {width}x{height} #{view}: footer overlaps main or missing: {budget}"
                    )
                page.close()

            # 3. Repo Doctor drawer open at 1280x800 and 1024x768 across all 11 views.
            for width, height in ((1280, 800), (1024, 768)):
                page = browser.new_page(viewport={"width": width, "height": height})
                for view in ALL_VIEWS:
                    page.goto(f"{base_url}#{view}", wait_until="load")
                    if not page.locator("#repo-doctor-drawer.is-open").is_visible():
                        page.locator("#toggle-doctor-btn").click()
                    page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                    assert page.locator("#repo-doctor-drawer.is-open").is_visible()
                    info = _assert_no_header_overlaps(page, f"drawer-open {width}x{height} #{view}")
                    assert info["headerWidth"] == info["bodyWidth"] and 0 <= width - info["bodyWidth"] <= 20, (
                        f"drawer-open {width}x{height} #{view}: header shrunk to {info['headerWidth']}px (bodyWidth {info['bodyWidth']}px)"
                    )
                    drawer_geom = page.evaluate(
                        """() => {
                            const header = document.querySelector('header.unified-header');
                            const drawer = document.getElementById('repo-doctor-drawer');
                            const main = document.querySelector('.app-shell > main');
                            const footer = document.querySelector('.app-shell > footer.shell-footer-disclosure');
                            const hr = header.getBoundingClientRect();
                            const dr = drawer.getBoundingClientRect();
                            return {
                                headerBottom: Math.round(hr.bottom),
                                drawerTop: Math.round(dr.top),
                                drawerWidth: Math.round(dr.width),
                                mainPaddingRight: window.getComputedStyle(main).paddingRight,
                                footerPaddingRight: window.getComputedStyle(footer).paddingRight,
                            };
                        }"""
                    )
                    assert abs(drawer_geom["drawerTop"] - drawer_geom["headerBottom"]) <= 1, (
                        f"drawer-open {width}x{height} #{view}: drawer not docked under header: {drawer_geom}"
                    )
                    assert drawer_geom["mainPaddingRight"] == "300px", (
                        f"drawer-open {width}x{height} #{view}: expected main padding-right 300px: {drawer_geom}"
                    )
                    assert drawer_geom["footerPaddingRight"] in ("300px", "316px"), (
                        f"drawer-open {width}x{height} #{view}: expected footer right inset >= 300px: {drawer_geom}"
                    )
                page.close()

            # 4. Dynamic viewport resize updates --doctor-drawer-top and --shell-header-h cleanly.
            resize_page = browser.new_page(viewport={"width": 1280, "height": 800})
            resize_page.goto(f"{base_url}#working-copy", wait_until="load")
            resize_page.locator("#toggle-doctor-btn").click()
            for next_w, next_h in ((1024, 768), (961, 768), (1280, 800)):
                resize_page.set_viewport_size({"width": next_w, "height": next_h})
                resize_page.wait_for_timeout(120)
                info = _assert_no_header_overlaps(resize_page, f"resize->{next_w}x{next_h}")
                drawer_top = resize_page.evaluate(
                    "() => Math.round(document.getElementById('repo-doctor-drawer').getBoundingClientRect().top)"
                )
                assert abs(drawer_top - int(info["headerBottom"])) <= 1, (
                    f"resize->{next_w}x{next_h}: drawer top {drawer_top} != header bottom {info['headerBottom']}"
                )
            resize_page.close()

            # 5. Conflict Resolver .file-header wraps cleanly at 1024x768 without clipping chip or hunk controls,
            #    and preserves single-row alignment on wide desktop (1440x900).
            resolver_page = browser.new_page(viewport={"width": 1024, "height": 768})
            resolver_page.goto(f"{base_url}#conflict-resolver", wait_until="load")
            resolver_page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
            file_header_js = """(selectors) => {
                const header = document.querySelector('#view-conflict-resolver .file-header');
                const left = header ? header.querySelector('.file-header-left') : null;
                const right = header ? header.querySelector('.file-header-right') : null;
                if (!header || !left || !right) return { error: 'missing .file-header structure' };
                const hr = header.getBoundingClientRect();
                const items = {};
                for (const sel of selectors) {
                    const el = header.querySelector(sel);
                    if (!el) {
                        items[sel] = { missing: true };
                        continue;
                    }
                    const r = el.getBoundingClientRect();
                    items[sel] = {
                        clientWidth: el.clientWidth,
                        scrollWidth: el.scrollWidth,
                        withinHeader: r.left >= hr.left - 1 && r.right <= hr.right + 1,
                    };
                }
                return {
                    headerClientWidth: header.clientWidth,
                    headerScrollWidth: header.scrollWidth,
                    docOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                    leftTop: Math.round(left.getBoundingClientRect().top),
                    rightTop: Math.round(right.getBoundingClientRect().top),
                    items,
                };
            }"""
            base_selectors = [
                "#resolver-file-path",
                ".code-chip",
                "#resolver-hunk-indicator",
                "#resolver-hunk-lines",
                "#prev-hunk-btn",
                "#next-hunk-btn",
                "#diff-sync-scroll-btn",
                "#diff-wrap-btn",
            ]
            metrics_1024 = resolver_page.evaluate(file_header_js, base_selectors)
            assert "error" not in metrics_1024, f"1024x768 #conflict-resolver: {metrics_1024}"
            assert metrics_1024["headerScrollWidth"] <= metrics_1024["headerClientWidth"], (
                f"1024x768 #conflict-resolver: .file-header horizontal overflow: {metrics_1024}"
            )
            assert not metrics_1024["docOverflow"], (
                f"1024x768 #conflict-resolver: document horizontal overflow: {metrics_1024}"
            )
            for sel, item in metrics_1024["items"].items():
                assert not item.get("missing"), f"1024x768 #conflict-resolver: missing {sel}"
                assert item["clientWidth"] >= item["scrollWidth"], (
                    f"1024x768 #conflict-resolver: {sel} clipped ({item})"
                )
                assert item["withinHeader"], f"1024x768 #conflict-resolver: {sel} overflows .file-header ({item})"

            # Collapsing the right proof rail exposes #expand-proof-rail-btn without clipping any header control.
            collapse_btn = resolver_page.locator("#collapse-proof-rail-btn")
            if collapse_btn.is_visible():
                collapse_btn.click()
                resolver_page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                metrics_collapsed = resolver_page.evaluate(
                    file_header_js, base_selectors + ["#expand-proof-rail-btn"]
                )
                assert metrics_collapsed["headerScrollWidth"] <= metrics_collapsed["headerClientWidth"], (
                    f"1024x768 #conflict-resolver (proof collapsed): .file-header overflow: {metrics_collapsed}"
                )
                for sel, item in metrics_collapsed["items"].items():
                    assert item["clientWidth"] >= item["scrollWidth"], (
                        f"1024x768 #conflict-resolver (proof collapsed): {sel} clipped ({item})"
                    )
                    assert item["withinHeader"], (
                        f"1024x768 #conflict-resolver (proof collapsed): {sel} overflows .file-header ({item})"
                    )

            # Wide desktop (1440x900) preserves the single-row header layout.
            resolver_page.set_viewport_size({"width": 1440, "height": 900})
            resolver_page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
            metrics_1440 = resolver_page.evaluate(file_header_js, base_selectors)
            assert abs(metrics_1440["leftTop"] - metrics_1440["rightTop"]) <= 4, (
                f"1440x900 #conflict-resolver: expected single-row .file-header, got {metrics_1440}"
            )
            resolver_page.close()

            # 6. Standalone and Worker-bundled /workbench/ zero-overflow & lazy CSS grid collapse parity.
            responsive_viewports = ((320, 640), (375, 812), (768, 1024), (960, 800), (961, 800))
            _assert_zero_overflow_across_views(browser, base_url, "standalone", responsive_viewports)
            with serve_built_worker() as worker_port:
                worker_workbench_url = f"http://127.0.0.1:{worker_port}/workbench/"
                _assert_zero_overflow_across_views(
                    browser, worker_workbench_url, "worker-bundle", responsive_viewports
                )
                _assert_workbench_settings_popover_clearance(browser, worker_workbench_url)
                _assert_workbench_doctor_drawer_stacking(browser, worker_workbench_url)
                _assert_workbench_desktop_height_budget(browser, worker_workbench_url)

            browser.close()


if __name__ == "__main__":
    run_suite()
    print("PASS: responsive header wrapping, scoped Repo Doctor inset, and mobile compact icon verified.")

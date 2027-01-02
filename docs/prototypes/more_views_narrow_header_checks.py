#!/usr/bin/env python3
"""Narrow-desktop (961px-1200px) More Views summary width and tooltip regression checks."""

from __future__ import annotations

from playwright.sync_api import Browser, Page

SECONDARY_VIEW_LABELS: tuple[tuple[str, str], ...] = (
    ("rehearsal-matrix", "Rehearsal Matrix"),
    ("agent-guardrails", "Agent Guardrails"),
    ("op-diff-evolog", "Op Diff & Evolog"),
    ("key-trust-blame", "Key Trust & Blame"),
    ("hosted-policy-gates", "Hosted Policy"),
)

_HEADER_METRICS_JS = """() => {
    const header = document.querySelector('.unified-header');
    const row2 = document.querySelector('.unified-header .header-row-2');
    const summary = document.querySelector('.unified-header .more-views-summary');
    const syncedTag = document.getElementById('synced-workspace-tag');
    if (!header || !row2 || !summary || !syncedTag) {
        return { error: 'missing header, row2, more-views-summary, or synced-workspace-tag' };
    }
    const els = Array.from(
        header.querySelectorAll('a[href], button, select, input, summary, #synced-workspace-tag')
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
                overlaps.push({ a: a.label, b: b.label, dx: Math.round(dx * 10) / 10, dy: Math.round(dy * 10) / 10 });
            }
        }
    }
    const sr = summary.getBoundingClientRect();
    const tr = syncedTag.getBoundingClientRect();
    const r2 = row2.getBoundingClientRect();
    return {
        text: (summary.textContent || '').trim(),
        title: summary.getAttribute('title'),
        clientWidth: summary.clientWidth,
        scrollWidth: summary.scrollWidth,
        summaryRight: Math.round(sr.right),
        syncedLeft: Math.round(tr.left),
        row2Height: Math.round(r2.height),
        headerHeight: Math.round(header.getBoundingClientRect().height),
        overlaps,
    };
}"""


def _attach_error_listeners(page: Page, console_errors: list[str], page_errors: list[str]) -> None:
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.on("pageerror", lambda err: page_errors.append(str(err)))


def _assert_primary_tab_resets_summary(page: Page, context: str) -> None:
    page.locator('.primary-nav > .nav-tab[data-view="working-copy"]').click()
    metrics = page.evaluate(_HEADER_METRICS_JS)
    assert "error" not in metrics, f"{context}: {metrics}"
    assert metrics["text"] == "More Views", f"{context}: expected 'More Views', got {metrics['text']!r}"
    assert metrics["title"] is None, f"{context}: expected title removed on primary tab, got {metrics['title']!r}"


def verify_narrow_desktop_more_views_header(
    browser: Browser,
    port: int,
    console_errors: list[str],
    page_errors: list[str],
) -> None:
    """Verify full More Views labels, zero overlap, and title tooltip sync across 961px-1200px."""
    # 1. Verify all five secondary views at 1200x768 (standalone header) and 1024x768 (workbench header without standalone doc links)
    for width, height, hide_doc_links in ((1200, 768, False), (1024, 768, True)):
        page = browser.new_page(viewport={"width": width, "height": height})
        _attach_error_listeners(page, console_errors, page_errors)
        page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")
        if hide_doc_links:
            page.add_style_tag(content=".header-doc-links a { display: none; }")
        for view_name, view_label in SECONDARY_VIEW_LABELS:
            page.goto(f"http://127.0.0.1:{port}/index.html#{view_name}", wait_until="load")
            if hide_doc_links:
                page.add_style_tag(content=".header-doc-links a { display: none; }")
            metrics = page.evaluate(_HEADER_METRICS_JS)
            ctx = f"{width}x{height} #{view_name}"
            expected_label = f"More Views: {view_label}"
            assert "error" not in metrics, f"{ctx}: {metrics}"
            assert metrics["text"] == expected_label, f"{ctx}: unexpected summary text {metrics['text']!r}"
            assert metrics["title"] == expected_label, f"{ctx}: expected title {expected_label!r}, got {metrics['title']!r}"
            assert metrics["scrollWidth"] <= metrics["clientWidth"], (
                f"{ctx}: More Views summary clipped ({metrics['clientWidth']}px < {metrics['scrollWidth']}px)"
            )
            assert not metrics["overlaps"], f"{ctx}: header overlap detected: {metrics['overlaps']}"
            assert metrics["row2Height"] <= 44, f"{ctx}: header-row-2 wrapped (height={metrics['row2Height']}px)"
            assert metrics["summaryRight"] <= metrics["syncedLeft"], (
                f"{ctx}: summary right ({metrics['summaryRight']}) overlaps synced tag left ({metrics['syncedLeft']})"
            )
        _assert_primary_tab_resets_summary(page, f"{width}x{height} reset to working-copy")
        page.close()

    # 2. Verify 961x768 edge case with a long workspace name and unread .nav-impact-badge
    page = browser.new_page(viewport={"width": 961, "height": 768})
    _attach_error_listeners(page, console_errors, page_errors)
    page.goto(f"http://127.0.0.1:{port}/index.html#agent-guardrails", wait_until="load")
    page.add_style_tag(content=".header-doc-links a { display: none; }")
    page.evaluate(
        """() => {
            const tag = document.getElementById('synced-workspace-tag');
            if (tag) tag.textContent = 'Synced: ws release-candidate-auth-v2 (#4091)';
            const summary = document.querySelector('#more-views-menu > .more-views-summary');
            if (summary && !summary.querySelector('.nav-impact-badge')) {
                const badge = document.createElement('span');
                badge.className = 'nav-impact-badge';
                badge.textContent = '3';
                summary.appendChild(badge);
            }
        }"""
    )
    metrics = page.evaluate(_HEADER_METRICS_JS)
    ctx = "961x768 #agent-guardrails long-ws+badge"
    assert "error" not in metrics, f"{ctx}: {metrics}"
    assert metrics["title"] == "More Views: Agent Guardrails", f"{ctx}: unexpected title {metrics['title']!r}"
    assert not metrics["overlaps"], f"{ctx}: header overlap detected: {metrics['overlaps']}"
    assert metrics["row2Height"] <= 44, f"{ctx}: header-row-2 wrapped (height={metrics['row2Height']}px)"
    assert metrics["summaryRight"] <= metrics["syncedLeft"], (
        f"{ctx}: summary right ({metrics['summaryRight']}) overlaps synced tag left ({metrics['syncedLeft']})"
    )
    _assert_primary_tab_resets_summary(page, "961x768 reset to working-copy")
    page.close()

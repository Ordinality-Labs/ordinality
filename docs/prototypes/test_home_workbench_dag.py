#!/usr/bin/env python3
"""DAG zoom, 200% text resize, and 320px keyboard-scroll checks for Home.html."""

from __future__ import annotations

from pathlib import Path


def verify_dag_zoom_resize_and_keyboard_scroll(
    browser, port: int, screenshots_dir: Path | None
) -> None:
    # 1. Measure 1280x800 baseline and verify 200% root text resize (WCAG 2.2 SC 1.4.4)
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

    baseline = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const tooltipText = document.querySelector('#dag-tooltip-text');
            const bodyFontSize = parseFloat(window.getComputedStyle(document.body).fontSize);
            return {
                pageOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                bodyFontSize,
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                svgRect: svg.getBoundingClientRect(),
                labelHeight: label.getBoundingClientRect().height,
                tooltipTextHeight: tooltipText.getBoundingClientRect().height,
            };
        }"""
    )
    assert not baseline["pageOverflow"], "Home.html has horizontal overflow at 1280x800"
    assert abs(baseline["bodyFontSize"] - 13.0) <= 0.2, (
        f"Expected 13px effective body font size at 16px root, got {baseline['bodyFontSize']}"
    )
    assert baseline["containerScrollWidth"] <= baseline["containerClientWidth"], (
        f"Expected .svg-dag-container to fit without horizontal scroll at 1280x800, got {baseline}"
    )

    # Apply 200% root text resize and verify DAG SVG + text scale uniformly without clipping
    page.evaluate("() => { document.documentElement.style.fontSize = '200%'; }")
    resized = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const svgRect = svg.getBoundingClientRect();
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const labelRect = label.getBoundingClientRect();
            const tooltip = document.querySelector('#dag-tooltip');
            const tooltipRect = tooltip.getBoundingClientRect();
            const tooltipText = document.querySelector('#dag-tooltip-text');
            const tooltipTextRect = tooltipText.getBoundingClientRect();
            return {
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                svgWidth: svgRect.width,
                svgHeight: svgRect.height,
                labelHeight: labelRect.height,
                tooltipTextHeight: tooltipTextRect.height,
                labelInsideSvg:
                    labelRect.top >= svgRect.top - 1 &&
                    labelRect.bottom <= svgRect.bottom + 1 &&
                    labelRect.left >= svgRect.left - 1 &&
                    labelRect.right <= svgRect.right + 1,
                tooltipInsideSvg:
                    tooltipRect.top >= svgRect.top - 1 &&
                    tooltipRect.bottom <= svgRect.bottom + 1 &&
                    tooltipRect.left >= svgRect.left - 1 &&
                    tooltipRect.right <= svgRect.right + 1,
                tooltipTextInsideTooltip:
                    tooltipTextRect.left >= tooltipRect.left - 1 &&
                    tooltipTextRect.right <= tooltipRect.right + 1 &&
                    tooltipTextRect.top >= tooltipRect.top - 1 &&
                    tooltipTextRect.bottom <= tooltipRect.bottom + 1,
            };
        }"""
    )
    assert resized["containerScrollWidth"] > resized["containerClientWidth"], (
        f"Expected .svg-dag-container to scroll horizontally at 200% text resize, got {resized}"
    )
    assert abs(resized["svgWidth"] - 2304) <= 2 and abs(resized["svgHeight"] - 260) <= 2, (
        f"Expected #dag-svg to scale to ~2304x260px at 200% text resize, got {resized}"
    )
    assert resized["labelHeight"] >= baseline["labelHeight"] * 1.85, (
        f"Expected .dag-label height to roughly double at 200% text resize: "
        f"baseline={baseline['labelHeight']}, resized={resized['labelHeight']}"
    )
    assert resized["tooltipTextHeight"] >= baseline["tooltipTextHeight"] * 1.85, (
        f"Expected #dag-tooltip-text height to roughly double at 200% text resize: "
        f"baseline={baseline['tooltipTextHeight']}, resized={resized['tooltipTextHeight']}"
    )
    assert resized["labelInsideSvg"], f".dag-label clipped outside #dag-svg at 200% text resize: {resized}"
    assert resized["tooltipInsideSvg"], f"#dag-tooltip clipped outside #dag-svg at 200% text resize: {resized}"
    assert resized["tooltipTextInsideTooltip"], (
        f"#dag-tooltip-text clipped outside #dag-tooltip at 200% text resize: {resized}"
    )

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator("#timeline-scrubber").dispatch_event("input")
        page.locator(".action-graph-timeline").scroll_into_view_if_needed()
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        page.locator(".action-graph-timeline").screenshot(
            path=str(screenshots_dir / "home-workbench-dag-200pct-text.png")
        )

    assert not console_errors, f"200% text resize console errors: {console_errors}"
    assert not page_errors, f"200% text resize page errors: {page_errors}"
    page.close()

    # 2. Verify 320x600 reflow (400% zoom), keyboard scrolling, and active-node scroll-into-view
    page = browser.new_page(viewport={"width": 320, "height": 600})
    page_errors = []
    console_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

    narrow = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const node = document.querySelector('.dag-node.is-selected');
            return {
                pageOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                windowScrollY: window.scrollY,
                tabIndex: container.getAttribute('tabindex'),
                role: container.getAttribute('role'),
                ariaLabel: container.getAttribute('aria-label'),
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                containerScrollLeft: container.scrollLeft,
                svgWidth: svg.getBoundingClientRect().width,
                svgHeight: svg.getBoundingClientRect().height,
                labelHeight: label.getBoundingClientRect().height,
                nodeHeight: node.getBoundingClientRect().height,
            };
        }"""
    )
    assert not narrow["pageOverflow"], f"Home.html has outer horizontal overflow at 320x600: {narrow}"
    assert narrow["windowScrollY"] == 0, f"Initial load should not vertically scroll page at 320x600: {narrow}"
    assert narrow["tabIndex"] == "0", f"Expected tabindex='0' on .svg-dag-container, got {narrow}"
    assert narrow["role"] == "region", f"Expected role='region' on .svg-dag-container, got {narrow}"
    assert narrow["ariaLabel"] == "Revision Action Graph timeline", (
        f"Expected aria-label='Revision Action Graph timeline', got {narrow}"
    )
    assert narrow["containerScrollWidth"] > narrow["containerClientWidth"], (
        f"Expected .svg-dag-container to scroll horizontally at 320x600, got {narrow}"
    )
    assert narrow["labelHeight"] >= 10.0, (
        f"Expected .dag-label height >= 10px at 320x600, got {narrow['labelHeight']}"
    )
    assert narrow["nodeHeight"] >= 40.0, (
        f"Expected .dag-node height >= 40px at 320x600, got {narrow['nodeHeight']}"
    )

    # Keyboard focus ring and Left/Right arrow scrolling on .svg-dag-container
    dag_container = page.locator(".svg-dag-container")
    dag_container.scroll_into_view_if_needed()
    # Tab from the last focusable element before .svg-dag-container so :focus-visible triggers
    page.locator(".ord-verb-btn").last.focus()
    for _ in range(15):
        page.keyboard.press("Tab")
        is_container = page.evaluate(
            "() => document.activeElement === document.querySelector('.svg-dag-container')"
        )
        if is_container:
            break
    focus_style = page.evaluate(
        """() => {
            const active = document.activeElement;
            const style = window.getComputedStyle(active);
            return {
                isContainer: active === document.querySelector('.svg-dag-container'),
                outlineStyle: style.outlineStyle,
                outlineWidth: style.outlineWidth,
                outlineColor: style.outlineColor,
            };
        }"""
    )
    assert focus_style["isContainer"], f"Expected Tab to focus .svg-dag-container, got {focus_style}"
    assert focus_style["outlineStyle"] == "solid" and focus_style["outlineWidth"] == "2px", (
        f"Expected 2px solid focus ring on .svg-dag-container, got {focus_style}"
    )
    assert focus_style["outlineColor"] == "rgb(33, 81, 218)", (
        f"Expected #2151DA focus ring on .svg-dag-container, got {focus_style}"
    )

    scroll_before = dag_container.evaluate("el => el.scrollLeft")
    page.keyboard.press("ArrowLeft")
    page.wait_for_function(
        "(prev) => document.querySelector('.svg-dag-container').scrollLeft < prev",
        arg=scroll_before,
        timeout=3000,
    )
    page.wait_for_timeout(300)
    scroll_after_left = dag_container.evaluate("el => el.scrollLeft")
    assert scroll_after_left < scroll_before, (
        f"Expected ArrowLeft to scroll .svg-dag-container left: before={scroll_before}, after={scroll_after_left}"
    )
    page.keyboard.press("ArrowRight")
    page.wait_for_function(
        "(prev) => document.querySelector('.svg-dag-container').scrollLeft > prev",
        arg=scroll_after_left,
        timeout=3000,
    )
    scroll_after_right = dag_container.evaluate("el => el.scrollLeft")
    assert scroll_after_right > scroll_after_left, (
        f"Expected ArrowRight to scroll .svg-dag-container right: "
        f"left={scroll_after_left}, right={scroll_after_right}"
    )

    def assert_selected_node_visible_in_container(step_label: str) -> None:
        vis = page.evaluate(
            """() => {
                const container = document.querySelector('.svg-dag-container');
                const cRect = container.getBoundingClientRect();
                const node = document.querySelector('.dag-node.is-selected');
                const nRect = node.getBoundingClientRect();
                const tooltip = document.querySelector('#dag-tooltip');
                const tRect = tooltip.getBoundingClientRect();
                return {
                    scrollLeft: container.scrollLeft,
                    cLeft: cRect.left,
                    cRight: cRect.right,
                    nLeft: nRect.left,
                    nRight: nRect.right,
                    tLeft: tRect.left,
                    tRight: tRect.right,
                };
            }"""
        )
        assert vis["nLeft"] >= vis["cLeft"] - 2 and vis["nRight"] <= vis["cRight"] + 2, (
            f"{step_label}: selected .dag-node not visible inside .svg-dag-container: {vis}"
        )
        assert vis["tLeft"] >= vis["cLeft"] - 2 and vis["tRight"] <= vis["cRight"] + 2, (
            f"{step_label}: #dag-tooltip not visible inside .svg-dag-container: {vis}"
        )

    # Scrubbing to #4089 (leftmost) and #4092 (rightmost) keeps selected node and tooltip visible
    page.locator("#timeline-scrubber").fill("0")
    page.locator("#timeline-scrubber").dispatch_event("input")
    assert_selected_node_visible_in_container("scrub to #4089")

    page.locator("#timeline-scrubber").fill("3")
    page.locator("#timeline-scrubber").dispatch_event("input")
    assert_selected_node_visible_in_container("scrub to #4092")

    # Running ord undo --run from #4092 scrolls back to parent #4091 and keeps it visible
    page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run']").click()
    assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
    assert_selected_node_visible_in_container("ord undo --run (#4091)")

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator(".action-graph-timeline").scroll_into_view_if_needed()
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        page.screenshot(path=str(screenshots_dir / "home-workbench-320px-dag.png"), full_page=False)

    assert not console_errors, f"320x600 console errors: {console_errors}"
    assert not page_errors, f"320x600 page errors: {page_errors}"
    page.close()

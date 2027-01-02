#!/usr/bin/env python3
"""Playwright 1280x800 viewport height budget, narrow-screen reflow, and interactive receipt controls audit."""

from __future__ import annotations

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes

ALL_VIEWS = (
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


def run_suite() -> None:
    with serve_prototypes() as port:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()

            # 1. All 11 views must flow naturally at 1280x800 with zero horizontal overflow and unpinned footer below <main>.
            page = browser.new_page(
                viewport={"width": 1280, "height": 800},
                permissions=["clipboard-read", "clipboard-write"],
            )
            for view in ALL_VIEWS:
                page.goto(f"http://127.0.0.1:{port}/index.html#{view}", wait_until="load")
                metrics = page.evaluate(
                    """() => {
                        const main = document.querySelector('.app-shell > main');
                        const footer = document.querySelector('footer.shell-footer-disclosure');
                        const mainRect = main ? main.getBoundingClientRect() : null;
                        const footerRect = footer ? footer.getBoundingClientRect() : null;
                        const copy = document.querySelector('p.shell-footer-copy');
                        const links = Array.from(document.querySelectorAll('.shell-footer-links a')).map(a => a.getAttribute('href'));
                        return {
                            scrollHeight: document.documentElement.scrollHeight,
                            scrollWidth: document.documentElement.scrollWidth,
                            clientHeight: document.documentElement.clientHeight,
                            clientWidth: document.documentElement.clientWidth,
                            mainBottom: mainRect ? Math.floor(mainRect.bottom) : null,
                            footerTop: footerRect ? Math.ceil(footerRect.top) : null,
                            footerHeight: footerRect ? Math.ceil(footerRect.height) : 0,
                            copyWidth: copy ? Math.ceil(copy.getBoundingClientRect().width) : 0,
                            workingCopyLinks: links.filter(h => h === '#working-copy').length,
                        };
                    }"""
                )
                assert metrics["scrollHeight"] >= 800, f"#{view} shorter than 100vh at 1280x800: {metrics}"
                assert metrics["scrollWidth"] <= 1280, f"#{view} horizontal overflow at 1280x800: {metrics}"
                assert metrics["footerHeight"] > 0, f"#{view} footer missing: {metrics}"
                assert metrics["footerTop"] >= metrics["mainBottom"] - 1, (
                    f"#{view} footer overlaps <main>: {metrics}"
                )
                assert metrics["workingCopyLinks"] <= 1, f"#{view} duplicate #working-copy footer links: {metrics}"

            # 2. In #conflict-resolver at 1280x800, .attestation-box and all three rows sit unclipped above .resolver-right-footer,
            #    proof action buttons share one row, and #mark-resolved-save-btn sits cleanly above footer.
            page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
            save_geom = page.evaluate(
                """() => {
                    const btn = document.getElementById('mark-resolved-save-btn');
                    const footer = document.querySelector('footer.shell-footer-disclosure');
                    const rightFooter = document.querySelector('.resolver-right-footer');
                    const attBox = document.querySelector('.attestation-box');
                    const attRows = Array.from(document.querySelectorAll('.attestation-row'));
                    const reverify = document.getElementById('resolver-reverify-proof-btn');
                    const openProofs = document.getElementById('resolver-open-proofs-btn');
                    const br = btn.getBoundingClientRect();
                    const fr = footer.getBoundingClientRect();
                    const rfr = rightFooter.getBoundingClientRect();
                    const ar = attBox.getBoundingClientRect();
                    return {
                        btnTop: Math.floor(br.top),
                        btnBottom: Math.ceil(br.bottom),
                        footerTop: Math.floor(fr.top),
                        footerBottom: Math.ceil(fr.bottom),
                        attBottom: Math.ceil(ar.bottom),
                        rightFooterTop: Math.floor(rfr.top),
                        attRowCount: attRows.length,
                        attRowBottoms: attRows.map(r => Math.ceil(r.getBoundingClientRect().bottom)),
                        reverifyTop: Math.round(reverify.getBoundingClientRect().top),
                        openProofsTop: Math.round(openProofs.getBoundingClientRect().top),
                    };
                }"""
            )
            assert save_geom["btnBottom"] <= save_geom["footerTop"] + 1, (
                f"#mark-resolved-save-btn overlaps footer: {save_geom}"
            )
            assert save_geom["attRowCount"] == 3, f"Expected 3 attestation rows: {save_geom}"
            assert save_geom["attBottom"] <= save_geom["rightFooterTop"], (
                f".attestation-box clipped behind .resolver-right-footer: {save_geom}"
            )
            assert all(b <= save_geom["rightFooterTop"] for b in save_geom["attRowBottoms"]), (
                f".attestation-row clipped behind .resolver-right-footer: {save_geom}"
            )
            assert abs(save_geom["reverifyTop"] - save_geom["openProofsTop"]) <= 2, (
                f"Proof rail action buttons not side-by-side: {save_geom}"
            )

            # 3. All four interactive receipt controls in #resolver-proof-rail work and update accessible state.
            # Row 1: Copy PCC Bundle ID (awaits clipboard write before reporting Copied)
            assert page.locator("#resolver-proof-id").text_content().strip() == "pcc_8f2a9c41"
            page.click("#resolver-copy-bundle-btn")
            page.wait_for_function(
                "() => (document.getElementById('resolver-proof-verify-status')?.textContent || '').includes('pcc_8f2a9c41')"
            )
            status_after_copy = page.locator("#resolver-proof-verify-status").text_content() or ""
            assert "pcc_8f2a9c41" in status_after_copy, f"Expected bundle ID in status, got: {status_after_copy}"

            # Row 2: Expandable ML-DSA-87 + ECDSA P-384 signature check
            sig_btn = page.locator("#resolver-proof-sig-btn")
            sig_detail = page.locator("#resolver-proof-sig-detail")
            sig_chev = page.locator("#resolver-proof-sig-chevron")
            assert page.locator("#resolver-proof-sig").text_content().strip() == "PASS"
            assert sig_btn.get_attribute("aria-expanded") == "false"
            assert (sig_chev.text_content() or "").strip() == "\u25be"
            assert sig_detail.is_hidden()
            sig_btn.click()
            assert sig_btn.get_attribute("aria-expanded") == "true"
            assert (sig_chev.text_content() or "").strip() == "\u25b4"
            assert sig_detail.is_visible()
            assert "agent-runner-04" in (sig_detail.text_content() or "")
            sig_btn.click()
            assert sig_btn.get_attribute("aria-expanded") == "false"
            assert (sig_chev.text_content() or "").strip() == "\u25be"
            assert sig_detail.is_hidden()

            # Row 3: Expandable SHA-384 tree hash match with offline check and matching chevron cue
            hash_btn = page.locator("#resolver-proof-hash-btn")
            hash_detail = page.locator("#resolver-proof-hash-detail")
            hash_chev = page.locator("#resolver-proof-hash-chevron")
            assert page.locator("#resolver-proof-hash").text_content().strip() == "PASS"
            assert hash_btn.get_attribute("aria-expanded") == "false"
            assert (hash_chev.text_content() or "").strip() == "\u25be"
            assert hash_detail.is_hidden()
            hash_btn.click()
            assert hash_btn.get_attribute("aria-expanded") == "true"
            assert (hash_chev.text_content() or "").strip() == "\u25b4"
            assert hash_detail.is_visible()
            assert "sha384:" in (hash_detail.text_content() or "")
            status_after_hash = page.locator("#resolver-proof-verify-status").text_content() or ""
            assert "SHA-384" in status_after_hash, f"Expected SHA-384 status, got: {status_after_hash}"

            # Verify outer document has zero horizontal overflow with expanded receipt detail
            doc_w_expanded = page.evaluate("document.documentElement.scrollWidth")
            assert doc_w_expanded <= 1280, f"Expanded receipt overflowed horizontally at 1280x800: {doc_w_expanded}"

            # Row 4: Warrant scope navigation to #agent-guardrails scoped to src/auth/*
            assert page.locator("#resolver-proof-scope").text_content().strip() == "src/auth/*"
            page.locator("#resolver-proof-scope-btn").click()
            assert page.locator("#view-agent-guardrails").evaluate("el => el.classList.contains('is-active')")
            pane_label = page.locator("#agent-pane-label").text_content() or ""
            assert "src/auth/*" in pane_label, f"Expected src/auth/* scope in #agent-pane-label, got: {pane_label}"

            # 3b. In #working-copy at 1280x800, only .ord-verb-btn.is-active uses solid cobalt,
            #     #btn-absorb-dry-run uses a tinted secondary fill, and #command-output-pre renders pretty-printed JSON.
            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            wc_metrics = page.evaluate(
                """() => {
                    const activeVerb = document.querySelector('.ord-verb-btn.is-active');
                    const absorb = document.getElementById('btn-absorb-dry-run');
                    const pre = document.getElementById('command-output-pre');
                    const solidCobalt = Array.from(
                        document.querySelectorAll('.ord-verb-toolbar button, .hunk-patch-bar button')
                    )
                        .filter(b => getComputedStyle(b).backgroundColor === 'rgb(33, 81, 218)')
                        .map(b => (b.textContent || '').trim());
                    const preStyle = getComputedStyle(pre);
                    const text = pre.textContent || '';
                    return {
                        activeBg: getComputedStyle(activeVerb).backgroundColor,
                        absorbBg: getComputedStyle(absorb).backgroundColor,
                        absorbBorder: getComputedStyle(absorb).borderColor,
                        solidCobalt,
                        newlineCount: text.split('\\n').length - 1,
                        paddingBottom: parseFloat(preStyle.paddingBottom),
                    };
                }"""
            )
            assert wc_metrics["activeBg"] == "rgb(33, 81, 218)", wc_metrics
            assert wc_metrics["solidCobalt"] == ["ord status"], f"Expected sole solid cobalt button: {wc_metrics}"
            assert wc_metrics["absorbBg"] != "rgb(33, 81, 218)", f"#btn-absorb-dry-run must not be solid cobalt: {wc_metrics}"
            assert wc_metrics["newlineCount"] > 0, f"#command-output-pre must be pretty-printed multi-line JSON: {wc_metrics}"
            assert wc_metrics["paddingBottom"] >= 8, f"#command-output-pre missing bottom padding: {wc_metrics}"

            page.close()

            # 4. Narrow-screen WCAG 2.2 SC 1.4.10 reflow at 960px and 640px has zero horizontal overflow.
            for width in (960, 640):
                narrow = browser.new_page(viewport={"width": width, "height": 800})
                for view in ("conflict-resolver", "offline-proofs", "action-log", "pr-workbench"):
                    narrow.goto(f"http://127.0.0.1:{port}/index.html#{view}", wait_until="load")
                    scroll_w = narrow.evaluate("document.documentElement.scrollWidth")
                    assert scroll_w <= width, f"#{view} horizontal overflow at {width}px: {scroll_w}"
                narrow.close()

            browser.close()


if __name__ == "__main__":
    run_suite()
    print("PASS: 1280x800 height budget, narrow-screen reflow, and interactive receipt controls verified.")

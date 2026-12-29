#!/usr/bin/env python3
"""Browser accessibility and behavior tests for the home hero motion toggle."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - Playwright is optional in minimal CI jobs.
    sync_playwright = None

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent

_WORKER_SERVER_SCRIPT = """
import http from 'node:http';
import { pathToFileURL } from 'node:url';

const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;

const server = http.createServer(async (req, res) => {
  try {
    const url = 'http://127.0.0.1' + (req.url || '/');
    const response = await worker.fetch(new Request(url, { method: req.method }));
    const headers = Object.fromEntries(response.headers.entries());
    res.writeHead(response.status, headers);
    if (req.method === 'HEAD' || !response.body) {
      res.end();
      return;
    }
    const buf = Buffer.from(await response.arrayBuffer());
    res.end(buf);
  } catch (err) {
    res.writeHead(500, { 'content-type': 'text/plain' });
    res.end(String(err));
  }
});

server.listen(0, '127.0.0.1', () => {
  const { port } = server.address();
  console.log(String(port));
});
"""

_RAF_COUNTER_INIT_SCRIPT = """
(() => {
  window.__rafCount = 0;
  const origRaf = window.requestAnimationFrame.bind(window);
  window.requestAnimationFrame = (cb) => {
    window.__rafCount += 1;
    return origRaf(cb);
  };
})();
"""


def _boxes_overlap(a: dict[str, float], b: dict[str, float]) -> bool:
    return not (
        a["x"] + a["width"] <= b["x"]
        or b["x"] + b["width"] <= a["x"]
        or a["y"] + a["height"] <= b["y"]
        or b["y"] + b["height"] <= a["y"]
    )


@unittest.skipUnless(sync_playwright is not None, "Playwright is not installed")
class HomeMotionToggleTests(unittest.TestCase):
    server_proc: subprocess.Popen[str]
    base_url: str
    playwright_cm: object
    playwright: object
    browser: object

    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(
            ["node", str(SITE_DIR / "build.mjs")],
            cwd=str(REPO_ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        worker_path = SITE_DIR / "dist" / "worker.mjs"
        cls.server_proc = subprocess.Popen(
            ["node", "--input-type=module", "-e", _WORKER_SERVER_SCRIPT, str(worker_path)],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert cls.server_proc.stdout is not None
        port_line = cls.server_proc.stdout.readline().strip()
        if not port_line:
            stderr = cls.server_proc.stderr.read() if cls.server_proc.stderr else ""
            raise RuntimeError(f"Failed to start local worker server: {stderr}")
        cls.base_url = f"http://127.0.0.1:{port_line}"

        cls.playwright_cm = sync_playwright()
        cls.playwright = cls.playwright_cm.__enter__()
        cls.browser = cls.playwright.chromium.launch(headless=True)

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "browser", None) is not None:
            cls.browser.close()
        if getattr(cls, "playwright_cm", None) is not None:
            cls.playwright_cm.__exit__(None, None, None)
        if getattr(cls, "server_proc", None) is not None:
            cls.server_proc.terminate()
            try:
                cls.server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.server_proc.kill()
            if cls.server_proc.stdout is not None:
                cls.server_proc.stdout.close()
            if cls.server_proc.stderr is not None:
                cls.server_proc.stderr.close()

    def _new_context(self, *, reduced_motion: str = "no-preference", viewport: dict[str, int] | None = None):
        ctx = self.browser.new_context(
            reduced_motion=reduced_motion,
            viewport=viewport or {"width": 1440, "height": 900},
        )
        ctx.add_init_script(_RAF_COUNTER_INIT_SCRIPT)
        return ctx

    def _count_raf_over(self, page, ms: int = 350) -> int:
        page.evaluate("() => { window.__rafCount = 0; }")
        page.wait_for_timeout(ms)
        return int(page.evaluate("() => window.__rafCount"))

    def _flow_canvas_has_ink(self, page) -> bool:
        return bool(
            page.evaluate(
                """() => {
                  const flow = document.getElementById('flow');
                  const ctx = flow.getContext('2d');
                  const data = ctx.getImageData(0, 0, flow.width, flow.height).data;
                  for (let i = 3; i < data.length; i += 400) {
                    if (data[i] > 0) return true;
                  }
                  return false;
                }"""
            )
        )

    def test_default_playback_pause_click_and_reload_persistence(self) -> None:
        ctx = self._new_context()
        try:
            page = ctx.new_page()
            page.goto(self.base_url + "/", wait_until="domcontentloaded")
            page.wait_for_timeout(200)

            toggle = page.get_by_role("button", name="Pause animation")
            self.assertTrue(toggle.is_visible())
            self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
            self.assertTrue(page.evaluate("() => document.body.classList.contains('moving')"))
            self.assertGreater(self._count_raf_over(page, 300), 3)

            toggle.click()
            self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
            self.assertFalse(page.evaluate("() => document.body.classList.contains('moving')"))
            self.assertEqual(page.evaluate("() => localStorage.getItem('ordinality.motion')"), "paused")
            self.assertEqual(self._count_raf_over(page, 350), 0)
            self.assertTrue(self._flow_canvas_has_ink(page))

            # Reload preserves paused state with zero scheduled frames.
            page.reload(wait_until="domcontentloaded")
            page.wait_for_timeout(350)
            self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
            self.assertFalse(page.evaluate("() => document.body.classList.contains('moving')"))
            self.assertEqual(int(page.evaluate("() => window.__rafCount")), 0)
            self.assertTrue(self._flow_canvas_has_ink(page))
        finally:
            ctx.close()

    def test_keyboard_activation_tab_enter_and_space(self) -> None:
        ctx = self._new_context()
        try:
            page = ctx.new_page()
            page.goto(self.base_url + "/", wait_until="domcontentloaded")
            page.wait_for_timeout(150)

            # Tab through the page until the motion toggle receives focus.
            reached = False
            for _ in range(25):
                page.keyboard.press("Tab")
                if page.evaluate("() => document.activeElement?.classList.contains('motion-toggle')"):
                    reached = True
                    break
            self.assertTrue(reached, "Expected Tab navigation to reach .motion-toggle")

            toggle = page.locator(".motion-toggle")
            page.keyboard.press("Enter")
            self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
            self.assertEqual(self._count_raf_over(page, 300), 0)

            page.keyboard.press("Space")
            self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
            self.assertGreater(self._count_raf_over(page, 300), 3)
        finally:
            ctx.close()

    def test_prefers_reduced_motion_default_resume_and_os_override_clear(self) -> None:
        ctx = self._new_context(reduced_motion="reduce")
        try:
            page = ctx.new_page()
            page.goto(self.base_url + "/", wait_until="domcontentloaded")
            page.wait_for_timeout(350)

            toggle = page.get_by_role("button", name="Pause animation")
            self.assertTrue(toggle.is_visible())
            self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
            self.assertFalse(page.evaluate("() => document.body.classList.contains('moving')"))
            self.assertEqual(int(page.evaluate("() => window.__rafCount")), 0)
            self.assertTrue(self._flow_canvas_has_ink(page))

            # Explicit resume via toggle starts playback.
            toggle.click()
            self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
            self.assertTrue(page.evaluate("() => document.body.classList.contains('moving')"))
            self.assertEqual(page.evaluate("() => localStorage.getItem('ordinality.motion')"), "playing")
            self.assertGreater(self._count_raf_over(page, 300), 3)

            # Transitioning OS reduced-motion back to reduce clears the 'playing' override.
            page.emulate_media(reduced_motion="no-preference")
            page.wait_for_function("() => !matchMedia('(prefers-reduced-motion: reduce)').matches")
            page.wait_for_timeout(50)
            page.emulate_media(reduced_motion="reduce")
            page.wait_for_function("() => matchMedia('(prefers-reduced-motion: reduce)').matches")
            page.wait_for_timeout(50)
            self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
            self.assertFalse(page.evaluate("() => document.body.classList.contains('moving')"))
            self.assertIsNone(page.evaluate("() => localStorage.getItem('ordinality.motion')"))
            self.assertEqual(self._count_raf_over(page, 300), 0)
        finally:
            ctx.close()

    def test_storage_unavailable_fallback(self) -> None:
        ctx = self._new_context()
        ctx.add_init_script(
            """
            Object.defineProperty(window, 'localStorage', {
              get() { throw new DOMException('Blocked', 'SecurityError'); }
            });
            """
        )
        try:
            page = ctx.new_page()
            page.goto(self.base_url + "/", wait_until="domcontentloaded")
            page.wait_for_timeout(150)

            toggle = page.get_by_role("button", name="Pause animation")
            self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
            toggle.click()
            self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
            self.assertEqual(self._count_raf_over(page, 300), 0)
        finally:
            ctx.close()

    def test_target_size_and_non_overlap_across_viewports(self) -> None:
        for width, height in ((1440, 900), (768, 1024), (390, 844)):
            with self.subTest(viewport=f"{width}x{height}"):
                ctx = self._new_context(viewport={"width": width, "height": height})
                try:
                    page = ctx.new_page()
                    page.goto(self.base_url + "/", wait_until="domcontentloaded")
                    page.wait_for_timeout(150)

                    toggle_box = page.locator(".motion-toggle").bounding_box()
                    omega_box = page.locator(".omega").bounding_box()
                    cta_box = page.locator(".hero .actions .btn").bounding_box()
                    conv_box = page.locator(".convergence").bounding_box()
                    self.assertIsNotNone(toggle_box)
                    self.assertIsNotNone(omega_box)
                    self.assertIsNotNone(cta_box)
                    self.assertIsNotNone(conv_box)
                    assert toggle_box and omega_box and cta_box and conv_box

                    # WCAG 2.2 SC 2.5.8 minimum is 24x24px; target is >= 44x44px.
                    self.assertGreaterEqual(toggle_box["width"], 44.0)
                    self.assertGreaterEqual(toggle_box["height"], 44.0)
                    self.assertFalse(_boxes_overlap(toggle_box, omega_box))
                    self.assertFalse(_boxes_overlap(toggle_box, cta_box))
                    self.assertGreaterEqual(toggle_box["x"], conv_box["x"])
                    self.assertLessEqual(toggle_box["x"] + toggle_box["width"], conv_box["x"] + conv_box["width"] + 1)
                    self.assertGreaterEqual(toggle_box["y"], conv_box["y"])
                    self.assertLessEqual(toggle_box["y"] + toggle_box["height"], conv_box["y"] + conv_box["height"] + 1)
                finally:
                    ctx.close()


if __name__ == "__main__":
    unittest.main()

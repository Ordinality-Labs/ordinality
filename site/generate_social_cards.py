#!/usr/bin/env python3
"""Deterministic generator for per-route 1200x630 progressive JPEG social cards.

Reads `site/social-cards.json`, renders each route card through
`site/social-card-template.html` and `site/ordinality-icon.svg` using headless
Chrome, and encodes a compact (< 100 KB) progressive 1200x630 JPEG via Pillow
with a deterministic JPEG COM marker (`ordinality-social-card:v1:<sha256>`) so
CI (`site/site_audit_metadata.py`) can verify freshness without a browser.

Usage:
    python3 site/generate_social_cards.py
    python3 site/generate_social_cards.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SITE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = SITE_DIR / "social-cards.json"
TEMPLATE_PATH = SITE_DIR / "social-card-template.html"
ICON_PATH = SITE_DIR / "ordinality-icon.svg"

EXPECTED_WIDTH = 1200
EXPECTED_HEIGHT = 630
MAX_CARD_BYTES = 100_000
COMMENT_PREFIX = "ordinality-social-card:v1:"

_JPEG_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})
_JPEG_STANDALONE_MARKERS = frozenset({0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7})


def compute_card_source_hash(card: dict[str, Any], template_text: str, icon_svg: str) -> str:
    """Compute a deterministic SHA-256 hex digest for a card's visual inputs."""
    payload = {
        "card": card,
        "template_sha256": hashlib.sha256(template_text.encode("utf-8")).hexdigest(),
        "icon_sha256": hashlib.sha256(icon_svg.encode("utf-8")).hexdigest(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def render_card_html(card: dict[str, Any], template_text: str, icon_svg: str) -> str:
    """Render a single social card entry into a self-contained HTML document."""
    panel_header = str(card["panelHeader"])
    if panel_header.startswith("$ "):
        panel_header_html = (
            '<span class="panel-cmd-prompt">$</span> '
            + html.escape(panel_header[2:], quote=False)
        )
    else:
        panel_header_html = html.escape(panel_header, quote=False)

    rows_parts: list[str] = []
    for row in card["rows"]:
        dot = html.escape(str(row["dot"]), quote=True)
        code = html.escape(str(row["code"]), quote=False)
        tag = html.escape(str(row["tag"]), quote=False)
        title = html.escape(str(row["title"]), quote=False)
        detail = html.escape(str(row["detail"]), quote=False)
        rows_parts.append(
            f'<li class="panel-row">'
            f'<span class="dot dot--{dot}" aria-hidden="true"></span>'
            f'<div class="row-body">'
            f'<div class="row-top"><span class="row-code">{code}</span><span class="row-tag">{tag}</span></div>'
            f'<div class="row-title">{title}</div>'
            f'<div class="row-detail">{detail}</div>'
            f'</div>'
            f'</li>'
        )
    rows_html = "\n          ".join(rows_parts)

    footer_items_html = '<span class="footer-sep" aria-hidden="true">&middot;</span>'.join(
        f"<span>{html.escape(str(item), quote=False)}</span>"
        for item in card["footerItems"]
    )

    replacements = {
        "{{route}}": html.escape(str(card["route"]), quote=False),
        "{{icon_svg}}": icon_svg.strip(),
        "{{badge}}": html.escape(str(card["badge"]), quote=False),
        "{{headline}}": html.escape(str(card["headline"]), quote=False),
        "{{headline_accent}}": html.escape(str(card["headlineAccent"]), quote=False),
        "{{subtitle}}": html.escape(str(card["subtitle"]), quote=False),
        "{{panel_header_html}}": panel_header_html,
        "{{panel_badge_tone}}": html.escape(str(card["panelBadgeTone"]), quote=True),
        "{{panel_badge}}": html.escape(str(card["panelBadge"]), quote=False),
        "{{rows_html}}": rows_html,
        "{{footer_left}}": html.escape(str(card["footerLeft"]), quote=False),
        "{{footer_items_html}}": footer_items_html,
    }
    rendered = template_text
    for key, value in replacements.items():
        rendered = rendered.replace(key, value)
    return rendered


def find_chrome_binary() -> str:
    env_bin = os.environ.get("CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for candidate in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError(
        "Could not locate google-chrome or chromium binary; set CHROME_BIN to generate social cards."
    )


def _read_jpeg_metadata(path: Path) -> tuple[tuple[int, int] | None, bool, list[str]]:
    """Return ((width, height) | None, is_progressive, com_comments) using pure stdlib."""
    data = path.read_bytes()
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return (None, False, [])
    pos = 2
    length = len(data)
    dims: tuple[int, int] | None = None
    is_progressive = False
    comments: list[str] = []
    while pos < length:
        while pos < length and data[pos] != 0xFF:
            pos += 1
        while pos < length and data[pos] == 0xFF:
            pos += 1
        if pos >= length:
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD9, 0xDA):
            break
        if marker in _JPEG_STANDALONE_MARKERS:
            continue
        if pos + 2 > length:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > length:
            break
        if marker in _JPEG_SOF_MARKERS and dims is None:
            if seg_len < 7:
                return (None, False, comments)
            height, width = struct.unpack(">HH", data[pos + 3 : pos + 7])
            dims = (width, height)
            is_progressive = marker == 0xC2
        elif marker == 0xFE:
            raw_comment = data[pos + 2 : pos + seg_len]
            comments.append(raw_comment.decode("utf-8", errors="replace"))
        pos += seg_len
    return (dims, is_progressive, comments)


def _encode_progressive_jpeg(png_path: Path, out_path: Path, comment: str) -> int:
    try:
        from PIL import Image
    except ImportError as exc:
        raise RuntimeError(
            "Pillow (PIL) is required to encode progressive JPEGs. Install Pillow and re-run."
        ) from exc

    with Image.open(png_path) as img:
        rgb = img.convert("RGB")
        if rgb.size != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
            rgb = rgb.resize((EXPECTED_WIDTH, EXPECTED_HEIGHT), Image.Resampling.LANCZOS)
        comment_bytes = comment.encode("ascii")
        for quality in (84, 80, 76):
            rgb.save(
                out_path,
                format="JPEG",
                quality=quality,
                progressive=True,
                optimize=True,
                subsampling=1 if quality >= 80 else 2,
                comment=comment_bytes,
            )
            size = out_path.stat().st_size
            if size <= MAX_CARD_BYTES:
                return size
    return out_path.stat().st_size


def generate_cards(site_dir: Path = SITE_DIR) -> list[tuple[str, Path, int]]:
    manifest = json.loads((site_dir / "social-cards.json").read_text(encoding="utf-8"))
    template_text = (site_dir / "social-card-template.html").read_text(encoding="utf-8")
    icon_svg = (site_dir / "ordinality-icon.svg").read_text(encoding="utf-8")
    chrome_bin = find_chrome_binary()

    results: list[tuple[str, Path, int]] = []
    with tempfile.TemporaryDirectory(prefix="ord-social-cards-") as tmp:
        tmp_dir = Path(tmp)
        for idx, card in enumerate(manifest["cards"]):
            html_path = tmp_dir / f"card-{idx}.html"
            png_path = tmp_dir / f"card-{idx}.png"
            html_path.write_text(
                render_card_html(card, template_text, icon_svg),
                encoding="utf-8",
            )
            cmd = [
                chrome_bin,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--hide-scrollbars",
                "--force-device-scale-factor=1",
                f"--window-size={EXPECTED_WIDTH},{EXPECTED_HEIGHT}",
                f"--screenshot={png_path}",
                html_path.as_uri(),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0 or not png_path.is_file():
                detail = (proc.stderr or proc.stdout).strip()
                raise RuntimeError(
                    f"Headless Chrome failed rendering {card['route']} (exit {proc.returncode}): {detail}"
                )
            source_hash = compute_card_source_hash(card, template_text, icon_svg)
            out_path = site_dir / str(card["file"])
            size = _encode_progressive_jpeg(png_path, out_path, f"{COMMENT_PREFIX}{source_hash}")
            if size > MAX_CARD_BYTES:
                raise RuntimeError(
                    f"{out_path.name} exceeded {MAX_CARD_BYTES} byte budget ({size} bytes)"
                )
            results.append((str(card["route"]), out_path, size))
    return results


def check_cards(site_dir: Path = SITE_DIR) -> list[str]:
    manifest = json.loads((site_dir / "social-cards.json").read_text(encoding="utf-8"))
    template_text = (site_dir / "social-card-template.html").read_text(encoding="utf-8")
    icon_svg = (site_dir / "ordinality-icon.svg").read_text(encoding="utf-8")
    errors: list[str] = []
    for card in manifest["cards"]:
        out_path = site_dir / str(card["file"])
        if not out_path.is_file():
            errors.append(f"missing site/{card['file']} for route {card['route']}")
            continue
        dims, is_progressive, comments = _read_jpeg_metadata(out_path)
        if dims != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
            errors.append(f"site/{card['file']}: expected {EXPECTED_WIDTH}x{EXPECTED_HEIGHT}, got {dims}")
        if not is_progressive:
            errors.append(f"site/{card['file']}: expected progressive JPEG (SOF2)")
        size = out_path.stat().st_size
        if size > MAX_CARD_BYTES:
            errors.append(f"site/{card['file']}: size {size} exceeds {MAX_CARD_BYTES} bytes")
        expected_comment = f"{COMMENT_PREFIX}{compute_card_source_hash(card, template_text, icon_svg)}"
        if expected_comment not in comments:
            errors.append(
                f"site/{card['file']}: out of sync with site/social-cards.json "
                "(re-run python3 site/generate_social_cards.py)"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify Ordinality per-route social cards.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed social card JPEGs match site/social-cards.json without regenerating.",
    )
    args = parser.parse_args(argv)
    if args.check:
        errors = check_cards(SITE_DIR)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print("All social cards are up to date.")
        return 0
    results = generate_cards(SITE_DIR)
    for route, out_path, size in results:
        print(f"Generated {out_path.name} ({size} bytes) for {route}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

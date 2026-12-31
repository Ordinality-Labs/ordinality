"""Metadata and social card audit helpers for site/site_audit.py."""

from __future__ import annotations

import json
import re
import struct
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from site_audit_links import _build_worker_bundle

PRIMARY_ROUTES = ("/", "/how-it-works/", "/try/", "/docs/", "/status/")
TITLE_MAX_LEN = 60
DESCRIPTION_MIN_LEN = 120
DESCRIPTION_MAX_LEN = 155
SOCIAL_IMAGE_DIMENSIONS = (1200, 630)
_JPEG_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})
_JPEG_STANDALONE_MARKERS = frozenset({0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7})


def _read_jpeg_dimensions(path: Path) -> tuple[int, int] | None:
    """Return (width, height) for a JPEG file using stdlib binary parsing, or None if invalid."""
    data = path.read_bytes()
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return None
    pos = 2
    length = len(data)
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
        if marker in _JPEG_SOF_MARKERS:
            if seg_len < 7:
                return None
            height, width = struct.unpack(">HH", data[pos + 3 : pos + 7])
            return (width, height)
        pos += seg_len
    return None


class _HeadMetadataParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._title_parts: list[str] = []
        self.meta_by_name: dict[str, str] = {}
        self.meta_by_property: dict[str, str] = {}

    @property
    def title(self) -> str:
        return "".join(self._title_parts).strip()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower == "title":
            self._in_title = True
        elif tag_lower == "meta":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            content = attr_map.get("content", "")
            if "name" in attr_map:
                self.meta_by_name[attr_map["name"].strip().lower()] = content
            if "property" in attr_map:
                self.meta_by_property[attr_map["property"].strip().lower()] = content

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)


def audit_metadata_and_social(site_dir: Path) -> list[str]:
    errors: list[str] = []

    social_path = site_dir / "social.jpg"
    if not social_path.is_file():
        errors.append("missing site/social.jpg")
    else:
        dims = _read_jpeg_dimensions(social_path)
        if dims is None:
            errors.append("site/social.jpg: invalid JPEG file")
        elif dims != SOCIAL_IMAGE_DIMENSIONS:
            errors.append(
                f"site/social.jpg: expected {SOCIAL_IMAGE_DIMENSIONS[0]}x{SOCIAL_IMAGE_DIMENSIONS[1]} JPEG, "
                f"got {dims[0]}x{dims[1]}"
            )

    worker_path, _, build_errors = _build_worker_bundle(site_dir)
    if build_errors or worker_path is None:
        return errors + build_errors

    fetch_script = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const routes = ['/', '/how-it-works/', '/try/', '/docs/', '/status/', '/definitely-not-a-route'];
const pages = {};
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }));
  pages[route] = { status: res.status, html: await res.text() };
}
console.log(JSON.stringify(pages));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", fetch_script, str(worker_path)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return errors + [f"metadata probe failed (exit {proc.returncode}): {detail}"]

    try:
        rendered: dict[str, dict[str, Any]] = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return errors + [f"metadata probe emitted invalid JSON: {exc}"]

    seen_titles: dict[str, str] = {}
    seen_descriptions: dict[str, str] = {}
    seen_og_alts: dict[str, str] = {}
    seen_twitter_alts: dict[str, str] = {}

    for route in PRIMARY_ROUTES:
        entry = rendered.get(route) or {}
        html = str(entry.get("html", ""))
        parser = _HeadMetadataParser()
        parser.feed(html)
        parser.close()

        title = parser.title
        if not title:
            errors.append(f"{route}: missing <title>")
        else:
            if len(title) > TITLE_MAX_LEN:
                errors.append(f"{route}: <title> exceeds {TITLE_MAX_LEN} chars ({len(title)}): {title!r}")
            if title in seen_titles:
                errors.append(f"{route}: duplicate <title> also used by {seen_titles[title]}: {title!r}")
            else:
                seen_titles[title] = route

        desc = parser.meta_by_name.get("description", "").strip()
        if not desc:
            errors.append(f'{route}: missing <meta name="description">')
        else:
            if len(desc) < DESCRIPTION_MIN_LEN or len(desc) > DESCRIPTION_MAX_LEN:
                errors.append(
                    f'{route}: <meta name="description"> must be {DESCRIPTION_MIN_LEN}-{DESCRIPTION_MAX_LEN} chars '
                    f"(got {len(desc)})"
                )
            if desc in seen_descriptions:
                errors.append(
                    f'{route}: duplicate <meta name="description"> also used by {seen_descriptions[desc]}'
                )
            else:
                seen_descriptions[desc] = route

        expected_og_type = "website" if route == "/" else "article"
        og_type = parser.meta_by_property.get("og:type", "").strip()
        if og_type != expected_og_type:
            errors.append(f"{route}: expected og:type={expected_og_type!r}, got {og_type!r}")

        og_locale = parser.meta_by_property.get("og:locale", "").strip()
        if og_locale != "en_US":
            errors.append(f"{route}: expected og:locale='en_US', got {og_locale!r}")

        og_image_type = parser.meta_by_property.get("og:image:type", "").strip()
        if og_image_type != "image/jpeg":
            errors.append(f"{route}: expected og:image:type='image/jpeg', got {og_image_type!r}")

        og_image_alt = parser.meta_by_property.get("og:image:alt", "").strip()
        if not og_image_alt:
            errors.append(f"{route}: missing og:image:alt")
        elif og_image_alt in seen_og_alts:
            errors.append(f"{route}: duplicate og:image:alt also used by {seen_og_alts[og_image_alt]}")
        else:
            seen_og_alts[og_image_alt] = route

        twitter_image_alt = parser.meta_by_name.get("twitter:image:alt", "").strip()
        if not twitter_image_alt:
            errors.append(f"{route}: missing twitter:image:alt")
        else:
            if og_image_alt and twitter_image_alt != og_image_alt:
                errors.append(f"{route}: twitter:image:alt does not match og:image:alt")
            if twitter_image_alt in seen_twitter_alts:
                errors.append(
                    f"{route}: duplicate twitter:image:alt also used by {seen_twitter_alts[twitter_image_alt]}"
                )
            else:
                seen_twitter_alts[twitter_image_alt] = route

    nf_html = str((rendered.get("/definitely-not-a-route") or {}).get("html", ""))
    if re.search(r"\{\{\w+\}\}", nf_html):
        errors.append("/404.html: unexpanded template placeholder")
    nf_parser = _HeadMetadataParser()
    nf_parser.feed(nf_html)
    nf_parser.close()
    if nf_parser.meta_by_name.get("robots", "").strip().lower() != "noindex":
        errors.append('/404.html: expected <meta name="robots" content="noindex">')
    leaked_og = sorted(k for k in nf_parser.meta_by_property if k.startswith("og:"))
    if leaked_og:
        errors.append(f"/404.html: must not emit og: tags ({', '.join(leaked_og)})")
    leaked_twitter = sorted(k for k in nf_parser.meta_by_name if k.startswith("twitter:"))
    if leaked_twitter:
        errors.append(f"/404.html: must not emit twitter: tags ({', '.join(leaked_twitter)})")

    return errors

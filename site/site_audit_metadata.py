"""Metadata and social card audit helpers for site/site_audit.py."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from site_audit_links import _build_worker_bundle, _resolve_existing_worker_bundle
from site_audit_try import _HTML_VOID_ELEMENTS

REPO_ROOT = Path(__file__).resolve().parent.parent

HTML_SOURCE_FILES = (
    "home.html",
    "workflow.html",
    "try.html",
    "pricing.html",
    "portal.html",
    "docs.html",
    "status.html",
    "404.html",
)
PRIMARY_ROUTES = ("/", "/how-it-works/", "/try/", "/pricing/", "/portal/", "/docs/", "/status/")
INDEXABLE_ROUTES = PRIMARY_ROUTES + ("/workbench/",)
TITLE_MAX_LEN = 60
DESCRIPTION_MIN_LEN = 120
DESCRIPTION_MAX_LEN = 155
SOCIAL_IMAGE_DIMENSIONS = (1200, 630)
SOCIAL_CARD_MAX_BYTES = 100_000
SOCIAL_CARD_COMMENT_PREFIX = "ordinality-social-card:v1:"
FORBIDDEN_SOCIAL_CARD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nonexistent CLI flag 'ord log --verify'", re.compile(r"\bord\s+log\s+--verify\b", re.IGNORECASE)),
    ("invalid proof extension 'proof.ord'", re.compile(r"\bproof\.ord\b", re.IGNORECASE)),
)
LOGO_MIN_DIMENSION = 112
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_JPEG_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})
_JPEG_STANDALONE_MARKERS = frozenset({0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7})


def _read_jpeg_metadata(path: Path) -> tuple[tuple[int, int] | None, bool, list[str]]:
    """Return ((width, height) | None, is_progressive, com_comments) using stdlib binary parsing."""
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


def _read_jpeg_dimensions(path: Path) -> tuple[int, int] | None:
    """Return (width, height) for a JPEG file using stdlib binary parsing, or None if invalid."""
    dims, _, _ = _read_jpeg_metadata(path)
    return dims


def _compute_social_card_source_hash(card: dict[str, Any], template_text: str, icon_svg: str) -> str:
    payload = {
        "card": card,
        "template_sha256": hashlib.sha256(template_text.encode("utf-8")).hexdigest(),
        "icon_sha256": hashlib.sha256(icon_svg.encode("utf-8")).hexdigest(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _audit_social_cards_manifest(site_dir: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    errors: list[str] = []
    cards_by_route: dict[str, dict[str, Any]] = {}

    manifest_path = site_dir / "social-cards.json"
    template_path = site_dir / "social-card-template.html"
    icon_path = site_dir / "ordinality-icon.svg"

    if not manifest_path.is_file():
        return (cards_by_route, ["missing site/social-cards.json"])
    if not template_path.is_file():
        errors.append("missing site/social-card-template.html")
        template_text = ""
    else:
        template_text = template_path.read_text(encoding="utf-8")
    if not icon_path.is_file():
        errors.append("missing site/ordinality-icon.svg")
        icon_svg = ""
    else:
        icon_svg = icon_path.read_text(encoding="utf-8")

    manifest_text = manifest_path.read_text(encoding="utf-8")
    for rel_name, text in (
        ("site/social-cards.json", manifest_text),
        ("site/social-card-template.html", template_text),
    ):
        for label, pattern in FORBIDDEN_SOCIAL_CARD_PATTERNS:
            if pattern.search(text):
                errors.append(f"{rel_name}: contains forbidden stale text ({label})")

    try:
        manifest_data = json.loads(manifest_text)
    except json.JSONDecodeError as exc:
        return (cards_by_route, errors + [f"site/social-cards.json: invalid JSON: {exc}"])

    cards = manifest_data.get("cards")
    if not isinstance(cards, list) or not cards:
        return (cards_by_route, errors + ["site/social-cards.json: expected non-empty cards array"])

    seen_files: dict[str, str] = {}
    seen_assets: dict[str, str] = {}
    seen_alts: dict[str, str] = {}
    for entry in cards:
        if not isinstance(entry, dict):
            errors.append("site/social-cards.json: card entry must be an object")
            continue
        route = str(entry.get("route", "")).strip()
        card_file = str(entry.get("file", "")).strip()
        asset_path = str(entry.get("assetPath", "")).strip()
        alt = str(entry.get("alt", "")).strip()
        if not route or not card_file or not asset_path or not alt:
            errors.append(f"site/social-cards.json: incomplete card entry for route {route!r}")
            continue
        if route in cards_by_route:
            errors.append(f"site/social-cards.json: duplicate route {route!r}")
        else:
            cards_by_route[route] = entry
        if card_file in seen_files:
            errors.append(f"site/social-cards.json: duplicate file {card_file!r} also used by {seen_files[card_file]}")
        else:
            seen_files[card_file] = route
        if asset_path in seen_assets:
            errors.append(
                f"site/social-cards.json: duplicate assetPath {asset_path!r} also used by {seen_assets[asset_path]}"
            )
        else:
            seen_assets[asset_path] = route
        if not asset_path.startswith("/assets/") or not asset_path.endswith(".jpg"):
            errors.append(f"site/social-cards.json: {route} assetPath must be /assets/*.jpg, got {asset_path!r}")
        if alt in seen_alts:
            errors.append(f"site/social-cards.json: duplicate alt text also used by {seen_alts[alt]}")
        else:
            seen_alts[alt] = route

        img_path = site_dir / card_file
        if not img_path.is_file():
            errors.append(f"missing site/{card_file}")
            continue
        dims, is_progressive, comments = _read_jpeg_metadata(img_path)
        if dims is None:
            errors.append(f"site/{card_file}: invalid JPEG file")
        elif dims != SOCIAL_IMAGE_DIMENSIONS:
            errors.append(
                f"site/{card_file}: expected {SOCIAL_IMAGE_DIMENSIONS[0]}x{SOCIAL_IMAGE_DIMENSIONS[1]} JPEG, "
                f"got {dims[0]}x{dims[1]}"
            )
        elif not is_progressive:
            errors.append(f"site/{card_file}: expected progressive JPEG (SOF2)")

        file_size = img_path.stat().st_size
        if file_size > SOCIAL_CARD_MAX_BYTES:
            errors.append(
                f"site/{card_file}: size {file_size} bytes exceeds {SOCIAL_CARD_MAX_BYTES} byte budget"
            )
        if template_text and icon_svg:
            expected_comment = (
                f"{SOCIAL_CARD_COMMENT_PREFIX}{_compute_social_card_source_hash(entry, template_text, icon_svg)}"
            )
            if expected_comment not in comments:
                errors.append(
                    f"site/{card_file}: out of sync with site/social-cards.json "
                    "(re-run python3 site/generate_social_cards.py)"
                )

    for route in INDEXABLE_ROUTES:
        if route not in cards_by_route:
            errors.append(f"site/social-cards.json: missing card entry for route {route}")

    default_card = cards_by_route.get("/")
    if default_card is not None:
        if default_card.get("file") != "social.jpg" or default_card.get("assetPath") != "/assets/social.jpg":
            errors.append("site/social-cards.json: default route '/' must map to social.jpg and /assets/social.jpg")

    return (cards_by_route, errors)


def _read_png_dimensions(path: Path) -> tuple[int, int] | None:
    """Return (width, height) for a PNG file using stdlib binary parsing, or None if invalid."""
    data = path.read_bytes()
    if len(data) < 24 or data[:8] != _PNG_SIGNATURE:
        return None
    chunk_len = struct.unpack(">I", data[8:12])[0]
    if chunk_len != 13 or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    if width <= 0 or height <= 0:
        return None
    return (width, height)


class _HeadMetadataParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._title_parts: list[str] = []
        self.meta_by_name: dict[str, str] = {}
        self.meta_by_property: dict[str, str] = {}
        self.links: list[dict[str, str]] = []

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
        elif tag_lower == "link":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            self.links.append(attr_map)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)


def audit_metadata_and_social(site_dir: Path, *, reuse_build: bool = False) -> list[str]:
    errors: list[str] = []

    social_cards_by_route, social_card_errors = _audit_social_cards_manifest(site_dir)
    errors.extend(social_card_errors)

    logo_path = site_dir / "ordinality-logo.png"
    if not logo_path.is_file():
        errors.append("missing site/ordinality-logo.png")
    else:
        logo_dims = _read_png_dimensions(logo_path)
        if logo_dims is None:
            errors.append("site/ordinality-logo.png: invalid PNG file")
        else:
            width, height = logo_dims
            if width != height:
                errors.append(
                    f"site/ordinality-logo.png: expected square PNG logo, got {width}x{height}"
                )
            if width < LOGO_MIN_DIMENSION or height < LOGO_MIN_DIMENSION:
                errors.append(
                    f"site/ordinality-logo.png: expected at least {LOGO_MIN_DIMENSION}x{LOGO_MIN_DIMENSION} PNG, "
                    f"got {width}x{height}"
                )

    if reuse_build:
        worker_path, build_errors = _resolve_existing_worker_bundle(site_dir)
    else:
        worker_path, _, build_errors = _build_worker_bundle(site_dir)
    if build_errors or worker_path is None:
        return errors + build_errors

    fetch_script = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[2]).href);
const assetsEnv = createLocalAssetsEnv(process.argv[3]);
const worker = workerMod.default;
const routes = ['/', '/how-it-works/', '/try/', '/pricing/', '/portal/', '/docs/', '/status/', '/workbench/', '/definitely-not-a-route'];
const pages = {};
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }), assetsEnv);
  pages[route] = { status: res.status, html: await res.text() };
}
console.log(JSON.stringify(pages));
"""
    proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            fetch_script,
            str(worker_path),
            str(site_dir / "assets_shim.mjs"),
            str(site_dir / "dist" / "public"),
        ],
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
    seen_og_images: dict[str, str] = {}
    seen_og_alts: dict[str, str] = {}
    seen_twitter_alts: dict[str, str] = {}

    for route in INDEXABLE_ROUTES:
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

        expected_og_type = "website" if route in ("/", "/workbench/") else "article"
        og_type = parser.meta_by_property.get("og:type", "").strip()
        if og_type != expected_og_type:
            errors.append(f"{route}: expected og:type={expected_og_type!r}, got {og_type!r}")

        og_locale = parser.meta_by_property.get("og:locale", "").strip()
        if og_locale != "en_US":
            errors.append(f"{route}: expected og:locale='en_US', got {og_locale!r}")

        og_image_type = parser.meta_by_property.get("og:image:type", "").strip()
        if og_image_type != "image/jpeg":
            errors.append(f"{route}: expected og:image:type='image/jpeg', got {og_image_type!r}")

        og_image = parser.meta_by_property.get("og:image", "").strip()
        twitter_image = parser.meta_by_name.get("twitter:image", "").strip()
        expected_card = social_cards_by_route.get(route)
        if not og_image:
            errors.append(f"{route}: missing og:image")
        else:
            if og_image in seen_og_images:
                errors.append(f"{route}: duplicate og:image also used by {seen_og_images[og_image]}")
            else:
                seen_og_images[og_image] = route
            if expected_card is not None:
                asset_stem = str(expected_card["assetPath"]).removesuffix(".jpg")
                expected_re = re.compile(
                    rf"^https://ordinality\.dev{re.escape(asset_stem)}\.[0-9a-f]{{16}}\.jpg$"
                )
                if not expected_re.match(og_image):
                    errors.append(
                        f"{route}: og:image {og_image!r} does not match manifest asset {expected_card['assetPath']!r}"
                    )
        if not twitter_image:
            errors.append(f"{route}: missing twitter:image")
        elif og_image and twitter_image != og_image:
            errors.append(f"{route}: twitter:image does not match og:image")

        og_image_alt = parser.meta_by_property.get("og:image:alt", "").strip()
        if not og_image_alt:
            errors.append(f"{route}: missing og:image:alt")
        else:
            if expected_card is not None and og_image_alt != str(expected_card["alt"]):
                errors.append(f"{route}: og:image:alt does not match site/social-cards.json")
            if og_image_alt in seen_og_alts:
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

        has_svg_icon = any(
            link.get("rel", "").strip().lower() == "icon"
            and link.get("type", "").strip().lower() == "image/svg+xml"
            and re.fullmatch(r"/assets/ordinality-icon\.[0-9a-f]{16}\.svg", link.get("href", "").strip())
            for link in parser.links
        )
        if not has_svg_icon:
            errors.append(
                f'{route}: missing fingerprinted SVG <link rel="icon" type="image/svg+xml"> for /assets/ordinality-icon.<hash>.svg'
            )

        has_png_icon = any(
            link.get("rel", "").strip().lower() == "icon"
            and link.get("type", "").strip().lower() == "image/png"
            and link.get("sizes", "").strip().lower() == "512x512"
            and re.fullmatch(r"/assets/ordinality-logo\.[0-9a-f]{16}\.png", link.get("href", "").strip())
            for link in parser.links
        )
        if not has_png_icon:
            errors.append(
                f'{route}: missing fingerprinted PNG <link rel="icon" type="image/png" sizes="512x512"> for /assets/ordinality-logo.<hash>.png'
            )

        has_apple_touch_icon = any(
            link.get("rel", "").strip().lower() == "apple-touch-icon"
            and link.get("sizes", "").strip().lower() == "512x512"
            and re.fullmatch(r"/assets/ordinality-logo\.[0-9a-f]{16}\.png", link.get("href", "").strip())
            for link in parser.links
        )
        if not has_apple_touch_icon:
            errors.append(
                f'{route}: missing fingerprinted <link rel="apple-touch-icon" sizes="512x512"> for /assets/ordinality-logo.<hash>.png'
            )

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


class _TablistAriaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements_by_id: dict[str, dict[str, str]] = {}
        self.tablists: list[list[dict[str, str]]] = []
        self._stack: list[tuple[str, int | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._process_start(tag, attrs, is_self_closing=tag in _HTML_VOID_ELEMENTS)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._process_start(tag, attrs, is_self_closing=True)

    def _process_start(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
        *,
        is_self_closing: bool,
    ) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        elem_id = attr_map.get("id", "").strip()
        if elem_id:
            self.elements_by_id[elem_id] = {
                "tag": tag,
                "role": attr_map.get("role", "").strip(),
                "aria-labelledby": attr_map.get("aria-labelledby", "").strip(),
            }

        role = attr_map.get("role", "").strip()
        current_tablist_idx = self._current_tablist_idx()
        if role == "tab" and current_tablist_idx is not None:
            self.tablists[current_tablist_idx].append(
                {
                    "tag": tag,
                    "id": elem_id,
                    "aria-controls": attr_map.get("aria-controls", "").strip(),
                }
            )

        new_tablist_idx: int | None = None
        if role == "tablist":
            new_tablist_idx = len(self.tablists)
            self.tablists.append([])

        if not is_self_closing:
            self._stack.append((tag, new_tablist_idx))

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    def _current_tablist_idx(self) -> int | None:
        for _, tablist_idx in reversed(self._stack):
            if tablist_idx is not None:
                return tablist_idx
        return None


def audit_tablist_aria(site_dir: Path) -> list[str]:
    errors: list[str] = []
    for name in HTML_SOURCE_FILES:
        path = site_dir / name
        if not path.is_file():
            errors.append(f"missing site/{name}")
            continue

        parser = _TablistAriaParser()
        parser.feed(path.read_text(encoding="utf-8"))
        parser.close()

        for tablist_index, tabs in enumerate(parser.tablists, start=1):
            if not tabs:
                errors.append(f'site/{name}: role="tablist" #{tablist_index} has no role="tab" elements')
                continue

            checked_panels: set[str] = set()
            for tab_index, tab in enumerate(tabs, start=1):
                tab_label = f"#{tab['id']}" if tab["id"] else f"tab #{tab_index}"
                controls_id = tab["aria-controls"]
                if not controls_id:
                    errors.append(f'site/{name}: role="tab" ({tab_label}) missing aria-controls')
                    continue

                panel = parser.elements_by_id.get(controls_id)
                if panel is None:
                    errors.append(
                        f'site/{name}: role="tab" ({tab_label}) aria-controls="{controls_id}" '
                        "does not match any element id"
                    )
                    continue

                if controls_id in checked_panels:
                    continue
                checked_panels.add(controls_id)

                if panel["role"] != "tabpanel":
                    errors.append(
                        f'site/{name}: element #{controls_id} controlled by {tab_label} missing role="tabpanel"'
                    )

                labelledby = panel["aria-labelledby"]
                if not labelledby:
                    errors.append(f"site/{name}: tabpanel #{controls_id} missing aria-labelledby")
                    continue

                for ref_id in labelledby.split():
                    if ref_id not in parser.elements_by_id:
                        errors.append(
                            f'site/{name}: tabpanel #{controls_id} aria-labelledby="{ref_id}" '
                            "does not match any element id"
                        )

    return errors


def audit_cli_contract(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Run the shared static CLI and JSON contract verifier against site/."""
    report: dict[str, Any] | None = None
    verifier = repo_root / "scripts" / "cli_contract_audit.py"
    resolved_root = repo_root.resolve()
    if resolved_root == REPO_ROOT.resolve() and verifier.is_file():
        try:
            from scripts.cli_contract_audit import audit_directory

            report = audit_directory(site_dir, repo_root=repo_root, rel_prefix="site/")
        except ImportError:
            report = None

    if report is None:
        if not verifier.is_file():
            return [f"missing shared verifier: {verifier}"]
        proc = subprocess.run(
            [
                sys.executable,
                str(verifier),
                "--scope",
                "site",
                "--site-dir",
                str(site_dir),
                "--repo-root",
                str(repo_root),
                "--json",
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            detail = (proc.stderr or proc.stdout).strip()
            return [f"cli_contract_audit failed (exit {proc.returncode}): {exc} {detail}"]
        report = payload.get("targets", {}).get("site", payload)

    errors: list[str] = []
    for err in report.get("errors", []):
        errors.append(f"{err['file']}:{err['line']}: {err['error']}")
    return errors

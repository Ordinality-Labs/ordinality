"""Offline unit tests for scripts/automation/postprocess_book_seo.py and pages.yml wiring."""

from __future__ import annotations

import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    from scripts.automation import book_seo_support, check_book_links, postprocess_book_seo
except ModuleNotFoundError:
    import book_seo_support  # type: ignore[no-redef]
    import check_book_links  # type: ignore[no-redef]
    import postprocess_book_seo  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
BOOK_TOML = ROOT / "book.toml"
PAGES_WORKFLOW = ROOT / ".github" / "workflows" / "pages.yml"


def _allow_shallow_env() -> dict[str, str]:
    """Allow shallow CI checkouts (e.g., ``check (linux automation)``) in unit tests."""
    return {**os.environ, "ORD_ALLOW_SHALLOW_LASTMOD": "1"}


def _docs_dir() -> Path:
    return ROOT / check_book_links.load_book_src_dir(BOOK_TOML)


def _summary_chapter_pairs() -> list[tuple[str, str]]:
    """Return ``(title, rel_md)`` for all chapters listed in ``SUMMARY.md``."""
    text = (_docs_dir() / "SUMMARY.md").read_text(encoding="utf-8")
    return [
        (m.group(1).strip(), m.group(2).strip())
        for m in re.finditer(r"\[([^\]]+)\]\(([^)]+\.md)\)", text)
    ]


def _md_rel_to_html_rel(rel_md: str) -> str:
    if rel_md.endswith("/README.md"):
        return rel_md[: -len("README.md")] + "index.html"
    if rel_md == "README.md":
        return "index.html"
    return rel_md[:-3] + ".html"


def _render_synthetic_mdbook_chapter(title: str, md_path: Path, book_desc: str) -> str:
    """Render minimal mdBook-like HTML from a real markdown chapter for offline testing."""
    lines = md_path.read_text(encoding="utf-8").splitlines()
    blocks: list[str] = []
    in_fence = False
    para_buf: list[str] = []

    def _flush() -> None:
        if not para_buf:
            return
        text = " ".join(para_buf).strip()
        para_buf.clear()
        if not text:
            return
        # Strip inline markdown links and backticks to plain text similar to rendered HTML.
        plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
        plain = plain.replace("`", "").replace("**", "").replace("*", "")
        blocks.append(f"<p>{html.escape(plain)}</p>")

    for raw in lines:
        stripped = raw.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            _flush()
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not stripped:
            _flush()
            continue
        if stripped.startswith("#"):
            _flush()
            heading = stripped.lstrip("#").strip()
            blocks.append(f"<h1>{html.escape(heading)}</h1>")
            continue
        if stripped.startswith(">"):
            _flush()
            quote_text = stripped.lstrip(">").strip()
            if quote_text:
                blocks.append(f"<blockquote><p>{html.escape(quote_text)}</p></blockquote>")
            continue
        if stripped.startswith(("- ", "* ", "|", "---")) or re.match(r"^\d+\.\s", stripped):
            _flush()
            continue
        para_buf.append(stripped)
    _flush()

    body = "\n".join(blocks)
    return (
        "<!DOCTYPE HTML>\n"
        '<html lang="en">\n'
        "<head>\n"
        '    <meta charset="UTF-8">\n'
        f"    <title>{html.escape(title)} - Ordinality Documentation</title>\n"
        f'    <meta name="description" content="{html.escape(book_desc, quote=True)}">\n'
        "</head>\n"
        "<body>\n"
        f'    <div id="content" class="content"><main>\n{body}\n    </main></div>\n'
        "</body>\n"
        "</html>\n"
    )


class PostprocessBookSeoTest(unittest.TestCase):
    def _build_synthetic_book(self, root: Path, *, stage_prototypes: bool = True) -> Path:
        book_dir = root / "book"
        book_dir.mkdir(parents=True, exist_ok=True)
        config = postprocess_book_seo.load_book_config(BOOK_TOML)

        docs_dir = _docs_dir()
        for title, rel_md in _summary_chapter_pairs():
            html_rel = _md_rel_to_html_rel(rel_md)
            out_path = book_dir / html_rel
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                _render_synthetic_mdbook_chapter(title, docs_dir / rel_md, config.description),
                encoding="utf-8",
            )

        # mdBook generates print.html, 404.html, and redirect stubs.
        (book_dir / "print.html").write_text(
            '<!DOCTYPE HTML><html><head><title>Ordinality Documentation</title></head><body><main><p>All chapters</p></main></body></html>\n',
            encoding="utf-8",
        )
        (book_dir / "404.html").write_text(
            '<!DOCTYPE HTML><html><head><title>Page Not Found - Ordinality Documentation</title></head><body><main><p>Document not found</p></main></body></html>\n',
            encoding="utf-8",
        )
        for redirect_rel in sorted(config.redirects):
            rpath = book_dir / redirect_rel
            rpath.parent.mkdir(parents=True, exist_ok=True)
            rpath.write_text(
                '<!DOCTYPE HTML><html><head><meta http-equiv="refresh" content="0; url=index.html"></head><body>Redirecting...</body></html>\n',
                encoding="utf-8",
            )

        if stage_prototypes:
            proto_dst = book_dir / "prototypes"
            if proto_dst.exists():
                shutil.rmtree(proto_dst)
            proto_dst.mkdir(parents=True, exist_ok=True)
            proto_src = docs_dir / "prototypes"
            for name in ("index.html", "Home.html", "HowItWorks.html", "TryIt.html"):
                shutil.copy2(proto_src / name, proto_dst / name)

        return book_dir

    def test_all_summary_chapters_receive_unique_descriptions_and_seo_metadata(self) -> None:
        chapters = _summary_chapter_pairs()
        self.assertGreaterEqual(len(chapters), 24, "Expected at least 24 chapters in docs/SUMMARY.md")
        prototype_chapters = sum(1 for _, rel_md in chapters if rel_md.startswith("prototypes/"))
        non_prototype_chapters = len(chapters) - prototype_chapters
        self.assertGreater(
            non_prototype_chapters,
            0,
            "Expected at least one non-prototype chapter in docs/SUMMARY.md",
        )

        with tempfile.TemporaryDirectory() as td:
            book_dir = self._build_synthetic_book(Path(td), stage_prototypes=False)
            summary = postprocess_book_seo.postprocess_book_seo(
                book_dir,
                book_toml=BOOK_TOML,
                env=_allow_shallow_env(),
            )
            self.assertEqual(summary.chapter_pages, non_prototype_chapters)
            self.assertEqual(summary.prototype_pages, prototype_chapters)
            self.assertEqual(summary.sitemap_urls, non_prototype_chapters)

            sitemap_root = ET.fromstring((book_dir / "sitemap.xml").read_text(encoding="utf-8"))
            sm_ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            sitemap_lastmods = {
                el.findtext("sm:loc", default="", namespaces=sm_ns): el.findtext(
                    "sm:lastmod", default="", namespaces=sm_ns
                )
                for el in sitemap_root.findall(".//sm:url", sm_ns)
            }
            cards = book_seo_support.load_social_card_manifest(ROOT / "site")
            expected_docs_img = (
                f"https://ordinality-labs.github.io/ordinality/{cards['/docs/'].fingerprinted_rel}"
            )

            descriptions: dict[str, str] = {}
            for _, rel_md in chapters:
                html_rel = _md_rel_to_html_rel(rel_md)
                html_text = (book_dir / html_rel).read_text(encoding="utf-8")
                parser = check_book_links._HeadSeoParser()
                parser.feed(html_text)
                parser.close()

                self.assertEqual(len(parser.descriptions), 1, f"{html_rel}: expected 1 description")
                desc = parser.descriptions[0]
                self.assertTrue(desc, f"{html_rel}: empty description")
                self.assertNotIn(desc, descriptions, f"{html_rel}: duplicate description with {descriptions.get(desc)}")
                descriptions[desc] = html_rel

                self.assertEqual(len(parser.canonicals), 1, f"{html_rel}: expected 1 canonical")
                for prop in check_book_links.REQUIRED_OG_PROPS:
                    self.assertTrue(parser.og.get(prop), f"{html_rel}: missing {prop}")
                for name in check_book_links.REQUIRED_TWITTER_NAMES:
                    self.assertTrue(parser.twitter.get(name), f"{html_rel}: missing {name}")
                self.assertEqual(len(parser.json_ld_blocks), 1, f"{html_rel}: expected 1 JSON-LD block")
                ld = json.loads(parser.json_ld_blocks[0])
                self.assertEqual(ld["@context"], "https://schema.org")
                if html_rel.startswith("prototypes/"):
                    self.assertEqual(parser.canonicals[0], "https://ordinality.dev/workbench/")
                else:
                    self.assertFalse(desc.endswith(":"), f"{html_rel}: description ends with colon: {desc!r}")
                    graph = ld.get("@graph")
                    self.assertIsInstance(graph, list, f"{html_rel}: expected @graph list")
                    by_type = {node["@type"]: node for node in graph}
                    self.assertIn("Organization", by_type)
                    self.assertIn("WebSite", by_type)
                    self.assertIn("BreadcrumbList", by_type)
                    org = by_type["Organization"]
                    self.assertEqual(
                        org["logo"],
                        {
                            "@type": "ImageObject",
                            "url": "https://ordinality.dev/assets/ordinality-logo.png",
                            "width": 512,
                            "height": 512,
                        },
                    )
                    self.assertEqual(org["sameAs"], ["https://github.com/Ordinality-Labs/ordinality"])
                    expected_lastmod = sitemap_lastmods[parser.canonicals[0]]
                    if html_rel == "index.html":
                        self.assertIn("CollectionPage", by_type)
                        self.assertNotIn("TechArticle", by_type)
                        page_node = by_type["CollectionPage"]
                    else:
                        self.assertIn("TechArticle", by_type)
                        page_node = by_type["TechArticle"]
                        self.assertTrue(page_node.get("articleSection"), f"{html_rel}: missing articleSection")
                    self.assertEqual(page_node["dateModified"], expected_lastmod)
                    self.assertEqual(
                        page_node["image"],
                        {
                            "@type": "ImageObject",
                            "url": expected_docs_img,
                            "width": 1200,
                            "height": 630,
                        },
                    )
                    self.assertEqual(
                        page_node["mainEntityOfPage"],
                        {"@type": "WebPage", "@id": parser.canonicals[0]},
                    )
                    self.assertEqual(page_node["author"], {"@id": "https://ordinality.dev/#organization"})
                    self.assertEqual(page_node["publisher"], {"@id": "https://ordinality.dev/#organization"})
                    self.assertEqual(
                        page_node["isPartOf"],
                        {"@id": "https://ordinality-labs.github.io/ordinality/#website"},
                    )
                    if html_rel == "format-spec/05-logs.html":
                        self.assertEqual(page_node["articleSection"], "Format Specifications (Draft)")
                        bc_items = by_type["BreadcrumbList"]["itemListElement"]
                        self.assertEqual(
                            [(i["position"], i["name"], i["item"]) for i in bc_items],
                            [
                                (1, "Ordinality Documentation", "https://ordinality-labs.github.io/ordinality/"),
                                (
                                    2,
                                    "Core File-Format Specification",
                                    "https://ordinality-labs.github.io/ordinality/format-spec/index.html",
                                ),
                                (
                                    3,
                                    "Logs and Checkpoints",
                                    "https://ordinality-labs.github.io/ordinality/format-spec/05-logs.html",
                                ),
                            ],
                        )

            self.assertIn("format-spec/bundle.html", descriptions.values())
            for checked_rel in ("format-spec/05-logs.html", "m3/index.html", "guides/tutorial.html"):
                self.assertIn(checked_rel, descriptions.values())

    def test_staged_book_generates_robots_sitemap_noindex_and_prototype_canonicals(self) -> None:
        chapters = _summary_chapter_pairs()
        self.assertGreaterEqual(len(chapters), 24, "Expected at least 24 chapters in docs/SUMMARY.md")
        prototype_chapters = sum(1 for _, rel_md in chapters if rel_md.startswith("prototypes/"))
        non_prototype_chapters = len(chapters) - prototype_chapters
        self.assertGreater(
            non_prototype_chapters,
            0,
            "Expected at least one non-prototype chapter in docs/SUMMARY.md",
        )
        redirects = check_book_links.load_book_redirects(BOOK_TOML)

        with tempfile.TemporaryDirectory() as td:
            book_dir = self._build_synthetic_book(Path(td), stage_prototypes=True)
            summary = postprocess_book_seo.postprocess_book_seo(
                book_dir,
                book_toml=BOOK_TOML,
                env=_allow_shallow_env(),
            )
            self.assertEqual(summary.chapter_pages, non_prototype_chapters)
            self.assertEqual(summary.prototype_pages, 4)
            self.assertEqual(summary.noindex_pages, 2 + len(redirects))  # print.html, 404.html, redirects
            self.assertEqual(summary.sitemap_urls, non_prototype_chapters)

            # Verify robots.txt
            robots = (book_dir / "robots.txt").read_text(encoding="utf-8")
            self.assertIn("Sitemap: https://ordinality-labs.github.io/ordinality/sitemap.xml", robots)

            # Verify sitemap.xml includes valid YYYY-MM-DD <lastmod> for every canonical chapter
            sitemap_text = (book_dir / "sitemap.xml").read_text(encoding="utf-8")
            root_el = ET.fromstring(sitemap_text)
            ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            url_els = root_el.findall(".//sm:url", ns)
            locs = [el.findtext("sm:loc", default="", namespaces=ns) for el in url_els]
            lastmods = [el.findtext("sm:lastmod", default="", namespaces=ns) for el in url_els]
            self.assertEqual(len(locs), non_prototype_chapters)
            self.assertEqual(len(lastmods), non_prototype_chapters)
            for lm in lastmods:
                self.assertRegex(lm, r"^\d{4}-\d{2}-\d{2}$")
            self.assertIn("https://ordinality-labs.github.io/ordinality/", locs)
            self.assertIn("https://ordinality-labs.github.io/ordinality/guides/tutorial.html", locs)
            for forbidden in ("print.html", "404.html", "README.html", "prototypes/"):
                self.assertFalse(any(forbidden in (u or "") for u in locs), f"sitemap must exclude {forbidden}")

            # Verify staged fingerprinted social cards under book/assets/
            cards = book_seo_support.load_social_card_manifest(ROOT / "site")
            expected_routes = ("/docs/", "/workbench/", "/how-it-works/", "/try/")
            for route in expected_routes:
                card = cards[route]
                staged_path = book_dir / card.fingerprinted_rel
                self.assertTrue(staged_path.is_file(), f"missing staged social card {card.fingerprinted_rel}")
                self.assertEqual(staged_path.read_bytes(), (ROOT / "site" / card.file).read_bytes())

            # Verify chapter extended OG/Twitter image tags and og:locale
            docs_card = cards["/docs/"]
            expected_docs_img = f"https://ordinality-labs.github.io/ordinality/{docs_card.fingerprinted_rel}"
            tut_parser = check_book_links._HeadSeoParser()
            tut_parser.feed((book_dir / "guides/tutorial.html").read_text(encoding="utf-8"))
            tut_parser.close()
            self.assertEqual(tut_parser.og.get("og:locale"), ["en_US"])
            self.assertEqual(tut_parser.og.get("og:image"), [expected_docs_img])
            self.assertEqual(tut_parser.og.get("og:image:type"), ["image/jpeg"])
            self.assertEqual(tut_parser.og.get("og:image:width"), ["1200"])
            self.assertEqual(tut_parser.og.get("og:image:height"), ["630"])
            self.assertEqual(tut_parser.og.get("og:image:alt"), [docs_card.alt])
            self.assertEqual(tut_parser.twitter.get("twitter:image"), [expected_docs_img])
            self.assertEqual(tut_parser.twitter.get("twitter:image:alt"), [docs_card.alt])

            # Verify cross-origin canonicals and route-matched social cards on staged prototypes
            expected_protos = {
                "prototypes/index.html": ("https://ordinality.dev/workbench/", "/workbench/"),
                "prototypes/Home.html": ("https://ordinality.dev/workbench/", None),
                "prototypes/HowItWorks.html": ("https://ordinality.dev/how-it-works/", "/how-it-works/"),
                "prototypes/TryIt.html": ("https://ordinality.dev/try/", "/try/"),
            }
            for rel, (expected_url, card_route) in expected_protos.items():
                parser = check_book_links._HeadSeoParser()
                parser.feed((book_dir / rel).read_text(encoding="utf-8"))
                parser.close()
                self.assertEqual(parser.canonicals, [expected_url], f"{rel}: unexpected canonicals")
                if card_route is not None:
                    proto_card = cards[card_route]
                    expected_proto_img = (
                        f"https://ordinality-labs.github.io/ordinality/{proto_card.fingerprinted_rel}"
                    )
                    self.assertEqual(parser.og.get("og:locale"), ["en_US"])
                    self.assertEqual(parser.og.get("og:image"), [expected_proto_img])
                    self.assertEqual(parser.og.get("og:image:alt"), [proto_card.alt])
                    self.assertEqual(parser.twitter.get("twitter:image"), [expected_proto_img])
                    self.assertEqual(parser.twitter.get("twitter:image:alt"), [proto_card.alt])
                if rel == "prototypes/TryIt.html":
                    self.assertEqual(len(parser.descriptions), 1)
                    try_desc = parser.descriptions[0]
                    self.assertNotIn("Homebrew", try_desc)
                    for token in ("0.1.0 preview", "prebuilt binaries", "installer scripts", "GHCR container", "Cargo source"):
                        self.assertIn(token, try_desc)

            # Verify check_book_seo passes cleanly
            seo_errors = check_book_links.check_book_seo(
                book_dir,
                site_url="/ordinality/",
                redirects=redirects,
            )
            self.assertEqual(seo_errors, [], [e.format() for e in seo_errors])

    def test_postprocess_is_idempotent_on_repeated_runs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book_dir = self._build_synthetic_book(Path(td), stage_prototypes=True)
            stale = book_dir / "assets" / "social-docs.0000000000000000.jpg"
            stale.parent.mkdir(parents=True, exist_ok=True)
            stale.write_bytes(b"stale-social-card")

            postprocess_book_seo.postprocess_book_seo(
                book_dir,
                book_toml=BOOK_TOML,
                env=_allow_shallow_env(),
            )
            self.assertFalse(stale.exists(), "stale social card must be removed on postprocess")
            first_snapshot = {
                p.relative_to(book_dir).as_posix(): p.read_bytes()
                for p in sorted(book_dir.rglob("*"))
                if p.is_file()
            }

            postprocess_book_seo.postprocess_book_seo(
                book_dir,
                book_toml=BOOK_TOML,
                env=_allow_shallow_env(),
            )
            second_snapshot = {
                p.relative_to(book_dir).as_posix(): p.read_bytes()
                for p in sorted(book_dir.rglob("*"))
                if p.is_file()
            }

            self.assertEqual(first_snapshot, second_snapshot)

    def test_source_date_epoch_overrides_git_log_and_shallow_ci_guard_enforces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            shallow_dir = Path(td) / "shallow"
            subprocess.run(
                ["git", "clone", "--depth=1", ROOT.as_uri(), str(shallow_dir)],
                check=True,
                capture_output=True,
                text=True,
            )
            book_dir = self._build_synthetic_book(Path(td), stage_prototypes=False)
            base_env = {
                k: v
                for k, v in os.environ.items()
                if k not in {"CI", "SOURCE_DATE_EPOCH", "ORD_ALLOW_SHALLOW_LASTMOD"}
            }

            with self.assertRaises(book_seo_support.ShallowCloneError):
                postprocess_book_seo.postprocess_book_seo(
                    book_dir,
                    book_toml=shallow_dir / "book.toml",
                    repo_root=shallow_dir,
                    env={**base_env, "CI": "true"},
                )

            postprocess_book_seo.postprocess_book_seo(
                book_dir,
                book_toml=shallow_dir / "book.toml",
                repo_root=shallow_dir,
                env={**base_env, "CI": "true", "SOURCE_DATE_EPOCH": "1700000000"},
            )
            root_el = ET.fromstring((book_dir / "sitemap.xml").read_text(encoding="utf-8"))
            ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            lastmods = [el.text for el in root_el.findall(".//sm:url/sm:lastmod", ns)]
            self.assertTrue(lastmods)
            self.assertEqual(set(lastmods), {"2023-11-14"})

    def test_falls_back_to_book_toml_description_when_chapter_has_no_paragraphs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book_dir = Path(td) / "book"
            book_dir.mkdir(parents=True, exist_ok=True)
            (book_dir / "index.html").write_text(
                "<!DOCTYPE HTML><html><head><title>Empty</title></head><body><main><h1>Empty</h1></main></body></html>\n",
                encoding="utf-8",
            )
            postprocess_book_seo.postprocess_book_seo(
                book_dir,
                book_toml=BOOK_TOML,
                env=_allow_shallow_env(),
            )
            parser = check_book_links._HeadSeoParser()
            parser.feed((book_dir / "index.html").read_text(encoding="utf-8"))
            parser.close()
            self.assertEqual(len(parser.descriptions), 1)
            self.assertIn("Local-first version control beside Git", parser.descriptions[0])

    def test_summary_parser_degrades_gracefully_without_summary_or_for_unlisted_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_repo = Path(td) / "repo"
            fake_repo.mkdir(parents=True, exist_ok=True)
            book_dir = fake_repo / "book"
            (book_dir / "custom").mkdir(parents=True, exist_ok=True)
            (book_dir / "index.html").write_text(
                "<!DOCTYPE HTML><html><head><title>Ordinality Documentation</title></head>"
                "<body><main><h1>Home</h1><p>Welcome to the custom synthetic documentation hub.</p></main></body></html>\n",
                encoding="utf-8",
            )
            (book_dir / "custom" / "unlisted.html").write_text(
                "<!DOCTYPE HTML><html><head><title>Unlisted Guide - Ordinality Documentation</title></head>"
                "<body><main><h1>Unlisted Guide</h1><p>This chapter is not present in SUMMARY.md.</p></main></body></html>\n",
                encoding="utf-8",
            )
            postprocess_book_seo.postprocess_book_seo(
                book_dir,
                book_toml=BOOK_TOML,
                repo_root=fake_repo,
                site_dir=ROOT / "site",
                env={**_allow_shallow_env(), "SOURCE_DATE_EPOCH": "1700000000"},
            )

            parser = check_book_links._HeadSeoParser()
            parser.feed((book_dir / "custom" / "unlisted.html").read_text(encoding="utf-8"))
            parser.close()
            ld = json.loads(parser.json_ld_blocks[0])
            by_type = {node["@type"]: node for node in ld["@graph"]}
            self.assertNotIn("articleSection", by_type["TechArticle"])
            self.assertEqual(by_type["TechArticle"]["dateModified"], "2023-11-14")
            bc_items = by_type["BreadcrumbList"]["itemListElement"]
            self.assertEqual(
                [(i["position"], i["name"], i["item"]) for i in bc_items],
                [
                    (1, "Ordinality Documentation", "https://ordinality-labs.github.io/ordinality/"),
                    (2, "Unlisted Guide", "https://ordinality-labs.github.io/ordinality/custom/unlisted.html"),
                ],
            )

    def test_extract_page_metadata_handles_colon_terminated_opening_paragraphs(self) -> None:
        html_with_followup = (
            "<html><head><title>Logs</title></head><body><main>"
            "<p>A log is an append-only list of entries numbered from 0. M1 has two kinds:</p>"
            "<p>Every entry of a log declares the log profile and uses one hash algorithm.</p>"
            "</main></body></html>"
        )
        _, desc1 = postprocess_book_seo.extract_page_metadata(html_with_followup, "fallback", "Logs")
        self.assertFalse(desc1.endswith(":"))
        self.assertIn("Every entry of a log declares", desc1)

        html_only_colon = (
            "<html><head><title>OnlyColon</title></head><body><main>"
            "<p>This guide walks through the core Ordinality workflow in five minutes:</p>"
            "</main></body></html>"
        )
        _, desc2 = postprocess_book_seo.extract_page_metadata(html_only_colon, "fallback", "OnlyColon")
        self.assertEqual(desc2, "This guide walks through the core Ordinality workflow in five minutes.")

    def test_pages_workflow_triggers_and_runs_postprocess_before_link_check(self) -> None:
        text = PAGES_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn('"scripts/automation/postprocess_book_seo.py"', text)
        self.assertIn('"scripts/automation/book_seo_support.py"', text)
        self.assertIn('"site/social-cards.json"', text)
        self.assertIn('"site/social-*.jpg"', text)
        self.assertIn("fetch-depth: 0", text)
        self.assertIn("filter: blob:none", text)
        staging_pos = text.find("touch book/.nojekyll")
        postprocess_pos = text.find(
            "python3 scripts/automation/postprocess_book_seo.py --book-dir book --book-toml book.toml"
        )
        check_pos = text.find(
            "python3 scripts/automation/check_book_links.py --book-dir book --book-toml book.toml --rewrite-repo-links m3/format.html"
        )
        upload_pos = text.find("actions/upload-pages-artifact@")
        self.assertGreater(staging_pos, 0)
        self.assertGreater(postprocess_pos, staging_pos)
        self.assertGreater(check_pos, postprocess_pos)
        self.assertGreater(upload_pos, check_pos)


if __name__ == "__main__":
    unittest.main()

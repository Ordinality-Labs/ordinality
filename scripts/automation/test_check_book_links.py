"""Unit tests for scripts/automation/check_book_links.py and pages.yml wiring."""

from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation import check_book_links
except ModuleNotFoundError:
    import check_book_links  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
PAGES_WORKFLOW = ROOT / ".github" / "workflows" / "pages.yml"


class CheckBookLinksTest(unittest.TestCase):
    def _write(self, root: Path, rel: str, content: str) -> Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_valid_book_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._write(
                book,
                "index.html",
                (
                    '<html><body>'
                    '<a href="guides/tutorial.html#step-1">Tutorial</a>'
                    '<a href="m2/">Local CLI</a>'
                    '<a href="/ordinality/prototypes/index.html">Prototypes</a>'
                    '<a href="https://github.com/Ordinality-Labs/ordinality">GitHub</a>'
                    '<a href="#top">Top</a>'
                    '<script src="app.js"></script>'
                    '</body></html>'
                ),
            )
            self._write(book, "guides/tutorial.html", '<a href="../index.html">Home</a>')
            self._write(book, "m2/index.html", '<a href="../guides/tutorial.html">Tutorial</a>')
            self._write(book, "prototypes/index.html", '<a href="./index.html#working-copy">WC</a>')
            self._write(book, "app.js", "console.log('ok');")

            files, links, errors = check_book_links.check_book_links(book, site_url="/ordinality/")
            self.assertEqual(errors, [])
            self.assertEqual(files, 4)
            self.assertGreaterEqual(links, 6)

    def test_synthetic_broken_local_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._write(book, "index.html", '<a href="guides/does-not-exist.html">Broken</a>')

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = check_book_links.main(["--book-dir", str(book), "--site-url", "/ordinality/"])

            self.assertEqual(code, 1)
            self.assertIn("guides/does-not-exist.html", stderr.getvalue())
            self.assertIn("missing target file", stderr.getvalue())

    def test_raw_markdown_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._write(book, "index.html", '<a href="onramp/README.md">Raw MD</a>')
            self._write(book, "onramp/README.md", "# Raw markdown")

            _, _, errors = check_book_links.check_book_links(book, site_url="/ordinality/")
            self.assertEqual(len(errors), 1)
            self.assertIn("unrendered markdown (.md)", errors[0].reason)

    def test_stripped_internal_folder_links_fail_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._write(
                book,
                "index.html",
                (
                    '<a href="m4/operations-guide.html">M4 Ops</a>'
                    '<a href="agent-context/architecture.html">Arch</a>'
                ),
            )

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = check_book_links.main(["--book-dir", str(book), "--site-url", "/ordinality/"])

            self.assertEqual(code, 1)
            self.assertIn("m4/operations-guide.html", stderr.getvalue())
            self.assertIn("agent-context/architecture.html", stderr.getvalue())

    def test_parent_escaping_and_outside_site_url_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._write(
                book,
                "index.html",
                (
                    '<a href="../README.html">Escape</a>'
                    '<a href="/other-site/index.html">Outside site-url</a>'
                ),
            )

            _, _, errors = check_book_links.check_book_links(book, site_url="/ordinality/")
            self.assertEqual(len(errors), 2)
            reasons = [e.reason for e in errors]
            self.assertTrue(any("escapes book root" in r for r in reasons))
            self.assertTrue(any("escapes configured site-url" in r for r in reasons))

    def test_directory_without_index_html_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._write(book, "index.html", '<a href="schemas/">Schemas</a>')
            self._write(book, "schemas/schema.json", "{}")

            _, _, errors = check_book_links.check_book_links(book, site_url="/ordinality/")
            self.assertEqual(len(errors), 1)
            self.assertIn("directory target missing index.html", errors[0].reason)

    def test_load_site_url_from_repo_book_toml(self) -> None:
        self.assertEqual(check_book_links.load_site_url(ROOT / "book.toml"), "/ordinality/")

    def test_staged_repo_prototypes_have_no_broken_or_site_url_escaping_links(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            shutil.copytree(
                ROOT / "docs" / "prototypes",
                book / "prototypes",
                ignore=shutil.ignore_patterns("__pycache__", "*.py", "*.pyc"),
            )
            site_url = check_book_links.load_site_url(ROOT / "book.toml")
            files, links, errors = check_book_links.check_book_links(book, site_url=site_url)
            self.assertGreater(files, 0)
            self.assertGreater(links, 0)
            self.assertEqual(
                errors,
                [],
                "Staged docs/prototypes/ contains broken or site-url-escaping links:\n"
                + "\n".join(e.format() for e in errors),
            )

    def test_rewrite_frozen_repo_links_rewrites_existing_and_fails_on_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._write(repo, "crates/pkg/src/lib.rs", "pub fn ok() {}\n")
            self._write(repo, "crates/pkg/vectors/v1.txt", "vec\n")
            book = repo / "book"
            self._write(
                book,
                "m3/format.html",
                (
                    '<a href="../../crates/pkg/src/lib.rs#L10">code</a>'
                    '<a href="../../crates/pkg/vectors">dir</a>'
                    '<a href="../index.html">home</a>'
                ),
            )
            self._write(book, "index.html", "<html></html>")

            rewritten = check_book_links.rewrite_frozen_repo_links(
                book,
                ["m3/format.html"],
                repo_root=repo,
                git_repo_url="https://github.com/Ordinality-Labs/ordinality",
                src_dir="docs",
            )
            self.assertEqual(rewritten, 2)
            html = (book / "m3/format.html").read_text(encoding="utf-8")
            self.assertIn(
                'href="https://github.com/Ordinality-Labs/ordinality/blob/main/crates/pkg/src/lib.rs#L10"',
                html,
            )
            self.assertIn(
                'href="https://github.com/Ordinality-Labs/ordinality/tree/main/crates/pkg/vectors"',
                html,
            )
            _, _, errors = check_book_links.check_book_links(book, site_url="/ordinality/")
            self.assertEqual(errors, [])

            # A missing repo target must NOT be rewritten and must still fail closed.
            self._write(book, "m3/format.html", '<a href="../../crates/pkg/missing.rs">missing</a>')
            self.assertEqual(
                check_book_links.rewrite_frozen_repo_links(
                    book,
                    ["m3/format.html"],
                    repo_root=repo,
                ),
                0,
            )
            _, _, missing_errors = check_book_links.check_book_links(book, site_url="/ordinality/")
            self.assertEqual(len(missing_errors), 1)
            self.assertIn("escapes book root", missing_errors[0].reason)

    def test_pages_workflow_runs_book_link_check_post_prune_before_upload(self) -> None:
        text = PAGES_WORKFLOW.read_text(encoding="utf-8")
        prune_pos = text.find("rm -rf book/prototypes book/__pycache__ book/m4")
        check_pos = text.find(
            "python3 scripts/automation/check_book_links.py --book-dir book --book-toml book.toml --rewrite-repo-links m3/format.html"
        )
        upload_pos = text.find("actions/upload-pages-artifact@")
        self.assertGreater(prune_pos, 0, "pages.yml must prune internal directories")
        self.assertGreater(check_pos, prune_pos, "check_book_links.py must run after pruning")
        self.assertGreater(upload_pos, check_pos, "check_book_links.py must run before artifact upload")

    def _build_valid_seo_book(self, book: Path) -> None:
        try:
            from scripts.automation import postprocess_book_seo
        except ModuleNotFoundError:
            import postprocess_book_seo  # type: ignore[no-redef]

        self._write(
            book,
            "index.html",
            (
                '<!DOCTYPE HTML><html><head><title>Home</title></head>'
                '<body><main><h1>Home</h1><p>Ordinality documentation home page with overview.</p>'
                '<a href="guides/tutorial.html">Tutorial</a></main></body></html>'
            ),
        )
        self._write(
            book,
            "guides/tutorial.html",
            (
                '<!DOCTYPE HTML><html><head><title>Tutorial</title></head>'
                '<body><main><h1>Tutorial</h1><p>Five-minute onboarding tutorial for ord CLI workflows.</p>'
                '<a href="../index.html">Home</a></main></body></html>'
            ),
        )
        self._write(book, "print.html", "<!DOCTYPE HTML><html><head><title>Print</title></head><body></body></html>")
        self._write(book, "404.html", "<!DOCTYPE HTML><html><head><title>404</title></head><body></body></html>")
        self._write(
            book,
            "prototypes/index.html",
            "<!DOCTYPE HTML><html><head><title>Workbench</title></head><body></body></html>",
        )
        postprocess_book_seo.postprocess_book_seo(
            book,
            book_toml=ROOT / "book.toml",
            env={**os.environ, "ORD_ALLOW_SHALLOW_LASTMOD": "1"},
        )

    def test_check_book_seo_passes_on_postprocessed_book(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._build_valid_seo_book(book)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = check_book_links.main(
                    ["--book-dir", str(book), "--book-toml", str(ROOT / "book.toml")]
                )
            self.assertEqual(code, 0, stderr.getvalue())

    def test_check_book_seo_fails_on_invalid_json_ld_missing_noindex_and_incomplete_sitemap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._build_valid_seo_book(book)

            # Corrupt JSON-LD in tutorial.html
            tut = book / "guides/tutorial.html"
            tut.write_text(
                tut.read_text(encoding="utf-8").replace('"@context"', "{broken"),
                encoding="utf-8",
            )
            # Strip noindex from 404.html
            not_found = book / "404.html"
            not_found.write_text(
                not_found.read_text(encoding="utf-8").replace("noindex, nofollow", "index, follow"),
                encoding="utf-8",
            )
            # Remove tutorial.html from sitemap.xml
            sitemap = book / "sitemap.xml"
            sitemap.write_text(
                re.sub(
                    r"  <url><loc>https://ordinality-labs\.github\.io/ordinality/guides/tutorial\.html</loc><lastmod>[^<]+</lastmod></url>\n",
                    "",
                    sitemap.read_text(encoding="utf-8"),
                ),
                encoding="utf-8",
            )

            errors = check_book_links.check_book_seo(book, site_url="/ordinality/")
            formatted = "\n".join(e.format() for e in errors)
            self.assertIn("invalid JSON-LD", formatted)
            self.assertIn("404.html", formatted)
            self.assertIn("missing canonical chapter URL", formatted)

    def test_check_book_seo_fails_on_missing_extended_og_twitter_staged_asset_and_lastmod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._build_valid_seo_book(book)

            # Strip extended OG/Twitter tags and og:locale from index.html
            idx = book / "index.html"
            idx_text = idx.read_text(encoding="utf-8")
            for pattern in (
                r'<meta property="og:locale"[^>]*>\n?',
                r'<meta property="og:image:type"[^>]*>\n?',
                r'<meta property="og:image:width"[^>]*>\n?',
                r'<meta property="og:image:height"[^>]*>\n?',
                r'<meta property="og:image:alt"[^>]*>\n?',
                r'<meta name="twitter:image:alt"[^>]*>\n?',
            ):
                idx_text = re.sub(pattern, "", idx_text)
            idx.write_text(idx_text, encoding="utf-8")

            # Delete staged docs social image so og:image / twitter:image point to a missing file
            for staged in (book / "assets").glob("social-docs.*.jpg"):
                staged.unlink()

            # Corrupt sitemap.xml: strip <lastmod> from root entry and corrupt tutorial date
            sitemap = book / "sitemap.xml"
            sitemap_text = sitemap.read_text(encoding="utf-8")
            sitemap_text = re.sub(
                r"(<loc>https://ordinality-labs\.github\.io/ordinality/</loc>)<lastmod>[^<]+</lastmod>",
                r"\1",
                sitemap_text,
            )
            sitemap_text = re.sub(
                r"(<loc>https://ordinality-labs\.github\.io/ordinality/guides/tutorial\.html</loc>)<lastmod>[^<]+</lastmod>",
                r"\1<lastmod>2026-02-30</lastmod>",
                sitemap_text,
            )
            sitemap.write_text(sitemap_text, encoding="utf-8")

            errors = check_book_links.check_book_seo(book, site_url="/ordinality/")
            formatted = "\n".join(e.format() for e in errors)
            for expected in (
                'missing OpenGraph tag property="og:locale"',
                'missing OpenGraph tag property="og:image:type"',
                'missing OpenGraph tag property="og:image:width"',
                'missing OpenGraph tag property="og:image:height"',
                'missing OpenGraph tag property="og:image:alt"',
                'missing Twitter Card tag name="twitter:image:alt"',
                "references missing staged file assets/social-docs.",
                "missing <lastmod>",
                "invalid calendar date in <lastmod>",
            ):
                self.assertIn(expected, formatted)

    def test_check_book_seo_fails_on_malformed_graph_json_ld(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            book = Path(td) / "book"
            self._build_valid_seo_book(book)

            # Replace index.html JSON-LD with a legacy flat TechArticle (no @graph, wrong type)
            idx = book / "index.html"
            idx.write_text(
                re.sub(
                    r'<script type="application/ld\+json">.*?</script>',
                    '<script type="application/ld+json">{"@context":"https://schema.org","@type":"TechArticle"}</script>',
                    idx.read_text(encoding="utf-8"),
                ),
                encoding="utf-8",
            )

            # Strip BreadcrumbList, dateModified, and image from guides/tutorial.html @graph
            tut = book / "guides/tutorial.html"
            tut_text = tut.read_text(encoding="utf-8")
            broken_graph = (
                '{"@context":"https://schema.org","@graph":['
                '{"@type":"Organization","name":"Ordinality Labs"},'
                '{"@type":"WebSite","name":"Ordinality Documentation"},'
                '{"@type":"TechArticle","headline":"Tutorial"}'
                ']}'
            )
            tut.write_text(
                re.sub(
                    r'<script type="application/ld\+json">.*?</script>',
                    f'<script type="application/ld+json">{broken_graph}</script>',
                    tut_text,
                ),
                encoding="utf-8",
            )

            errors = check_book_links.check_book_seo(book, site_url="/ordinality/")
            formatted = "\n".join(e.format() for e in errors)
            for expected in (
                "missing non-empty @graph list",
                "@graph missing BreadcrumbList node",
                "Organization missing logo.url",
                "TechArticle missing valid dateModified",
                "TechArticle missing ImageObject image",
            ):
                self.assertIn(expected, formatted)


if __name__ == "__main__":
    unittest.main()

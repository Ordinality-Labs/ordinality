"""Worker build/runtime and external link audit helpers for site/site_audit.py."""

from __future__ import annotations

import html as html_lib
import json
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

DEFAULT_EXTERNAL_LINK_TIMEOUT = 15.0
MAX_WORKER_BUNDLE_BYTES = 350 * 1024


def _expand_docs_links(text: str, docs_url: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        rel_path = match.group(1)
        path_match = re.match(r"^([^#?]*)(.*)$", rel_path)
        assert path_match is not None
        path_part, suffix = path_match.group(1), path_match.group(2)
        if not path_part or path_part == "index.md":
            return f"{docs_url}/README.md{suffix}"
        return f"{docs_url}/{rel_path}"

    return re.sub(r"\{\{docs\}\}/([^\s\"'<>]*)", _replace, text).replace("{{docs}}", docs_url)


def _strip_markdown_code(content: str) -> str:
    """Remove fenced code blocks and inline code spans before scanning Markdown links."""
    cleaned = re.sub(r"```.*?```", "", content, flags=re.DOTALL)
    cleaned = re.sub(r"~~~.*?~~~", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"``[^`]*``|`[^`\n]*`", "", cleaned)
    return cleaned


def _extract_markdown_link_targets(content: str) -> list[str]:
    """Return raw link targets from Markdown inline links/images and reference definitions."""
    cleaned = _strip_markdown_code(content)
    targets: list[str] = []
    for match in re.finditer(r"!?\[[^\]]*\]\(([^)\n]+)\)", cleaned):
        raw = match.group(1).strip()
        if not raw:
            continue
        if raw.startswith("<") and ">" in raw:
            target = raw[1 : raw.index(">")].strip()
        else:
            target = raw.split()[0].strip()
        if target:
            targets.append(target)
    for match in re.finditer(r"^\s*\[[^\]]+\]:\s*(\S+)", cleaned, flags=re.MULTILINE):
        raw = match.group(1).strip()
        if raw.startswith("<") and raw.endswith(">"):
            raw = raw[1:-1].strip()
        if raw:
            targets.append(raw)
    return targets


def _audit_markdown_relative_links(docs_dir: Path, rel_doc: str) -> list[str]:
    """Verify every relative link inside docs/<rel_doc> targets an existing path on disk."""
    errors: list[str] = []
    docs_root = docs_dir.resolve()
    repo_root = docs_root.parent
    repo_tree_present = (repo_root / "Cargo.toml").is_file() or (repo_root / "README.md").is_file()
    md_path = docs_root / rel_doc
    if not md_path.is_file():
        return errors

    content = md_path.read_text(encoding="utf-8")
    for raw_target in _extract_markdown_link_targets(content):
        if raw_target.startswith("#") or raw_target.startswith("//"):
            continue
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", raw_target):
            continue
        target_path = urllib.parse.unquote(raw_target.split("#", 1)[0].split("?", 1)[0]).strip()
        if not target_path or target_path.startswith("/"):
            continue

        resolved = (md_path.parent / target_path).resolve()
        if resolved.is_relative_to(docs_root):
            if not resolved.exists():
                missing_rel = resolved.relative_to(repo_root).as_posix()
                errors.append(
                    f"docs/{rel_doc}: broken relative link {raw_target!r} (missing {missing_rel})"
                )
        elif resolved.is_relative_to(repo_root):
            if repo_tree_present and not resolved.exists():
                missing_rel = resolved.relative_to(repo_root).as_posix()
                errors.append(
                    f"docs/{rel_doc}: broken relative link {raw_target!r} (missing {missing_rel})"
                )
        else:
            errors.append(
                f"docs/{rel_doc}: relative link {raw_target!r} escapes repository root"
            )
    return errors


def _extract_status_limitations_pairs(status_path: Path) -> list[tuple[str, str]]:
    text = status_path.read_text(encoding="utf-8")
    aside_match = re.search(
        r'<aside\b[^>]*class="[^"]*\blimitations\b[^"]*"[^>]*>(.*?)</aside>',
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if not aside_match:
        return []
    pairs: list[tuple[str, str]] = []
    for dt_raw, dd_raw in re.findall(
        r"<dt>(.*?)</dt>\s*<dd>(.*?)</dd>",
        aside_match.group(1),
        flags=re.IGNORECASE | re.DOTALL,
    ):
        dt = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", "", dt_raw))).strip()
        dd = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", "", dd_raw))).strip()
        pairs.append((dt, dd))
    return pairs


def _build_worker_bundle(site_dir: Path) -> tuple[Path | None, str, list[str]]:
    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return None, "", ["missing site/build.mjs"]

    build_proc = subprocess.run(
        ["node", str(build_script)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if build_proc.returncode != 0:
        detail = (build_proc.stderr or build_proc.stdout).strip()
        return None, "", [f"node site/build.mjs failed (exit {build_proc.returncode}): {detail}"]

    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return None, "", ["site/dist/worker.mjs was not generated by site/build.mjs"]
    public_dir = site_dir / "dist" / "public"
    if not public_dir.is_dir():
        return None, "", ["site/dist/public/ was not generated by site/build.mjs"]
    return worker_path, build_proc.stdout, []


def audit_build_and_worker(
    site_dir: Path,
    *,
    max_bundle_bytes: int = MAX_WORKER_BUNDLE_BYTES,
) -> list[str]:
    errors: list[str] = []
    worker_path, build_stdout, build_errors = _build_worker_bundle(site_dir)
    if build_errors or worker_path is None:
        return build_errors

    worker_size = worker_path.stat().st_size
    if worker_size > max_bundle_bytes:
        errors.append(
            f"site/dist/worker.mjs: bundle size {worker_size} bytes exceeds budget ceiling "
            f"of {max_bundle_bytes} bytes"
        )

    packaged_tokens = build_stdout.strip().split()
    packaged_assets = (
        set(packaged_tokens[1:])
        if packaged_tokens and packaged_tokens[0] == "Packaged"
        else set()
    )
    public_dir = site_dir / "dist" / "public"
    worker_source = worker_path.read_text(encoding="utf-8")
    for forbidden in (
        "/workbench/tokens.css",
        "/workbench/app.js",
        "/workbench/Home.html",
        "/workbench/HowItWorks.html",
        "/workbench/TryIt.html",
    ):
        if forbidden in packaged_assets or f'"{forbidden}":' in worker_source:
            errors.append(
                f'site/dist/worker.mjs: unexpected packaged asset key "{forbidden}"'
            )
        if (public_dir / forbidden.lstrip("/")).exists():
            errors.append(
                f'site/dist/public: unexpected static asset file "{forbidden}"'
            )

    node_probe = """
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

let decompressCount = 0;
const NativeDecompressionStream = globalThis.DecompressionStream;
globalThis.DecompressionStream = class CountingDecompressionStream extends NativeDecompressionStream {
  constructor(format) {
    decompressCount += 1;
    super(format);
  }
};

const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const expectedSocialBytes = readFileSync(process.argv[2]);
const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[3]).href);
const assetsEnv = createLocalAssetsEnv(process.argv[4]);
const errors = [];
let statusFaq = null;

async function check(path, method = 'GET') {
  const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }), assetsEnv);
  const bytes = Buffer.from(await res.arrayBuffer());
  return {
    status: res.status,
    ct: res.headers.get('content-type') || '',
    allow: res.headers.get('allow') || '',
    location: res.headers.get('location') || '',
    xcto: res.headers.get('x-content-type-options') || '',
    rp: res.headers.get('referrer-policy') || '',
    xRobotsTag: res.headers.get('x-robots-tag') || '',
    bytes,
    text: bytes.toString('utf8')
  };
}

const social = await check('/assets/social.jpg', 'GET');
if (social.status !== 200 || social.ct !== 'image/jpeg' || social.xcto !== 'nosniff') {
  errors.push(`GET /assets/social.jpg: unexpected response ${social.status} ${social.ct}`);
}
if (!social.bytes.equals(expectedSocialBytes)) {
  errors.push('GET /assets/social.jpg: response bytes do not match site/social.jpg');
}
if (decompressCount !== 0) {
  errors.push(`GET /assets/social.jpg: expected 0 gzip decompressions, got ${decompressCount}`);
}

function extractJsonLd(html) {
  return [...html.matchAll(/<script\\b[^>]*type=["']application\\/ld\\+json["'][^>]*>([\\s\\S]*?)<\\/script>/gi)].map(
    m => m[1]
  );
}

const expectedJsonLdTypes = {
  '/': ['Organization', 'WebSite', 'SoftwareApplication'],
  '/how-it-works/': ['HowTo', 'BreadcrumbList'],
  '/try/': ['HowTo', 'BreadcrumbList'],
  '/docs/': ['TechArticle', 'BreadcrumbList'],
  '/status/': ['FAQPage', 'BreadcrumbList'],
  '/workbench/': ['WebApplication', 'BreadcrumbList']
};

function validateRouteJsonLd(route, html) {
  const blocks = extractJsonLd(html);
  if (blocks.length !== 1) {
    errors.push(`${route}: expected 1 JSON-LD script block, got ${blocks.length}`);
    return;
  }
  if (blocks[0].includes('<')) {
    errors.push(`${route}: JSON-LD script block contains unescaped '<'`);
  }
  let doc;
  try {
    doc = JSON.parse(blocks[0]);
  } catch (err) {
    errors.push(`${route}: invalid JSON-LD (${err.message})`);
    return;
  }
  if (doc['@context'] !== 'https://schema.org') {
    errors.push(`${route}: unexpected JSON-LD @context ${JSON.stringify(doc['@context'])}`);
  }
  if (!Array.isArray(doc['@graph']) || doc['@graph'].length === 0) {
    errors.push(`${route}: JSON-LD @graph must be a non-empty array`);
    return;
  }
  const types = new Set(doc['@graph'].map(node => node && node['@type']).filter(Boolean));
  for (const expectedType of expectedJsonLdTypes[route]) {
    if (!types.has(expectedType)) {
      errors.push(`${route}: JSON-LD @graph missing @type ${expectedType}`);
    }
  }
  if (route === '/') {
    const sw = doc['@graph'].find(node => node && node['@type'] === 'SoftwareApplication');
    if (sw) {
      if (sw['@id'] !== 'https://ordinality.dev/#software') {
        errors.push(`/: unexpected SoftwareApplication @id ${sw['@id']}`);
      }
      if (sw.softwareVersion !== '0.1.0') {
        errors.push(`/: unexpected SoftwareApplication softwareVersion ${sw.softwareVersion}`);
      }
      if (sw.operatingSystem !== 'macOS, Linux, Windows') {
        errors.push(`/: unexpected SoftwareApplication operatingSystem ${sw.operatingSystem}`);
      }
      if (sw.codeRepository !== 'https://github.com/Ordinality-Labs/ordinality') {
        errors.push(`/: unexpected SoftwareApplication codeRepository ${sw.codeRepository}`);
      }
      if (!String(sw.license || '').includes('LICENSE')) {
        errors.push(`/: SoftwareApplication missing license URL`);
      }
    }
  }
  if (route === '/status/') {
    const faq = doc['@graph'].find(node => node && node['@type'] === 'FAQPage');
    if (faq && Array.isArray(faq.mainEntity)) {
      statusFaq = faq.mainEntity.map(item => [
        String(item?.name || ''),
        String(item?.acceptedAnswer?.text || '')
      ]);
    } else {
      errors.push('/status/: FAQPage missing mainEntity array');
    }
  }
}

const expectedSitemapRoutes = Object.keys(expectedJsonLdTypes);
for (const route of ['/', '/how-it-works/', '/try/', '/docs/', '/status/']) {
  const r = await check(route, 'GET');
  if (r.status !== 200) errors.push(`${route}: expected 200, got ${r.status}`);
  if (r.ct !== 'text/html; charset=utf-8') errors.push(`${route}: unexpected content-type ${r.ct}`);
  if (r.xRobotsTag !== '') errors.push(`${route}: unexpected X-Robots-Tag ${r.xRobotsTag}`);
  if (/\\{\\{\\w+\\}\\}/.test(r.text)) errors.push(`${route}: unexpanded template placeholder`);
  if (!r.text.includes(`<link rel="canonical" href="https://ordinality.dev${route}">`)) errors.push(`${route}: missing canonical link`);
  if (r.text.includes('/404.html')) errors.push(`${route}: nav or page references /404.html`);
  if (r.text.toLowerCase().includes('ordinality-labs.github.io')) errors.push(`${route}: references disabled GitHub Pages host`);
  if (!r.text.includes('href="/workbench/"')) errors.push(`${route}: missing Workbench nav link`);
  validateRouteJsonLd(route, r.text);
  if (!r.text.includes(`<meta property="og:url" content="https://ordinality.dev${route}">`)) {
    errors.push(`${route}: missing og:url meta tag`);
  }
  if (r.text.includes('name="robots" content="noindex"')) {
    errors.push(`${route}: indexable route must not emit noindex`);
  }
  const hashedCsLinks = r.text.match(/href="\\/assets\\/control-states\\.[0-9a-f]{16}\\.css"/g) || [];
  if (hashedCsLinks.length !== 1) {
    errors.push(`${route}: expected exactly 1 hashed /assets/control-states.<hash>.css link, got ${hashedCsLinks.length}`);
  }
  if (r.text.includes('href="/assets/control-states.css"')) {
    errors.push(`${route}: must not reference unhashed /assets/control-states.css`);
  }
}

const siteCssRes = await check('/assets/site.css', 'GET');
if (siteCssRes.status !== 200) {
  errors.push(`GET /assets/site.css: expected 200, got ${siteCssRes.status}`);
} else if (/@import\\s+(?:url\\()?["'][^"']*control-states\\.css["']\\)?/.test(siteCssRes.text)) {
  errors.push('GET /assets/site.css: must not @import control-states.css');
}

const wbRoot = await check('/workbench/', 'GET');
if (wbRoot.status !== 200) errors.push(`GET /workbench/: expected 200, got ${wbRoot.status}`);
if (wbRoot.ct !== 'text/html; charset=utf-8') errors.push(`GET /workbench/: unexpected content-type ${wbRoot.ct}`);
if (!/href="\\/assets\\/ordinality-icon(?:\\.[0-9a-f]{16})?\\.svg"/.test(wbRoot.text)) errors.push('GET /workbench/: missing /assets/ordinality-icon.svg favicon');
if (!wbRoot.text.includes('class="wordmark-icon"')) errors.push('GET /workbench/: missing Ordinality SVG brand mark');
if (wbRoot.text.includes('<span class="wordmark-mark" aria-hidden="true">Ø</span>')) errors.push('GET /workbench/: still renders raw Ø text glyph instead of SVG mark');
if (!wbRoot.text.includes('href="/how-it-works/"')) errors.push('GET /workbench/: missing rewritten /how-it-works/ link');
if (!wbRoot.text.includes('href="/try/"')) errors.push('GET /workbench/: missing rewritten /try/ link');
if (wbRoot.text.includes('href="HowItWorks.html"') || wbRoot.text.includes('href="TryIt.html"')) {
  errors.push('GET /workbench/: contains unrewritten HowItWorks.html or TryIt.html link');
}
for (const retHref of ['href="/"', 'href="/docs/"', 'href="/status/"']) {
  if (!wbRoot.text.includes(retHref)) errors.push(`GET /workbench/: missing site return link ${retHref}`);
}
validateRouteJsonLd('/workbench/', wbRoot.text);
if (/<title>[^<]*\\(1280px\\)[^<]*<\\/title>/i.test(wbRoot.text)) {
  errors.push('GET /workbench/: title still includes (1280px)');
}
if (!wbRoot.text.includes('<title>Ordinality Workbench | Interactive browser walkthrough</title>')) {
  errors.push('GET /workbench/: missing cleaned workbench title');
}
if (!/<meta name="description" content="[^"]+">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing meta description');
}
if (!wbRoot.text.includes('<meta name="theme-color" content="#F8FAFC">')) {
  errors.push('GET /workbench/: missing theme-color meta tag');
}
if (!wbRoot.text.includes('<link rel="canonical" href="https://ordinality.dev/workbench/">')) {
  errors.push('GET /workbench/: missing canonical link');
}
for (const tag of [
  '<meta property="og:type" content="website">',
  '<meta property="og:site_name" content="Ordinality">',
  '<meta property="og:url" content="https://ordinality.dev/workbench/">',
  '<meta property="og:title" content="Ordinality Workbench | Interactive browser walkthrough">',
  '<meta property="og:description" content="',
  '<meta property="og:image:width" content="1200">',
  '<meta property="og:image:height" content="630">',
  '<meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
  '<meta name="twitter:card" content="summary_large_image">',
  '<meta name="twitter:title" content="Ordinality Workbench | Interactive browser walkthrough">',
  '<meta name="twitter:description" content="',
  '<meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
  'href="#action-log"',
  'href="#working-copy"',
]) {
  if (!wbRoot.text.includes(tag)) {
    errors.push(`GET /workbench/: missing metadata tag ${tag}`);
  }
}
if (!/<meta property="og:image" content="https:\\/\\/ordinality\\.dev\\/assets\\/social\\.[0-9a-f]{16}\\.jpg">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing fingerprinted og:image meta tag');
}
if (!/<meta name="twitter:image" content="https:\\/\\/ordinality\\.dev\\/assets\\/social\\.[0-9a-f]{16}\\.jpg">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing fingerprinted twitter:image meta tag');
}
if (/href=["']index\\.html(?:#[^"']*)?["']/.test(wbRoot.text)) {
  errors.push('GET /workbench/: contains non-canonical index.html link');
}

const wbHead = await check('/workbench/', 'HEAD');
if (wbHead.status !== 200) errors.push(`HEAD /workbench/: expected 200, got ${wbHead.status}`);
if (wbHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD /workbench/: unexpected content-type ${wbHead.ct}`);
if (wbHead.text.length !== 0) errors.push(`HEAD /workbench/: expected empty body, got ${wbHead.text.length} bytes`);

const expectedRedirects = [
  ['/workbench', '/workbench/'],
  ['/Home.html', '/workbench/#working-copy'],
  ['/HowItWorks.html', '/how-it-works/'],
  ['/TryIt.html', '/try/'],
  ['/workbench/index.html', '/workbench/'],
  ['/workbench/index.html?ref=audit', '/workbench/?ref=audit'],
  ['/workbench/index.html?foo=bar', '/workbench/?foo=bar'],
  ['/workbench/Home.html', '/workbench/#working-copy'],
  ['/workbench/Home.html?ref=audit', '/workbench/?ref=audit#working-copy'],
  ['/workbench/HowItWorks.html', '/how-it-works/'],
  ['/workbench/HowItWorks.html?ref=audit', '/how-it-works/?ref=audit'],
  ['/workbench/TryIt.html', '/try/'],
  ['/workbench/TryIt.html?ref=audit', '/try/?ref=audit']
];

for (const [fromPath, expectedLocation] of expectedRedirects) {
  for (const method of ['GET', 'HEAD']) {
    const r = await check(fromPath, method);
    if (r.status !== 308 || r.location !== expectedLocation || r.text.length !== 0) {
      errors.push(`${method} ${fromPath}: expected 308 -> ${expectedLocation} with empty body, got ${r.status} -> ${r.location} (${r.text.length} bytes)`);
    }
    if (r.xcto !== 'nosniff' || r.rp !== 'no-referrer') {
      errors.push(`${method} ${fromPath}: missing security headers (xcto=${r.xcto}, rp=${r.rp})`);
    }
  }
}

const assetsCss = await check('/assets/tokens.css', 'GET');
if (assetsCss.status !== 200 || assetsCss.ct !== 'text/css; charset=utf-8' || assetsCss.xcto !== 'nosniff') {
  errors.push(`GET /assets/tokens.css: unexpected response ${assetsCss.status} ${assetsCss.ct}`);
}

const wbStylesheets = wbRoot.text.match(/<link\\b[^>]*rel="stylesheet"[^>]*>/gi) || [];
if (wbStylesheets.length !== 1 || !/href="\\/workbench\\/workbench-core\\.[0-9a-f]{16}\\.css"/.test(wbStylesheets[0])) {
  errors.push(`GET /workbench/: expected single bundled stylesheet /workbench/workbench-core.<hash>.css, got ${wbStylesheets.length}`);
}
const wbScripts = wbRoot.text.match(/<script\\b[^>]*src="[^"]+"[^>]*>/gi) || [];
if (wbScripts.length !== 1 || !/src="\\/workbench\\/workbench-core\\.[0-9a-f]{16}\\.js"/.test(wbScripts[0]) || !/\\bdefer\\b/.test(wbScripts[0])) {
  errors.push(`GET /workbench/: expected single deferred script /workbench/workbench-core.<hash>.js, got ${wbScripts.length}`);
}
if (wbRoot.text.includes('./tokens.css') || wbRoot.text.includes('./app.js')) {
  errors.push('GET /workbench/: must not reference unbundled raw prototype assets');
}

const wbCss = await check('/workbench/workbench-core.css', 'GET');
if (wbCss.status !== 200 || wbCss.ct !== 'text/css; charset=utf-8' || wbCss.xcto !== 'nosniff') {
  errors.push(`GET /workbench/workbench-core.css: unexpected response ${wbCss.status} ${wbCss.ct}`);
}

const wbJs = await check('/workbench/workbench-core.js', 'GET');
if (wbJs.status !== 200 || wbJs.ct !== 'text/javascript; charset=utf-8' || wbJs.xcto !== 'nosniff') {
  errors.push(`GET /workbench/workbench-core.js: unexpected response ${wbJs.status} ${wbJs.ct}`);
}

for (const chunk of [
  '/workbench/chunks/pr-workbench.js',
  '/workbench/chunks/view-agent-ops.js',
  '/workbench/chunks/view-trust-hosted.js',
  '/workbench/chunks/cli-drawer.js',
  '/workbench/chunks/workbench-controls-cmds.js',
  '/workbench/chunks/repo-fixtures-auth-v2.js',
  '/workbench/chunks/repo-fixtures-core-sdk.js'
]) {
  const c = await check(chunk, 'GET');
  if (c.status !== 200 || c.ct !== 'text/javascript; charset=utf-8' || c.xcto !== 'nosniff') {
    errors.push(`GET ${chunk}: unexpected response ${c.status} ${c.ct}`);
  }
}

for (const excluded of ['/workbench/tokens.css', '/workbench/app.js']) {
  const ex = await check(excluded, 'GET');
  if (ex.status !== 404) {
    errors.push(`GET ${excluded}: expected 404 (excluded raw prototype asset), got ${ex.status}`);
  }
}

const nfGet = await check('/definitely-not-a-route', 'GET');
if (nfGet.status !== 404) errors.push(`GET 404: expected 404, got ${nfGet.status}`);
if (nfGet.ct !== 'text/html; charset=utf-8') errors.push(`GET 404: expected text/html; charset=utf-8, got ${nfGet.ct}`);
if (nfGet.xRobotsTag !== 'noindex') errors.push(`GET 404: expected X-Robots-Tag: noindex, got ${nfGet.xRobotsTag}`);
if (!nfGet.text.includes('<!doctype html>')) errors.push('GET 404: response does not use site/layout.html');
if (/\\{\\{\\w+\\}\\}/.test(nfGet.text)) errors.push('GET 404: unexpanded template placeholder');
if (!nfGet.text.includes('<meta name="robots" content="noindex">')) errors.push('GET 404: missing noindex robots meta tag');
if (nfGet.text.includes('rel="canonical"')) errors.push('GET 404: must not emit rel="canonical"');
if (nfGet.text.includes('og:')) errors.push('GET 404: must not emit og: tags');
if (nfGet.text.includes('twitter:')) errors.push('GET 404: must not emit twitter: tags');
if (!nfGet.text.includes('href="/"')) errors.push('GET 404: missing link back to /');
if (!nfGet.text.includes('href="/docs/"')) errors.push('GET 404: missing link to /docs/');
if (!nfGet.text.includes('href="/try/"')) errors.push('GET 404: missing link to /try/');
if (!nfGet.text.includes('href="/workbench/"')) errors.push('GET 404: missing link to /workbench/');
if (extractJsonLd(nfGet.text).length !== 0) errors.push('GET 404: must not include JSON-LD script tags');

const nfHead = await check('/definitely-not-a-route', 'HEAD');
if (nfHead.status !== 404) errors.push(`HEAD 404: expected 404, got ${nfHead.status}`);
if (nfHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD 404: expected text/html; charset=utf-8, got ${nfHead.ct}`);
if (nfHead.xRobotsTag !== 'noindex') errors.push(`HEAD 404: expected X-Robots-Tag: noindex, got ${nfHead.xRobotsTag}`);
if (nfHead.bytes.length !== 0) errors.push(`HEAD 404: expected empty body, got ${nfHead.bytes.length} bytes`);

const direct404 = await check('/404.html', 'GET');
if (direct404.status !== 404) errors.push(`GET /404.html: expected 404, got ${direct404.status}`);
if (direct404.xRobotsTag !== 'noindex') errors.push(`GET /404.html: expected X-Robots-Tag: noindex, got ${direct404.xRobotsTag}`);
if (!direct404.text.includes('<meta name="robots" content="noindex">')) errors.push('GET /404.html: missing noindex robots meta tag');
if (direct404.text.includes('rel="canonical"')) errors.push('GET /404.html: must not emit rel="canonical"');
if (direct404.text.includes('og:')) errors.push('GET /404.html: must not emit og: tags');
if (direct404.text.includes('twitter:')) errors.push('GET /404.html: must not emit twitter: tags');
if (/\\{\\{\\w+\\}\\}/.test(direct404.text)) errors.push('GET /404.html: unexpanded template placeholder');
if (extractJsonLd(direct404.text).length !== 0) errors.push('GET /404.html: must not include JSON-LD script tags');

const sitemap = await check('/sitemap.xml', 'GET');
if (sitemap.status !== 200) errors.push(`GET /sitemap.xml: expected 200, got ${sitemap.status}`);
if (sitemap.text.includes('404')) errors.push('GET /sitemap.xml: must not include 404 route');
for (const route of expectedSitemapRoutes) {
  if (!sitemap.text.includes(`<loc>https://ordinality.dev${route}</loc>`)) {
    errors.push(`GET /sitemap.xml: missing expected route https://ordinality.dev${route}`);
  }
}

if (!workerMod.routes || typeof workerMod.routes !== 'object') {
  errors.push('missing packaged routes manifest in site/dist/worker.mjs');
} else {
  const sitemapRoutes = new Set(
    [...sitemap.text.matchAll(/<loc>https:\\/\\/ordinality\\.dev([^<]+)<\\/loc>/g)].map(m => m[1])
  );
  const packagedHtmlRoutes = new Set();
  for (const [route, mime] of Object.entries(workerMod.routes)) {
    if (!mime.startsWith('text/html')) continue;
    const r = await check(route, 'GET');
    if (r.status === 200) {
      packagedHtmlRoutes.add(route);
      if (!sitemapRoutes.has(route)) {
        errors.push(`packaged HTTP 200 HTML route missing from /sitemap.xml: ${route}`);
      }
    }
  }
  for (const route of sitemapRoutes) {
    if (!packagedHtmlRoutes.has(route)) {
      errors.push(`/sitemap.xml route is not a packaged HTTP 200 HTML route: ${route}`);
    }
  }
}

const tryPage = await check('/try/', 'GET');
if (tryPage.text.includes('schema_version')) errors.push('GET /try/: contains legacy schema_version');
if (tryPage.text.includes('"result":')) errors.push('GET /try/: contains legacy top-level "result"');
if (!tryPage.text.includes('"schema": "ordinality.cli.v1"')) errors.push('GET /try/: missing ordinality.cli.v1 initial JSON');

const siteJs = await check('/assets/site.js', 'GET');
if (siteJs.status !== 200) errors.push(`GET /assets/site.js: expected 200, got ${siteJs.status}`);
if (siteJs.text.includes('__CLI_FIXTURES__')) errors.push('GET /assets/site.js: unexpanded __CLI_FIXTURES__ placeholder');
if (siteJs.text.includes('schema_version')) errors.push('GET /assets/site.js: contains legacy schema_version');
if (!siteJs.text.includes('"ordinality.cli.v1"')) errors.push('GET /assets/site.js: missing injected cli-fixtures.json payload');

const method405 = await check('/', 'POST');
if (method405.status !== 405) errors.push(`POST /: expected 405, got ${method405.status}`);

if (decompressCount !== 0) {
  errors.push(`static assets runtime: expected 0 gzip decompressions total, got ${decompressCount}`);
}

console.log(JSON.stringify({ errors, statusFaq }));
"""
    probe_proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            node_probe,
            str(worker_path),
            str(site_dir / "social.jpg"),
            str(site_dir / "assets_shim.mjs"),
            str(public_dir),
        ],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if probe_proc.returncode != 0:
        detail = (probe_proc.stderr or probe_proc.stdout).strip()
        return [f"worker runtime probe failed (exit {probe_proc.returncode}): {detail}"]

    try:
        payload = json.loads(probe_proc.stdout)
    except json.JSONDecodeError as exc:
        return [f"worker runtime probe emitted invalid JSON: {exc}"]

    for err in payload.get("errors", []):
        errors.append(f"worker runtime: {err}")

    status_path = site_dir / "status.html"
    expected_faq = _extract_status_limitations_pairs(status_path) if status_path.is_file() else []
    actual_faq = [tuple(pair) for pair in (payload.get("statusFaq") or [])]
    if len(expected_faq) != 5:
        errors.append(f"site/status.html: expected 5 limitations entries, found {len(expected_faq)}")
    elif actual_faq != expected_faq:
        errors.append(
            "worker runtime: /status/ FAQPage entries do not match visible limitations in site/status.html"
        )

    return errors



class _AnchorHrefParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.hrefs.append(value.strip())


def extract_worker_external_links(site_dir: Path) -> tuple[dict[str, set[str]], list[str]]:
    """Extract unique external HTTP(S) anchor URLs rendered across all Worker HTML routes."""
    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return {}, ["external link check: missing site/dist/worker.mjs (run `node site/build.mjs` first)"]

    node_probe = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[2]).href);
const assetsEnv = createLocalAssetsEnv(process.argv[3]);
const worker = workerMod.default;
const routes = ['/', '/how-it-works/', '/try/', '/docs/', '/status/', '/404.html', '/workbench/'];
const pages = {};
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }), assetsEnv);
  pages[route] = await res.text();
}
console.log(JSON.stringify({ pages }));
"""
    probe_proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            node_probe,
            str(worker_path),
            str(site_dir / "assets_shim.mjs"),
            str(site_dir / "dist" / "public"),
        ],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if probe_proc.returncode != 0:
        detail = (probe_proc.stderr or probe_proc.stdout).strip()
        return {}, [f"external link check: worker probe failed (exit {probe_proc.returncode}): {detail}"]

    try:
        payload = json.loads(probe_proc.stdout)
    except json.JSONDecodeError as exc:
        return {}, [f"external link check: worker probe emitted invalid JSON: {exc}"]

    url_routes: dict[str, set[str]] = {}
    for route, html in payload.get("pages", {}).items():
        parser = _AnchorHrefParser()
        parser.feed(html)
        parser.close()
        for href in parser.hrefs:
            if href.startswith("http://") or href.startswith("https://"):
                clean_url = href.split("#", 1)[0]
                url_routes.setdefault(clean_url, set()).add(route)
    return url_routes, []


def _probe_external_url(url: str, timeout: float) -> tuple[int | None, str | None]:
    """Check whether an external URL returns HTTP 200 (HEAD with GET fallback)."""
    headers = {"User-Agent": "ordinality-site-audit/1.0"}
    for attempt in range(2):
        status: int | None = None
        error_detail: str | None = None
        for method in ("HEAD", "GET"):
            req = urllib.request.Request(url, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    status = int(resp.status)
                    error_detail = None
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                error_detail = f"HTTP {exc.code}"
            except urllib.error.URLError as exc:
                status = None
                error_detail = str(exc.reason)
            except OSError as exc:
                status = None
                error_detail = str(exc)

            if status == 200:
                return 200, None
            if method == "HEAD" and status in (403, 405, 501):
                continue
            break

        if status in (429, 500, 502, 503, 504) and attempt == 0:
            time.sleep(1.0)
            continue
        return status, error_detail
    return None, "unreachable"


def audit_external_links(
    site_dir: Path,
    *,
    timeout: float = DEFAULT_EXTERNAL_LINK_TIMEOUT,
    fetcher: Callable[[str, float], tuple[int | None, str | None]] | None = None,
) -> list[str]:
    """Verify every external HTTP(S) anchor URL rendered in site/dist/worker.mjs returns HTTP 200."""
    url_routes, errors = extract_worker_external_links(site_dir)
    if errors:
        return errors

    probe = fetcher or _probe_external_url
    for url in sorted(url_routes):
        status, detail = probe(url, timeout)
        if status != 200:
            routes = ", ".join(sorted(url_routes[url]))
            reason = f"HTTP {status}" if status is not None else (detail or "request failed")
            errors.append(
                f"external link check: {url} returned {reason} (referenced on {routes})"
            )
    return errors

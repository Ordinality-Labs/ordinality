import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const file = name => new URL(name, import.meta.url);
const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const read = name => readFileSync(file(name), 'utf8');
const origin = 'https://ordinality.dev';
const repo = 'https://github.com/Ordinality-Labs/ordinality';
const docs = 'https://github.com/Ordinality-Labs/ordinality/blob/main/docs';
const walkthrough = '/workbench/';
const navItems = [
  ['/how-it-works/', 'How it works'],
  ['/try/', 'Try it'],
  ['/docs/', 'Docs'],
  ['/workbench/', 'Workbench']
];
const pages = [
  ['/', 'home', "Ordinality | Verifiable version control for humans and coding agents",
    "See what you and your coding agent changed, undo a single task and share a signed record of the work with a reviewer."],
  ['/how-it-works/', 'workflow', "How Ordinality works | From snapshot to signed history",
    "Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file."],
  ['/try/', 'try', "Try Ordinality | Prebuilt binaries, installers, container and source build",
    "Try Ordinality 0.1.0 early developer preview on macOS, Linux, or Windows via prebuilt binaries, installer scripts, the GHCR container, or a local Cargo source build with Git-colocated ord init."],
  ['/docs/', 'docs', "Ordinality documentation | Guides, Git colocation, proofs and tools",
    "Browse the repository documentation and built-in browser walkthrough, Git colocation and proof guides, ord-tui, editors/vscode, and draft file format specifications."],
  ['/status/', 'status', "Project status | Ordinality",
    "Ordinality 0.1.0 early developer preview status on macOS, Linux, and Windows, covering Git colocation, ord-tui, editors/vscode, docs/prototypes/, and draft format and compliance limitations."]
];
const repoDocEntries = [
  ['Repository documentation index', `${docs}/index.md`, 'Repository documentation covering tutorials, CLI reference, Git colocation, proofs, and draft file formats.'],
  ['Five-minute onboarding tutorial', `${docs}/guides/tutorial.md`, 'Step-by-step guide to initializing a repository and recording signed changes.'],
  ['Five-minute proof demo', `${docs}/guides/five-minute-demo.md`, 'End-to-end demonstration of creating and verifying portable .ocp proof bundles offline.'],
  ['CLI command reference', `${docs}/reference/cli-commands.md`, 'Reference for ord commands, flags, and ordinality.cli.v1 JSON envelopes.'],
  ['Local CLI guide', `${docs}/m2/README.md`, 'Local history, agent runs, and selective undo guide.'],
  ['Git colocation guide', `${docs}/m3/README.md`, 'Using ord init beside .git with ord git sync and ord git mapping.'],
  ['Core format specification (DRAFT)', `${docs}/format-spec/README.md`, 'Unfrozen draft file format specification.'],
  ['Interactive browser walkthrough', `${origin}${walkthrough}`, 'Zero-install client-side walkthrough built from docs/prototypes/.'],
  ['GitHub repository', repo, 'Source code, releases, ord-tui sidecar, and editors/vscode extension.']
];
const layout = read('layout.html');
const blobs = {};
const routes = {};
const assetUrls = new Map();
const workbenchAssetUrls = new Map();

function storeBlob(content) {
  const buf = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
  const hash = createHash('sha256').update(buf).digest('hex').slice(0, 16);
  if (!Object.hasOwn(blobs, hash)) {
    const gz = gzipSync(buf, { level: 9 });
    blobs[hash] = [gz.toString('base64'), gz.byteLength];
  }
  return { hash, length: buf.byteLength };
}
function add(path, type, content, immutable = false) {
  const mime = typeof content === 'string' ? `${type}; charset=utf-8` : type;
  const { hash, length } = storeBlob(content);
  routes[path] = [mime, hash, length, immutable ? 1 : 0];
  return { mime, hash, length };
}

function fingerprintPath(path, hash) {
  const dot = path.lastIndexOf('.');
  return `${path.slice(0, dot)}.${hash}${path.slice(dot)}`;
}

function addStatic(path, type, content, urlMap) {
  const mime = typeof content === 'string' ? `${type}; charset=utf-8` : type;
  const { hash, length } = storeBlob(content);
  const fingerprinted = fingerprintPath(path, hash);
  routes[fingerprinted] = [mime, hash, length, 1];
  routes[path] = [mime, hash, length, 0];
  urlMap.set(path, fingerprinted);
  return fingerprinted;
}

addStatic('/assets/tokens.css', 'text/css', read('../docs/prototypes/tokens.css'), assetUrls);
addStatic('/assets/site.css', 'text/css', read('site.css'), assetUrls);
addStatic('/assets/site.js', 'text/javascript', read('site.js'), assetUrls);
addStatic('/assets/ordinality-icon.svg', 'image/svg+xml', read('ordinality-icon.svg'), assetUrls);
addStatic('/assets/social.jpg', 'image/jpeg', readFileSync(file('social.jpg')), assetUrls);

function rewriteAssetRefs(html) {
  let out = html;
  for (const [unhashed, fingerprinted] of assetUrls) {
    out = out.replaceAll(unhashed, fingerprinted);
  }
  return out;
}

function formatUtcDate(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}
function lastModDate(relPaths) {
  const existing = relPaths.filter(rel => existsSync(new URL(rel, `file://${repoRoot}`)));
  const candidates = existing.length > 0 ? existing : relPaths;
  try {
    const raw = execFileSync(
      'git',
      ['log', '-1', '--format=%ct', '--', ...candidates],
      { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
    ).trim();
    if (/^\d+$/.test(raw)) {
      return formatUtcDate(Number(raw) * 1000);
    }
  } catch {
    // Fall through to SOURCE_DATE_EPOCH or source file mtime when Git history is unavailable.
  }
  const sourceDateEpoch = process.env.SOURCE_DATE_EPOCH?.trim();
  if (sourceDateEpoch && /^\d+$/.test(sourceDateEpoch)) {
    return formatUtcDate(Number(sourceDateEpoch) * 1000);
  }
  let latestMs = 0;
  for (const rel of existing) {
    const mtimeMs = statSync(new URL(rel, `file://${repoRoot}`)).mtimeMs;
    if (mtimeMs > latestMs) latestMs = mtimeMs;
  }
  return formatUtcDate(latestMs || Date.now());
}
const htmlEntities = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  middot: '·',
  mdash: '—',
  ndash: '–',
  rsquo: '’',
  lsquo: '‘',
  rdquo: '”',
  ldquo: '“',
  rarr: '→'
};
function decodeEntities(text) {
  return text.replace(/&(?:#(\d+)|#x([0-9a-fA-F]+)|([a-zA-Z]+));/g, (match, dec, hex, named) => {
    if (dec) return String.fromCodePoint(Number(dec));
    if (hex) return String.fromCodePoint(Number.parseInt(hex, 16));
    return Object.hasOwn(htmlEntities, named) ? htmlEntities[named] : match;
  });
}
function resolveUrl(href) {
  if (href.startsWith('/')) return `${origin}${href}`;
  return href;
}
function htmlToMarkdown(html) {
  const codeBlocks = [];
  let text = html
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, '')
    .replace(/<button\b[^>]*class="[^"]*\bcopy\b[^"]*"[^>]*>[\s\S]*?<\/button>/gi, '')
    .replace(/<span\b[^>]*aria-hidden="true"[^>]*>[\s\S]*?<\/span>/gi, '')
    .replace(/<pre\b[^>]*>\s*<code\b[^>]*>([\s\S]*?)<\/code>\s*<\/pre>/gi, (_, code) => {
      const idx = codeBlocks.push(decodeEntities(code).replace(/\r\n/g, '\n').trimEnd()) - 1;
      return `\n\n@@CODEBLOCK_${idx}@@\n\n`;
    });

  // Convert HTML tables to Markdown tables.
  text = text.replace(/<table\b[^>]*>([\s\S]*?)<\/table>/gi, (_, tableHtml) => {
    const captionMatch = tableHtml.match(/<caption\b[^>]*>([\s\S]*?)<\/caption>/i);
    const rows = [];
    for (const rowMatch of tableHtml.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
      const cells = [];
      for (const cellMatch of rowMatch[1].matchAll(/<(?:th|td)\b[^>]*>([\s\S]*?)<\/(?:th|td)>/gi)) {
        cells.push(inlineHtmlToMarkdown(cellMatch[1]).replace(/\|/g, '\\|'));
      }
      if (cells.length > 0) rows.push(cells);
    }
    const out = [];
    if (captionMatch) {
      const caption = inlineHtmlToMarkdown(captionMatch[1]);
      if (caption) out.push(`**${caption}**`, '');
    }
    if (rows.length > 0) {
      out.push(`| ${rows[0].join(' | ')} |`);
      out.push(`| ${rows[0].map(() => '---').join(' | ')} |`);
      for (const row of rows.slice(1)) {
        out.push(`| ${row.join(' | ')} |`);
      }
    }
    return `\n\n${out.join('\n')}\n\n`;
  });

  // Convert definition list pairs (<dt>/<dd>) to Markdown bullets.
  text = text.replace(
    /<dt\b[^>]*>([\s\S]*?)<\/dt>\s*<dd\b[^>]*>([\s\S]*?)<\/dd>/gi,
    (_, dt, dd) => `\n- **${inlineHtmlToMarkdown(dt)}**: ${inlineHtmlToMarkdown(dd)}\n`
  );

  // Convert headings (shifted by 2 levels inside each page section).
  text = text.replace(/<h([1-4])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_, level, inner) => {
    const hashes = '#'.repeat(Math.min(6, Number(level) + 2));
    return `\n\n${hashes} ${inlineHtmlToMarkdown(inner)}\n\n`;
  });

  // Convert list items.
  text = text.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => {
    const item = inlineHtmlToMarkdown(inner);
    return item ? `\n- ${item}` : '';
  });

  // Convert paragraphs and figure captions.
  text = text.replace(/<(?:p|figcaption)\b[^>]*>([\s\S]*?)<\/(?:p|figcaption)>/gi, (_, inner) => {
    const body = inlineHtmlToMarkdown(inner);
    return body ? `\n\n${body}\n\n` : '';
  });

  // Convert remaining inline elements and strip residual block tags.
  text = text
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:div|section|article|aside|figure|ul|ol|dl|noscript|button)>/gi, '\n')
    .replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
      const cleanLabel = inlineHtmlToMarkdown(label);
      return cleanLabel ? `[${cleanLabel}](${resolveUrl(href)})` : resolveUrl(href);
    })
    .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code) => `\`${decodeEntities(code).trim()}\``)
    .replace(/<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi, (_, inner) => `**${inlineHtmlToMarkdown(inner)}**`)
    .replace(/<em\b[^>]*>([\s\S]*?)<\/em>/gi, (_, inner) => `*${inlineHtmlToMarkdown(inner)}*`)
    .replace(/<[^>]+>/g, ' ');

  text = decodeEntities(text)
    .split('\n')
    .map(line => line.replace(/[ \t]+/g, ' ').trim())
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return text.replace(/@@CODEBLOCK_(\d+)@@/g, (_, idx) => `\`\`\`\n${codeBlocks[Number(idx)]}\n\`\`\``);
}
function inlineHtmlToMarkdown(html) {
  return decodeEntities(
    html
      .replace(/<a\b[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi, (_, href, label) => {
        const cleanLabel = inlineHtmlToMarkdown(label);
        return cleanLabel ? `[${cleanLabel}](${resolveUrl(href)})` : resolveUrl(href);
      })
      .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, code) => `\`${decodeEntities(code).trim()}\``)
      .replace(/<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi, (_, inner) => `**${inlineHtmlToMarkdown(inner)}**`)
      .replace(/<em\b[^>]*>([\s\S]*?)<\/em>/gi, (_, inner) => `*${inlineHtmlToMarkdown(inner)}*`)
      .replace(/<[^>]+>/g, ' ')
  ).replace(/\s+/g, ' ').trim();
}
function buildLlmsTxt() {
  const pageLinks = [
    ...pages.map(([path, , title, description]) => `- [${title}](${origin}${path}): ${description}`),
    `- [Ordinality Workbench](${origin}/workbench/): Interactive 12-view browser workbench running on local static fixtures modeled on ord CLI output.`
  ];
  const resourceLinks = [
    ...repoDocEntries.map(([title, url, description]) => `- [${title}](${resolveUrl(url)}): ${description}`),
    `- [Full site content](${origin}/llms-full.txt): Complete plain-text Markdown rendering of all public pages on ordinality.dev.`
  ];
  return [
    '# Ordinality',
    '',
    `> ${pages[0][3]}`,
    '',
    '## Pages',
    '',
    ...pageLinks,
    '',
    '## Documentation & Resources',
    '',
    ...resourceLinks,
    ''
  ].join('\n');
}
function buildLlmsFullTxt(renderedPages) {
  const sections = renderedPages.map(({ path, title, description, html }) => {
    const mainMatch = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
    const mainMarkdown = htmlToMarkdown(mainMatch ? mainMatch[1] : '');
    return [
      `## ${title}`,
      '',
      `URL: ${origin}${path}`,
      '',
      description,
      '',
      mainMarkdown
    ].join('\n');
  });
  return [
    '# Ordinality',
    '',
    `> ${pages[0][3]}`,
    '',
    `Site: ${origin}/`,
    `Repository: ${repo}`,
    `Documentation: ${docs}/index.md`,
    `Walkthrough: ${resolveUrl(walkthrough)}`,
    '',
    sections.join('\n\n---\n\n'),
    ''
  ].join('\n');
}
function renderPage(path, id, title, description) {
  const nav = navItems.map(([href, label]) =>
    `<li><a href="${href}"${path === href ? ' aria-current="page"' : ''}>${label}</a></li>`).join('\n');
  const bodyClass = id === '404' ? 'not-found' : id;
  const seoHead = id === '404'
    ? '<meta name="robots" content="noindex">'
    : [
        `<link rel="canonical" href="${origin}${path}">`,
        '<meta property="og:type" content="website">',
        '<meta property="og:site_name" content="Ordinality">',
        `<meta property="og:url" content="${origin}${path}">`,
        `<meta property="og:title" content="${title}">`,
        `<meta property="og:description" content="${description}">`,
        `<meta property="og:image" content="${origin}/assets/social.jpg">`,
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        '<meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
        '<meta name="twitter:card" content="summary_large_image">',
        `<meta name="twitter:title" content="${title}">`,
        `<meta name="twitter:description" content="${description}">`,
        `<meta name="twitter:image" content="${origin}/assets/social.jpg">`,
        '<meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">'
      ].join('\n  ');
  const mainHtml = read(`${id}.html`)
    .replaceAll('{{repo}}', repo)
    .replaceAll('{{docs}}', docs)
    .replaceAll('{{walkthrough}}', walkthrough);
  const parts = { id: bodyClass, nav, title, description, path, origin, repo, docs, walkthrough,
    seoHead, main: mainHtml };
  return rewriteAssetRefs(layout.replace(/\{\{(\w+)\}\}/g, (_, key) => parts[key]));
}
const renderedPages = [];
for (const [path, id, title, description] of pages) {
  const html = renderPage(path, id, title, description);
  add(path, 'text/html', html);
  renderedPages.push({ path, id, title, description, html });
}
add('/404.html', 'text/html', renderPage(
  '/404.html',
  '404',
  'Page not found | Ordinality',
  'The requested page could not be found on ordinality.dev.'
));
add('/robots.txt', 'text/plain', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
add('/llms.txt', 'text/plain', buildLlmsTxt());
add('/llms-full.txt', 'text/plain', buildLlmsFullTxt(renderedPages));

// Package runtime workbench index.html, CSS, and JS assets under /workbench/, excluding legacy HTML stubs, Python scripts, and docs.
const protoDir = new URL('../docs/prototypes/', import.meta.url);
const mimeByExt = {
  '.html': 'text/html',
  '.css': 'text/css',
  '.js': 'text/javascript'
};
const protoFiles = existsSync(protoDir)
  ? readdirSync(protoDir)
      .filter(name => name === 'index.html' || /\.(css|js)$/.test(name))
      .sort()
  : [];
const protoHtmlFiles = [];
const protoAssetFiles = protoFiles
  .filter(name => {
    if (name.endsWith('.html')) {
      protoHtmlFiles.push(name);
      return false;
    }
    return true;
  })
  .sort((a, b) => (a === 'tokens.css' ? -1 : b === 'tokens.css' ? 1 : a.localeCompare(b)));

for (const name of protoAssetFiles) {
  const ext = name.slice(name.lastIndexOf('.'));
  const mime = mimeByExt[ext];
  let content = readFileSync(new URL(name, protoDir), 'utf8');
  if (ext === '.css' && workbenchAssetUrls.has('/workbench/tokens.css')) {
    const tokensName = workbenchAssetUrls.get('/workbench/tokens.css').slice('/workbench/'.length);
    content = content.replaceAll('@import "./tokens.css";', `@import "./${tokensName}";`);
  }
  addStatic(`/workbench/${name}`, mime, content, workbenchAssetUrls);
}

function rewriteWorkbenchRefs(html) {
  let out = rewriteAssetRefs(html);
  for (const [unhashed, fingerprinted] of workbenchAssetUrls) {
    const name = unhashed.slice('/workbench/'.length);
    out = out
      .replaceAll(`href="./${name}"`, `href="${fingerprinted}"`)
      .replaceAll(`src="./${name}"`, `src="${fingerprinted}"`);
  }
  return out;
}

for (const name of protoHtmlFiles) {
  let content = readFileSync(new URL(name, protoDir), 'utf8');
  if (name === 'index.html') {
    const workbenchTitle = 'Ordinality Workbench | Interactive browser walkthrough';
    const workbenchDescription =
      'Explore Ordinality in your browser: inspect working-copy changes, review signed agent runs, try selective undo, and verify proofs in an interactive walkthrough.';
    const workbenchHead = [
      `<title>${workbenchTitle}</title>`,
      `  <meta name="description" content="${workbenchDescription}">`,
      '  <meta name="theme-color" content="#F8FAFC">',
      `  <link rel="canonical" href="${origin}/workbench/">`,
      '  <link rel="icon" href="/assets/ordinality-icon.svg" type="image/svg+xml">',
      '  <meta property="og:type" content="website">',
      '  <meta property="og:site_name" content="Ordinality">',
      `  <meta property="og:url" content="${origin}/workbench/">`,
      `  <meta property="og:title" content="${workbenchTitle}">`,
      `  <meta property="og:description" content="${workbenchDescription}">`,
      `  <meta property="og:image" content="${origin}/assets/social.jpg">`,
      '  <meta property="og:image:width" content="1200">',
      '  <meta property="og:image:height" content="630">',
      '  <meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
      '  <meta name="twitter:card" content="summary_large_image">',
      `  <meta name="twitter:title" content="${workbenchTitle}">`,
      `  <meta name="twitter:description" content="${workbenchDescription}">`,
      `  <meta name="twitter:image" content="${origin}/assets/social.jpg">`,
      '  <meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">'
    ].join('\n');
    content = content
      .replace(/<title>[^<]*<\/title>/, workbenchHead)
      .replaceAll('href="index.html"', 'href="/workbench/"')
      .replaceAll('href="index.html#', 'href="/workbench/#')
      .replaceAll('href="HowItWorks.html"', 'href="/how-it-works/"')
      .replaceAll('href="TryIt.html"', 'href="/try/"');
    add('/workbench/', mimeByExt['.html'], rewriteWorkbenchRefs(content));
  } else {
    add(`/workbench/${name}`, mimeByExt['.html'], rewriteWorkbenchRefs(content));
  }
}

const sitemapRoutes = [
  ...pages.map(([path, id]) => [path, [`site/${id}.html`, 'site/layout.html']]),
  ['/workbench/', protoFiles.length > 0 ? protoFiles.map(name => `docs/prototypes/${name}`) : ['docs/prototypes/index.html']]
];
add('/sitemap.xml', 'application/xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${sitemapRoutes.map(([path, sources]) => `  <url><loc>${origin}${path}</loc><lastmod>${lastModDate(sources)}</lastmod></url>`).join('\n')}
</urlset>`);

// The live Worker serves an explicit asset map, not the workspace directory.
mkdirSync(file('dist/'), { recursive: true });
writeFileSync(
  file('dist/worker.mjs'),
  `${read('handler.mjs')}\nconst data=${JSON.stringify({ blobs, routes })};\nexport default createHandler(data);\n`
);
console.log('Packaged', Object.keys(routes).join(' '));

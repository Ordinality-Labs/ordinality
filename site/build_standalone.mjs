import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { minifyCss, minifyHtml, minifyJs } from './minify.mjs';

function escapeInlineScript(jsText) {
  return jsText
    .replace(/<\/script/gi, '<\\/script')
    .replace(/[\u2600-\u27BF]/g, ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

const standalonePages = [
  [
    'HowItWorks.html',
    'workflow',
    'How Ordinality works | From snapshot to signed history',
    'Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file.'
  ],
  [
    'TryIt.html',
    'try',
    'Try Ordinality | Prebuilt binaries, installers, container',
    'Install Ordinality 0.1.0 preview on macOS, Linux, or Windows via prebuilt binaries, installer scripts, the GHCR container, or Cargo source.'
  ]
];

function rewriteStandaloneLinks(html, { origin, docs, repo }) {
  return html
    .replaceAll('href="/how-it-works/"', 'href="HowItWorks.html"')
    .replaceAll('href="/try/"', 'href="TryIt.html"')
    .replaceAll('href="/pricing/"', `href="${origin}/pricing/"`)
    .replaceAll('href="/portal/"', `href="${origin}/portal/"`)
    .replaceAll('href="/docs/"', `href="${docs}/index.md"`)
    .replaceAll('href="/status/"', `href="${repo}#important-limitations"`)
    .replaceAll('href="/workbench/#', 'href="index.html#')
    .replaceAll('data-wf-href="/workbench/#', 'data-wf-href="index.html#')
    .replaceAll('data-wb-href="/workbench/#', 'data-wb-href="index.html#')
    .replaceAll('href="/workbench/"', 'href="index.html#working-copy"');
}

export function writeStandalonePrototypes({
  read,
  layout,
  protoDir,
  origin,
  repo,
  docs,
  siteCssInlined,
  siteJsBundled,
  tryInitStatusHtml,
  tryInitDiffHtml,
  tryInitJsonPillHtml,
  tryInitJsonHtml,
  escapeHtmlAttr,
  expandDocsLinks
}) {
  if (process.env.ORD_SKIP_STANDALONE_WRITE === '1') {
    return;
  }

  const standaloneNavItems = [
    ['HowItWorks.html', 'How it works'],
    ['TryIt.html', 'Try it'],
    [`${docs}/index.md`, 'Docs'],
    ['index.html#working-copy', 'Workbench']
  ];

  const iconSvgDataUri = `data:image/svg+xml;base64,${Buffer.from(read('ordinality-icon.svg'), 'utf8').toString('base64')}`;
  const logoPngDataUri = `data:image/png;base64,${readFileSync(new URL('ordinality-logo.png', import.meta.url)).toString('base64')}`;
  const standaloneSiteCss = minifyCss(siteCssInlined);
  const standaloneSiteJs = escapeInlineScript(
    minifyJs(
      siteJsBundled.replace(/\/\* @status-only-start \*\/[\s\S]*?\/\* @status-only-end \*\//g, ''),
      'standalone-site.js'
    )
  ).trim();

  function renderStandalonePrototype(fileName, id, title, description) {
    const nav = standaloneNavItems
      .map(
        ([href, label]) =>
          `<li><a href="${href}"${href === fileName ? ' aria-current="page"' : ''}>${label}</a></li>`
      )
      .join('\n');
    const escapedTitle = escapeHtmlAttr(title);
    const escapedDescription = escapeHtmlAttr(description);
    let mainHtml = expandDocsLinks(read(`${id}.html`))
      .replaceAll('{{repo}}', repo)
      .replaceAll('{{walkthrough}}', 'index.html#working-copy');
    if (id === 'try') {
      mainHtml = mainHtml
        .replaceAll('{{try_init_status}}', () => tryInitStatusHtml)
        .replaceAll('{{try_init_diff}}', () => tryInitDiffHtml)
        .replaceAll('{{try_init_json_pill}}', () => tryInitJsonPillHtml)
        .replaceAll('{{try_init_json}}', () => tryInitJsonHtml);
    }
    mainHtml = rewriteStandaloneLinks(mainHtml, { origin, docs, repo });

    const standaloneStyles =
      `<style>@layer control-primitives, site-base, control-states, site-overrides;</style>\n` +
      `  <link rel="stylesheet" href="./tokens.css">\n` +
      `  <link rel="stylesheet" href="./control-states.css">\n` +
      `  <style>\n${standaloneSiteCss}\n  </style>`;
    const parts = {
      id,
      nav,
      title: escapedTitle,
      description: escapedDescription,
      path: fileName,
      origin,
      repo,
      docs,
      walkthrough: 'index.html#working-copy',
      seoHead: '',
      styles: standaloneStyles,
      scripts: '',
      jsonld: '',
      main: mainHtml
    };

    let html = layout.replace(/\{\{(\w+)\}\}/g, (_, key) => {
      if (!(key in parts)) {
        throw new Error(`renderStandalonePrototype: missing layout placeholder {{${key}}}`);
      }
      return parts[key];
    });
    html = html
      .replaceAll('/assets/ordinality-icon.svg', iconSvgDataUri)
      .replaceAll('/assets/ordinality-logo.png', logoPngDataUri)
      .replace('<a class="skip" href="#main">Skip to content</a>', '<a class="skip skip-link" href="#main-content">Skip to content</a>')
      .replace('<a class="brand" href="/">', '<a class="brand" href="index.html#working-copy">')
      .replace('<main id="main" tabindex="-1">', '<main id="main-content" tabindex="-1">')
      .replace('<footer class="wrap">', '<footer class="wrap" data-prototype-disclosure="static-preview">')
      .replace('<span>Ordinality</span>', '<span>Ordinality &middot; Static prototype backed by simulated local fixtures</span>')
      .replace('href="/pricing/"', `href="${origin}/pricing/"`)
      .replace('href="/portal/"', `href="${origin}/portal/"`)
      .replace('href="/status/"', `href="${repo}#important-limitations"`)
      .replace('</body>', `  <script src="./cli-envelope.js"></script>\n  <script>\n${standaloneSiteJs}\n  </script>\n</body>`)
      .replace(/^[ \t]+$/gm, '');

    return `${minifyHtml(html)}\n`;
  }

  const standaloneOutDir = process.env.ORD_STANDALONE_OUT_DIR
    ? new URL(
        process.env.ORD_STANDALONE_OUT_DIR.endsWith('/')
          ? process.env.ORD_STANDALONE_OUT_DIR
          : `${process.env.ORD_STANDALONE_OUT_DIR}/`,
        `file://${process.cwd()}/`
      )
    : protoDir;
  if (process.env.ORD_STANDALONE_OUT_DIR) {
    mkdirSync(standaloneOutDir, { recursive: true });
  }
  if (existsSync(standaloneOutDir)) {
    for (const [fileName, id, title, description] of standalonePages) {
      writeFileSync(
        new URL(fileName, standaloneOutDir),
        renderStandalonePrototype(fileName, id, title, description)
      );
    }
  }
}

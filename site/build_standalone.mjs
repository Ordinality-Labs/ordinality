import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { minifyCss, minifyHtml, minifyJs } from './minify.mjs';

const esc = js => js.replace(/<\/script/gi, '<\\/script').replace(/[\u2600-\u27BF]/g, ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);

const pages = [
  ['HowItWorks.html', 'workflow', 'How Ordinality works | From snapshot to signed history',
    'Follow a dashboard update through signed saves, an agent run and a selective undo. See how a reviewer checks a change from a single file.'],
  ['TryIt.html', 'try', 'Try Ordinality | Prebuilt binaries, installers, container',
    'Install Ordinality 0.1.0 preview on macOS, Linux, or Windows via prebuilt binaries, installer scripts, the GHCR container, or Cargo source.']
];

export function writeStandalonePrototypes({ read, layout, protoDir, origin, repo, docs, siteCssInlined, siteJsBundled, tryInitStatusHtml: sH, tryInitDiffHtml: dH, tryInitJsonPillHtml: pH, tryInitJsonHtml: jH, escapeHtmlAttr, expandDocsLinks }) {
  if (process.env.ORD_SKIP_STANDALONE_WRITE === '1') return;
  const wk = 'index.html#working-copy';
  const navItems = [['HowItWorks.html', 'How it works'], ['TryIt.html', 'Try it'], [`${docs}/index.md`, 'Docs'], [wk, 'Workbench']];
  const iconUri = `data:image/svg+xml;base64,${Buffer.from(read('ordinality-icon.svg'), 'utf8').toString('base64')}`;
  const styles = `<style>@layer control-primitives, site-base, control-states, site-overrides;</style>\n  <link rel="stylesheet" href="./tokens.css">\n  <link rel="stylesheet" href="./control-states.css">\n  <style>\n${minifyCss(siteCssInlined)}\n  </style>`;
  const js = esc(minifyJs(siteJsBundled.replace(/\/\* @status-only-start \*\/[\s\S]*?\/\* @status-only-end \*\//g, ''), 'standalone-site.js')).trim();
  const links = [
    ['href="/how-it-works/"', 'href="HowItWorks.html"'], ['href="/try/"', 'href="TryIt.html"'],
    ['href="/pricing/"', `href="${origin}/pricing/"`], ['href="/portal/"', `href="${origin}/portal/"`],
    ['href="/docs/"', `href="${docs}/index.md"`], ['href="/status/"', `href="${repo}#important-limitations"`],
    ['href="/workbench/#', 'href="index.html#'], ['data-wf-href="/workbench/#', 'data-wf-href="index.html#'],
    ['data-wb-href="/workbench/#', 'data-wb-href="index.html#'], ['href="/workbench/"', `href="${wk}"`]
  ];
  const reps = [
    ['/assets/ordinality-icon.svg', iconUri, 1],
    ['<a class="skip" href="#main">Skip to content</a>', '<a class="skip skip-link" href="#main-content">Skip to content</a>'],
    ['<a class="brand" href="/">', `<a class="brand" href="${wk}">`],
    ['<main id="main" tabindex="-1">', '<main id="main-content" tabindex="-1">'],
    ['<footer class="wrap">', '<footer class="wrap" data-prototype-disclosure="static-preview">'],
    ['<span>Ordinality</span>', '<span>Ordinality &middot; Static prototype backed by simulated local fixtures</span>'],
    ...links.slice(2, 4), links[5]
  ];
  function render(fileName, id, title, description) {
    const nav = navItems.map(([h, l]) => `<li><a href="${h}"${h === fileName ? ' aria-current="page"' : ''}>${l}</a></li>`).join('\n');
    let main = expandDocsLinks(read(`${id}.html`)).replaceAll('{{repo}}', repo).replaceAll('{{walkthrough}}', wk);
    if (id === 'try') main = main.replace(/\s+data-(?:fixtures|try)-src="[^"]*"/g, '').replaceAll('{{try_init_status}}', () => sH).replaceAll('{{try_init_diff}}', () => dH).replaceAll('{{try_init_json_pill}}', () => pH).replaceAll('{{try_init_json}}', () => jH);
    main = links.reduce((s, [a, b]) => s.replaceAll(a, b), main);
    const parts = { id, nav, title: escapeHtmlAttr(title), description: escapeHtmlAttr(description), path: fileName, origin, repo, docs, walkthrough: wk, seoHead: '', styles, scripts: '', jsonld: '', main };
    const html = reps.reduce((s, [a, b, all]) => (all ? s.replaceAll(a, b) : s.replace(a, b)),
      layout.replace(/\{\{(\w+)\}\}/g, (_, k) => { if (!(k in parts)) throw new Error(`renderStandalonePrototype: missing layout placeholder {{${k}}}`); return parts[k]; }))
      .replace('</body>', `  <script src="./cli-envelope.js"></script>\n  <script>\n${js}\n  </script>\n</body>`)
      .replace(/^[ \t]+$/gm, '');
    return `${minifyHtml(html)}\n`;
  }
  const outEnv = process.env.ORD_STANDALONE_OUT_DIR;
  const outDir = outEnv ? new URL(outEnv.endsWith('/') ? outEnv : `${outEnv}/`, `file://${process.cwd()}/`) : protoDir;
  if (outEnv) mkdirSync(outDir, { recursive: true });
  if (existsSync(outDir)) for (const [f, id, t, d] of pages) writeFileSync(new URL(f, outDir), render(f, id, t, d));
}

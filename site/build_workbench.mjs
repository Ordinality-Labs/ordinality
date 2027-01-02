import vm from 'node:vm';

export const WORKBENCH_TITLE = 'Ordinality Workbench | Interactive browser walkthrough';
export const WORKBENCH_DESCRIPTION =
  'Explore Ordinality in your browser: inspect working-copy diffs, review signed agent runs, try selective undo, and verify proofs interactively.';

export function extractWorkbenchViews(rawHtml) {
  const views = [];
  const seen = new Set();
  const tabRe = /<button\b[^>]*class="[^"]*\bnav-tab\b[^"]*"[^>]*data-view="([^"]+)"[^>]*>([\s\S]*?)<\/button>/gi;
  for (const match of rawHtml.matchAll(tabRe)) {
    const id = match[1].trim();
    const label = match[2].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
    if (!id || !label || seen.has(id)) continue;
    seen.add(id);
    views.push({ hash: `#${id}`, label });
  }
  views.push({ hash: '#working-copy?cli=1', label: 'CLI Command Drawer' });
  return views;
}

export const WORKBENCH_LAYER_ORDER =
  '@layer control-primitives, workbench-base, control-states, workbench-overrides;';

export const workbenchCoreCssFiles = [
  'tokens.css', 'control-states.css', 'styles.css', 'workbench-layout.css',
  'workbench-controls.css', 'workbench-extensions.css', 'interactive-readouts.css'
];

export const workbenchLazyCssChunks = {
  'cli-drawer': ['cli-drawer.css', 'cli-drawer-autocomplete.css'],
  'pr-workbench': ['pr-workbench.css', 'pr-workbench-readouts.css'],
  'workbench-views': [
    'view-conflict-resolver.css', 'view-bridge-proofs.css', 'view-offline-proofs.css',
    'view-more-secondary.css', 'view-agent-evolog.css', 'workbench-views.css', 'workbench-secondary-views.css'
  ],
  'workbench-agent-rehearsal': ['workbench-agent-rehearsal.css'],
  'walkthrough-chrome': ['walkthrough-chrome.css']
};

export const workbenchCoreJsFiles = [
  'live-announcer.js', 'aria-state.js', 'keyboard-widgets.js', 'home-fixtures.js',
  'hunk-selection.js', 'workbench-controls.js', 'home-workbench.js', 'fixtures.js',
  'repo-fixtures.js', 'shell-bus.js', 'workbench-mobile-chrome.js', 'app.js'
];

export const workbenchLazyChunks = {
  'command-router': ['ord-cli-builders.js', 'command-router.js'],
  'shell-state-cache': ['shell-state-cache.js'],
  'focus-manager': ['focus-manager.js'],
  'app-view-adapters': ['app-view-adapters.js'],
  'hunk-patch-engine': ['hunk-patch-engine.js'],
  'proof-eval': ['fixtures-offline-proofs.js', 'view-offline-proofs-eval.js'],
  'view-conflict-resolver': ['fixtures-conflict-resolver.js', 'resolver-receipt.js', 'view-conflict-resolver.js'],
  'view-git-bridge': ['fixtures-git-bridge.js', 'view-git-bridge.js'],
  'view-offline-proofs': ['view-offline-proofs.js'],
  'view-action-log': ['fixtures-action-log.js', 'action-log-controls.js', 'view-action-log.js'],
  'view-rehearsal-matrix': ['fixtures-rehearsal.js', 'view-rehearsal-matrix.js'],
  'workbench-extensions': ['workbench-extensions.js'],
  'pr-workbench': ['pr-fixtures.js', 'pr-workbench-comments.js', 'pr-workbench-cli.js', 'pr-workbench.js'],
  'view-agent-ops': ['fixtures-agent-ops.js', 'view-agent-controls.js', 'view-agent-cli.js', 'view-agent-events.js', 'view-agent-evolog.js', 'view-agent-ops.js'],
  'view-trust-hosted': ['fixtures-trust-hosted.js', 'view-trust-hosted-controls.js', 'view-trust-hosted-cli.js', 'view-trust-hosted-events.js', 'view-trust-hosted.js'],
  'cli-drawer': ['command-router-help.js', 'cli-drawer-autocomplete.js', 'cli-drawer.js'],
  'workbench-controls-cmds': ['repo-doctor.js', 'workbench-branches-history.js', 'workbench-controls-cmds.js'],
  'repo-fixtures-auth-v2': ['home-fixtures-auth-v2.js', 'repo-fixtures-auth-v2.js'],
  'repo-fixtures-core-sdk': ['home-fixtures-core-sdk.js', 'repo-fixtures-core-sdk.js']
};

export const workbenchLazyViewChunks = {
  'conflict-resolver': 'view-conflict-resolver',
  'git-bridge': 'view-git-bridge',
  'offline-proofs': 'view-offline-proofs',
  'action-log': 'view-action-log',
  'rehearsal-matrix': 'view-rehearsal-matrix',
  'agent-guardrails': 'view-agent-ops',
  'op-diff-evolog': 'view-agent-ops',
  'key-trust-blame': 'view-trust-hosted',
  'hosted-policy-gates': 'view-trust-hosted'
};

const COLD_LOAD_LIVE_REGIONS = {
  'rehearsal-matrix': '<div class="save-feedback" id="rehearsal-feedback" role="status" aria-live="polite"></div>',
  'agent-guardrails': '<div class="save-feedback" id="agent-action-feedback" role="status" aria-live="polite"></div>',
  'key-trust-blame': '<div class="save-feedback mt-0" id="key-trust-feedback" role="status" aria-live="polite"></div>',
  'hosted-policy-gates': '<div class="save-feedback" id="hosted-sync-feedback" role="status" aria-live="polite"></div>'
};

export function extractLazyViewPanels(rawHtml, minifyHtml = s => s) {
  const templates = {};
  let shellHtml = rawHtml;
  for (const viewName of Object.keys(workbenchLazyViewChunks)) {
    const openRe = new RegExp(`<section\\b[^>]*id="view-${escapeRegex(viewName)}"[^>]*>`);
    const openMatch = openRe.exec(shellHtml);
    if (!openMatch) {
      throw new Error(`Missing lazy view panel #view-${viewName} in docs/prototypes/index.html`);
    }
    const sectionStart = openMatch.index;
    const innerStart = sectionStart + openMatch[0].length;
    const tagRe = /<\/?section\b[^>]*>/gi;
    tagRe.lastIndex = innerStart;
    let depth = 1;
    let closeStart = -1;
    let closeEnd = -1;
    for (let m = tagRe.exec(shellHtml); m; m = tagRe.exec(shellHtml)) {
      if (m[0].startsWith('</')) {
        depth -= 1;
        if (depth === 0) {
          closeStart = m.index;
          closeEnd = m.index + m[0].length;
          break;
        }
      } else {
        depth += 1;
      }
    }
    if (closeStart === -1) {
      throw new Error(`Unclosed <section> for #view-${viewName} in docs/prototypes/index.html`);
    }
    const innerHtml = shellHtml.slice(innerStart, closeStart);
    const h1Match = innerHtml.match(/^\s*(<h1\b[^>]*class="sr-only"[^>]*>[\s\S]*?<\/h1>)\s*([\s\S]*)$/);
    if (!h1Match) {
      throw new Error(`Missing <h1 class="sr-only"> in #view-${viewName}`);
    }
    const h1Tag = h1Match[1];
    const bodyHtml = h1Match[2].trim();
    const containerOpen = '<div class="workbench-container">';
    const hasContainer = bodyHtml.startsWith(containerOpen) && bodyHtml.endsWith('</div>');
    const templateRaw = hasContainer
      ? bodyHtml.slice(containerOpen.length, -'</div>'.length).trim()
      : bodyHtml;
    templates[viewName] = minifyHtml(templateRaw);
    const liveRegion = COLD_LOAD_LIVE_REGIONS[viewName] || '';
    const replaceAttr = hasContainer ? '' : ' data-lazy-replace="outer"';
    const minimalShell =
      `${openMatch[0]}\n` +
      `        ${h1Tag}\n` +
      `        <div class="workbench-container" data-lazy-template="${viewName}"${replaceAttr}>${liveRegion}</div>\n` +
      `      </section>`;
    shellHtml = shellHtml.slice(0, sectionStart) + minimalShell + shellHtml.slice(closeEnd);
  }
  return { shellHtml, templates };
}

export function splitCliEnvelope(rawSource) {
  const buildersRe = /\/\* @cli-envelope-builders-start \*\/([\s\S]*?)\/\* @cli-envelope-builders-end \*\//;
  const exportsRe = /,?\s*\/\* @cli-envelope-builders-exports-start \*\/([\s\S]*?)\/\* @cli-envelope-builders-exports-end \*\//;
  const buildersMatch = rawSource.match(buildersRe);
  const exportsMatch = rawSource.match(exportsRe);
  if (!buildersMatch || !exportsMatch) {
    throw new Error('Missing @cli-envelope-builders markers in docs/prototypes/cli-envelope.js');
  }
  const coreJs = rawSource
    .replace(buildersRe, '')
    .replace(exportsRe, '');
  const buildersJs = `(function (root) {
  'use strict';
  var api = root && root.OrdCliEnvelope;
  if (!api) return;
  var SCHEMA = api.SCHEMA;
  var MIB_BYTES = 1024 * 1024;
  var HOSTED_INNER_SCHEMAS = api.HOSTED_INNER_SCHEMAS;
  var supportsJson = api.supportsJson;
  var cliEnvelope = api.cliEnvelope;
  function serialize(obj, options) {
    var pretty = options && (options === true || options.pretty);
    return pretty ? JSON.stringify(obj, null, 2) : JSON.stringify(obj);
  }
  function shortPrefix(value, len) {
    if (value === null || value === undefined) return null;
    var s = String(value);
    return s.length <= len ? s : s.slice(0, len);
  }
  function arrVal(v) { return Array.isArray(v) ? v : []; }
  function strArr(v) { return Array.isArray(v) ? v.map(String) : []; }
  function optVal(v) { return v !== undefined ? v : null; }
  function buildCheckout(c) {
    var o = c || {};
    return { written: Number(o.written) || 0, removed: Number(o.removed) || 0, rescued: Number(o.rescued) || 0, unmaterialized: Number(o.unmaterialized) || 0, pending: Number(o.pending) || 0 };
  }
${buildersMatch[1]}
  Object.assign(api, {
${exportsMatch[1]}
  });
})(typeof window !== 'undefined' ? window : globalThis);
`;
  return { coreJs, buildersJs };
}

const escapeRegex = str => String(str).replace(/[.+?^${}()|[\]\\]/g, '\\$&');

function matchesSparse(sparse, filePath) {
  if (!sparse?.enabled || !Array.isArray(sparse.patterns) || sparse.patterns.length === 0) return true;
  return sparse.patterns.some(pat => {
    const normalized = String(pat || '').trim().replace(/^\/+/, '');
    if (!normalized) return true;
    if (!normalized.includes('*')) return new RegExp(`^${escapeRegex(normalized.replace(/\/+$/, ''))}(?:/|$)`).test(filePath);
    const reStr = normalized.split('**').map(part => part.split('*').map(escapeRegex).join('[^/]*')).join('.*');
    return new RegExp(`^${reStr}$`).test(filePath);
  });
}

export function prerenderInitialWorkingCopy({ readProto, escapeHtmlAttr: ea, escapeHtmlText: et }) {
  const sandbox = { window: null };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(readProto('cli-envelope.js'), sandbox, { filename: 'cli-envelope.js' });
  vm.runInContext(readProto('home-fixtures.js'), sandbox, { filename: 'home-fixtures.js' });
  const fixtures = sandbox.HOME_WORKBENCH_FIXTURES;
  const repoId = fixtures.defaultRepoId || 'my-team/app-repo@main';
  const repoData = fixtures.repoWorkspaces[repoId];
  const revIdx = typeof repoData.defaultRevisionIndex === 'number' ? repoData.defaultRevisionIndex : fixtures.defaultRevisionIndex;
  const rev = repoData.revisions[revIdx];
  const fileOrder = repoData.fileOrder || fixtures.fileOrder;
  const selectedFile = rev.defaultFile || fileOrder[0];
  const entry = rev.files[selectedFile];
  const hunksHtml = (entry.hunks || [])
    .map((hunk, idx) => {
      const statusBadgeId = idx === 0 ? ' id="hunk-status-badge"' : '';
      const revertBtnId = idx === 0 ? ' id="btn-revert-hunk"' : '';
      const linesWrapId = idx === 0 ? ' id="wc-diff-lines"' : '';
      const selectCtrl =
        hunk.status === 'modified'
          ? `<label class="hunk-select-label"><input type="checkbox" class="hunk-select-checkbox" data-hunk-id="${ea(hunk.id)}" checked aria-label="Select hunk ${ea(hunk.header)} for patch operation">Select</label>`
          : '';
      const linesHtml = (hunk.lines || [])
        .map(line => {
          const oldCls = line.type === 'del' ? 'line-num is-del' : 'line-num';
          const newCls = line.type === 'add' ? 'line-num is-add' : 'line-num';
          const oldTxt = line.oldLine !== null ? String(line.oldLine) : '';
          const newTxt = line.newLine !== null ? String(line.newLine) : '';
          return `<div class="diff-line diff-line-${ea(line.type)}"><span class="${oldCls}">${oldTxt}</span><span class="${newCls}">${newTxt}</span><span class="line-code">${et(line.text)}</span></div>`;
        })
        .join('');
      return (
        `<div class="hunk-block" data-hunk-id="${ea(hunk.id)}">` +
        `<div class="hunk-header">` +
        `<div class="hunk-header-left"><span class="hunk-range">${et(hunk.header)}</span>` +
        `<span class="hunk-status-pill is-${ea(hunk.status)}" data-hunk-status="${ea(hunk.status)}"${statusBadgeId}>${et(hunk.status.toUpperCase())}</span></div>` +
        `<div class="hunk-actions">${selectCtrl}<button type="button" class="btn-hunk btn-hunk-revert"${revertBtnId} data-hunk-action="revert">${hunk.status === 'reverted' ? 'Restore Hunk' : 'Revert Hunk'}</button></div>` +
        `</div>` +
        `<div class="diff-lines${hunk.status === 'reverted' ? ' is-reverted' : ''}"${linesWrapId}>${linesHtml}</div>` +
        `</div>`
      );
    })
    .join('');
  const fileTreeHtml = fileOrder
    .map(filePath => {
      const f = rev.files[filePath];
      if (!f) return '';
      const status =
        !f.hunks || f.hunks.length === 0
          ? 'CLEAN'
          : f.hunks.every(h => h.status === 'reverted')
            ? 'REVERTED'
            : 'M';
      const isSelected = filePath === selectedFile;
      const isSparseFiltered = !matchesSparse(repoData.sparse, filePath);
      const liClass = `file-row${isSelected ? ' is-selected' : ''}${isSparseFiltered ? ' is-sparse-filtered' : ''}`;
      const sparseAttr = isSparseFiltered ? ' data-sparse-filtered="true"' : '';
      let badgeClass = 'file-badge';
      if (status === 'M') badgeClass += ' is-modified';
      else if (status === 'REVERTED') badgeClass += ' is-reverted';
      return (
        `<li class="${liClass}" data-file="${ea(filePath)}"${sparseAttr}>` +
        `<button type="button" class="file-select-btn" data-file="${ea(filePath)}" aria-pressed="${isSelected ? 'true' : 'false'}">` +
        `<span class="file-name">${et(filePath)}</span>` +
        `<span class="${badgeClass}">${et(status)}</span>` +
        `</button></li>`
      );
    })
    .join('');
  const shelfItems = repoData.patchShelf || [];
  const shelfItemsHtml =
    shelfItems.length === 0
      ? '<li class="patch-shelf-empty">No stashed or shelved patches.</li>'
      : shelfItems
          .map(item => {
            const label = item.kind === 'stash' ? `${item.ref} ${item.name}` : item.ref;
            const quickHtml =
              item.kind === 'stash'
                ? `<button type="button" class="wb-link-btn" data-shelf-id="${ea(item.id)}" data-shelf-control="quick-apply">Apply</button>` +
                  `<button type="button" class="wb-link-btn" data-shelf-id="${ea(item.id)}" data-shelf-control="quick-pop">Pop</button>`
                : `<button type="button" class="wb-link-btn" data-shelf-id="${ea(item.id)}" data-shelf-control="quick-show">Show</button>`;
            return (
              `<li class="patch-shelf-item" data-shelf-id="${ea(item.id)}" data-shelf-kind="${ea(item.kind)}">` +
              `<div class="patch-shelf-row">` +
              `<button type="button" class="patch-shelf-name-btn" data-shelf-id="${ea(item.id)}" data-shelf-control="toggle" aria-expanded="false">${et(label)}</button>` +
              `<div class="patch-shelf-quick-actions">${quickHtml}</div>` +
              `</div></li>`
            );
          })
          .join('');
  const patchShelfHtml =
    `<div class="patch-shelf-header">` +
    `<button type="button" class="patch-shelf-toggle" id="patch-shelf-toggle" aria-expanded="true" aria-controls="patch-shelf-body"><span id="patch-shelf-title">PATCH SHELF (${shelfItems.length})</span></button>` +
    `<div class="patch-shelf-header-actions"><button type="button" class="wb-link-btn" id="patch-shelf-list-btn" title="List stashes and shelves">List</button><button type="button" class="wb-link-btn" id="patch-shelf-clear-btn" title="Clear signed stashes">Clear</button></div>` +
    `</div>` +
    `<div class="patch-shelf-body" id="patch-shelf-body"><ul class="patch-shelf-list" id="patch-shelf-list" data-ssr-shelf="${shelfItems.length}" aria-label="Patch shelf entries">${shelfItemsHtml}</ul></div>`;
  const repoMeta = (fixtures.repositories || []).find(r => r.id === repoId) || {};
  const changes = [];
  const conflicts = [];
  fileOrder.forEach(p => {
    const f = rev.files[p];
    if (!f) return;
    if (f.status === 'M') changes.push({ path: p, kind: 'modified' });
    else if (f.status === 'C') conflicts.push({ path: p, kind: 'content' });
  });
  const statusOutput = sandbox.OrdCliEnvelope.buildStatus({
    working_copy: rev.changeId,
    parent: (rev.parents && rev.parents[0]) || null,
    branch: repoMeta.branch || repoData.branch || 'main',
    changes,
    conflicts
  }, { pretty: true });
  const repositories = (fixtures.repositories || []).map(r => r.id).filter(Boolean);
  return { revId: rev.id, repoId, repositories, filePath: selectedFile, diffHtml: hunksHtml, fileTreeHtml, patchShelfHtml, statusOutput };
}

export function packageWorkbenchIndex({
  rawHtml, coreCssInline, coreJsUrl, ssrInit, origin,
  socialImagePath = '/assets/social-workbench.jpg', socialImageAlt = 'Ordinality Workbench social card.',
  renderMasthead, buildWorkbenchJsonLd, escapeHtmlAttr: ea, escapeHtmlText: et, rewriteAssetRefs, minifyHtml
}) {
  const headerRe = /<header class="topbar unified-header wb-topbar"[^>]*>([\s\S]*?)<\/header>/;
  const headerMatch = rawHtml.match(headerRe);
  if (!headerMatch) {
    throw new Error('Missing expected workbench header in docs/prototypes/index.html');
  }
  const mobileContextSlot =
    '<div class="header-row-1-left wb-topbar-group workbench-mobile-context" id="workbench-mobile-context" data-purpose="workbench-mobile-context">' +
    '<span class="workbench-context-view" id="workbench-context-view">Working Copy</span>' +
    '<span class="workbench-context-sep" aria-hidden="true">/</span>' +
    '<span class="workbench-context-repo" id="workbench-context-repo">app-repo@main</span>' +
    '</div>\n        ';
  const subbarInner = headerMatch[1]
    .replace(/<div class="header-row-1-left wb-topbar-group">[\s\S]*?<\/div>\s*/, mobileContextSlot)
    .replace(/\s*<a href="HowItWorks\.html">[^<]*<\/a>/g, '')
    .replace(/\s*<a href="TryIt\.html">[^<]*<\/a>/g, '');

  const subbarHtml = `<div class="workbench-subbar unified-header wb-topbar" data-purpose="workbench-subbar" role="region" aria-label="Workbench controls">${subbarInner}</div>`;
  const mastheadHtml = renderMasthead('/workbench/');

  const stylesheetRe = /\s*<link\s+rel="stylesheet"\s+href="\.\/[^"]+\.css"\s*>/g;
  const scriptRe = /\s*<script\s+src="\.\/[^"]+\.js"><\/script>/g;
  let coreCssInserted = false;
  let coreJsInserted = false;

  const escapedSocialImageAlt = ea(socialImageAlt);
  const workbenchHead = [
    `<title>${WORKBENCH_TITLE}</title>`,
    `  <meta name="description" content="${WORKBENCH_DESCRIPTION}">`,
    '  <meta name="theme-color" content="#F8FAFC">',
    `  <link rel="canonical" href="${origin}/workbench/">`,
    '  <link rel="icon" href="/assets/ordinality-icon.svg" type="image/svg+xml">',
    '  <meta property="og:type" content="website">',
    '  <meta property="og:locale" content="en_US">',
    '  <meta property="og:site_name" content="Ordinality">',
    `  <meta property="og:url" content="${origin}/workbench/">`,
    `  <meta property="og:title" content="${WORKBENCH_TITLE}">`,
    `  <meta property="og:description" content="${WORKBENCH_DESCRIPTION}">`,
    `  <meta property="og:image" content="${origin}${socialImagePath}">`,
    '  <meta property="og:image:type" content="image/jpeg">',
    '  <meta property="og:image:width" content="1200">',
    '  <meta property="og:image:height" content="630">',
    `  <meta property="og:image:alt" content="${escapedSocialImageAlt}">`,
    '  <meta name="twitter:card" content="summary_large_image">',
    `  <meta name="twitter:title" content="${WORKBENCH_TITLE}">`,
    `  <meta name="twitter:description" content="${WORKBENCH_DESCRIPTION}">`,
    `  <meta name="twitter:image" content="${origin}${socialImagePath}">`,
    `  <meta name="twitter:image:alt" content="${escapedSocialImageAlt}">`
  ].join('\n');

  const fileTreeTarget = '<ul class="file-tree-list" data-purpose="file-tree-list" id="file-tree-list" aria-label="Working copy files"></ul>';
  const fileTreePrerendered = `<ul class="file-tree-list" data-purpose="file-tree-list" id="file-tree-list" data-ssr-rev="${ea(ssrInit.revId)}" data-ssr-file="${ea(ssrInit.filePath)}" aria-label="Working copy files">${ssrInit.fileTreeHtml}</ul>`;
  const patchShelfTarget = '<div class="patch-shelf-section" id="patch-shelf-section" data-purpose="patch-shelf"></div>';
  const patchShelfPrerendered = `<div class="patch-shelf-section" id="patch-shelf-section" data-purpose="patch-shelf">${ssrInit.patchShelfHtml}</div>`;
  const diffContainerTarget = '<div class="unified-diff-view wb-2d-scroll" data-purpose="unified-diff-view" id="diff-container" tabindex="0" role="region" aria-label="File diff code"></div>';
  const diffContainerPrerendered = `<div class="unified-diff-view wb-2d-scroll" data-purpose="unified-diff-view" id="diff-container" data-ssr-rev="${ea(ssrInit.revId)}" data-ssr-file="${ea(ssrInit.filePath)}" tabindex="0" role="region" aria-label="File diff for ${ea(ssrInit.filePath)} at ${ea(ssrInit.revId)}">${ssrInit.diffHtml}</div>`;
  const cmdPreTarget = '<pre class="command-output-pre" id="command-output-pre" tabindex="0" role="region" aria-label="Command output"></pre>';
  const cmdPrePrerendered = `<pre class="command-output-pre" id="command-output-pre" tabindex="0" role="region" aria-label="Command output">${et(ssrInit.statusOutput)}</pre>`;
  if (!rawHtml.includes(fileTreeTarget) || !rawHtml.includes(patchShelfTarget) || !rawHtml.includes(diffContainerTarget) || !rawHtml.includes(cmdPreTarget)) {
    throw new Error('Failed to locate #file-tree-list, #patch-shelf-section, #diff-container, or #command-output-pre in docs/prototypes/index.html for pre-rendering');
  }

  const bundledHtml = minifyHtml(
    rewriteAssetRefs(
      rawHtml
        .replace('<html lang="en">', '<html lang="en" class="has-sticky-header">')
        .replace(/<title>[^<]*<\/title>/, workbenchHead)
        .replace('</head>', `${buildWorkbenchJsonLd()}</head>`)
        .replace(headerRe, mastheadHtml)
        .replace(
          '<main id="main-content" tabindex="-1">',
          `<main id="main-content" tabindex="-1">\n      ${subbarHtml}`
        )
        .replaceAll('src="./ordinality-icon.svg"', 'src="/assets/ordinality-icon.svg"')
        .replaceAll('href="HowItWorks.html"', 'href="/how-it-works/"')
        .replaceAll('href="TryIt.html"', 'href="/try/"')
        .replace(
          /<div class="shell-footer-links">[\s\S]*?<\/div>/,
          '<div class="shell-footer-links">\n          <a href="#working-copy">Working Copy</a>\n          <a href="#action-log">Action Log</a>\n          <a href="/docs/">Docs</a>\n          <a href="/status/">Project status</a>\n          <a href="https://github.com/Ordinality-Labs/ordinality">GitHub: Ordinality-Labs/ordinality</a>\n        </div>'
        )
        .replace(fileTreeTarget, () => fileTreePrerendered)
        .replace(patchShelfTarget, () => patchShelfPrerendered)
        .replace(diffContainerTarget, () => diffContainerPrerendered)
        .replace(cmdPreTarget, () => cmdPrePrerendered)
        .replace(stylesheetRe, () => {
          if (coreCssInserted) return '';
          coreCssInserted = true;
          return `\n  <style>${coreCssInline}</style>`;
        })
        .replace(scriptRe, () => {
          if (coreJsInserted) return '';
          coreJsInserted = true;
          return `\n  <script src="${coreJsUrl}" defer></script>`;
        })
    )
  );

  if (!coreCssInserted || !coreJsInserted) {
    throw new Error('Failed to rewrite workbench core stylesheet or script tags in docs/prototypes/index.html');
  }
  if (/href=["']index\.html(?:#[^"']*)?["']/.test(bundledHtml)) {
    throw new Error('docs/prototypes/index.html contains non-canonical index.html workbench link(s); use hash routes instead.');
  }
  return bundledHtml;
}

export function bundleWorkbench({
  readProto, read, createHash, addStaticText, addText, workbenchAssetUrls, cspHashes, origin,
  workbenchSocialCard, renderMasthead, buildWorkbenchJsonLd, escapeHtmlAttr, escapeHtmlText,
  rewriteAssetRefs, minifyCss, minifyJs, minifyHtml
}) {
  const stripProtoImports = name =>
    readProto(name).replaceAll('@import "./tokens.css";', '').replaceAll('@import "./control-states.css";', '');
  const wrapWorkbenchBase = (css, name) => {
    if (name === 'tokens.css' || name === 'control-states.css' || /^\s*(?:\/\*[\s\S]*?\*\/\s*)*@layer\b/.test(css)) {
      return css;
    }
    return `@layer workbench-base {\n${css}\n}`;
  };
  const coreCssInline = minifyCss([
    WORKBENCH_LAYER_ORDER,
    ...workbenchCoreCssFiles.map(name => wrapWorkbenchBase(stripProtoImports(name), name)),
    wrapWorkbenchBase(read('workbench-masthead.css'), 'workbench-masthead.css')
  ].join('\n'));
  cspHashes.workbenchStyleHash = `'sha256-${createHash('sha256').update(coreCssInline).digest('base64')}'`;

  const styleUrlMap = {};
  for (const [styleName, files] of Object.entries(workbenchLazyCssChunks)) {
    styleUrlMap[styleName] = addStaticText(
      `/workbench/chunks/${styleName}.css`,
      'text/css',
      files.map(name => wrapWorkbenchBase(stripProtoImports(name), name)).join('\n'),
      workbenchAssetUrls
    );
  }

  const rawIndexHtml = readProto('index.html');
  const { shellHtml, templates: lazyViewTemplates } = extractLazyViewPanels(rawIndexHtml, minifyHtml);
  const chunkTemplateSnippets = {};
  for (const [viewName, chunkName] of Object.entries(workbenchLazyViewChunks)) {
    const html = lazyViewTemplates[viewName];
    if (!html) continue;
    chunkTemplateSnippets[chunkName] =
      (chunkTemplateSnippets[chunkName] || '') +
      `if(window.OrdWorkbenchLoader&&window.OrdWorkbenchLoader.registerTemplate){window.OrdWorkbenchLoader.registerTemplate(${JSON.stringify(viewName)},${JSON.stringify(html)});}\n`;
  }

  const { coreJs: cliEnvelopeCoreJs, buildersJs: cliEnvelopeBuildersJs } = splitCliEnvelope(readProto('cli-envelope.js'));

  const chunkUrlMap = {};
  for (const [chunkName, files] of Object.entries(workbenchLazyChunks)) {
    const prefix =
      (chunkName === 'command-router' ? `${cliEnvelopeBuildersJs}\n;\n` : '') +
      (chunkTemplateSnippets[chunkName] ? `${chunkTemplateSnippets[chunkName]};\n` : '');
    const chunkRaw = prefix + files.map(name => `${readProto(name)}\n;`).join('\n');
    chunkUrlMap[chunkName] = addStaticText(
      `/workbench/chunks/${chunkName}.js`, 'text/javascript', minifyJs(chunkRaw, `chunks/${chunkName}.js`), workbenchAssetUrls
    );
  }

  const chunkLoaderSnippet = `(function(g){'use strict';var C=${JSON.stringify(chunkUrlMap)},S=${JSON.stringify(styleUrlMap)},ci=Object.create(null),cl=Object.create(null),si=Object.create(null),sl=Object.create(null),T=Object.create(null),M=Object.create(null);function mt(v){if(!v||M[v]||!T[v])return false;var p=document.getElementById('view-'+v),e=p&&p.querySelector('[data-lazy-template="'+v+'"]');if(!e){M[v]=true;return false;}var sv={},ss=e.querySelectorAll('[role="status"][id]');for(var i=0;i<ss.length;i+=1)if(ss[i].textContent)sv[ss[i].id]=ss[i].textContent;if(e.getAttribute('data-lazy-replace')==='outer'){e.insertAdjacentHTML('afterend',T[v]);e.parentNode.removeChild(e);}else{e.innerHTML=T[v];e.removeAttribute('data-lazy-template');}var ks=Object.keys(sv);for(var j=0;j<ks.length;j+=1){var el=document.getElementById(ks[j]);if(el&&!el.textContent)el.textContent=sv[ks[j]];}M[v]=true;return true;}function rt(v,h){if(v&&typeof h==='string'){T[v]=h;mt(v);}}function mr(){var a=false,ks=Object.keys(T);for(var i=0;i<ks.length;i+=1)if(mt(ks[i]))a=true;return a;}function lc(n){if(cl[n])return Promise.resolve();if(ci[n])return ci[n];var u=C[n];if(!u)return Promise.resolve();return(ci[n]=new Promise(function(res,rej){var s=document.createElement('script');s.src=u;s.async=false;s.onload=function(){cl[n]=true;res();};s.onerror=function(){delete ci[n];rej(new Error('Failed to load workbench chunk: '+n));};document.head.appendChild(s);}));}function ls(n){if(sl[n])return Promise.resolve();if(si[n])return si[n];var u=S[n];if(!u)return Promise.resolve();return(si[n]=new Promise(function(res,rej){var l=document.createElement('link');l.rel='stylesheet';l.href=u;l.onload=function(){sl[n]=true;res();};l.onerror=function(){delete si[n];rej(new Error('Failed to load workbench style: '+n));};document.head.appendChild(l);}));}g.OrdWorkbenchLoader={chunks:C,styles:S,loadChunk:lc,loadStyle:ls,registerTemplate:rt,mountTemplate:mt,mountRegisteredTemplates:mr,isLoaded:function(n){return Boolean(cl[n]);},isStyleLoaded:function(n){return Boolean(sl[n]);}};})(window);\n`;

  const coreJsRaw = chunkLoaderSnippet + `${cliEnvelopeCoreJs}\n;\n` + workbenchCoreJsFiles.map(name => `${readProto(name)}\n;`).join('\n');
  const coreJsUrl = addStaticText('/workbench/workbench-core.js', 'text/javascript', minifyJs(coreJsRaw, 'workbench-core.js'), workbenchAssetUrls);

  const ssrInit = prerenderInitialWorkingCopy({ readProto, escapeHtmlAttr, escapeHtmlText });
  addText('/workbench/', 'text/html', packageWorkbenchIndex({
    rawHtml: shellHtml, coreCssInline, coreJsUrl, ssrInit, origin,
    socialImagePath: workbenchSocialCard.assetPath, socialImageAlt: workbenchSocialCard.alt,
    renderMasthead, buildWorkbenchJsonLd, escapeHtmlAttr, escapeHtmlText, rewriteAssetRefs, minifyHtml
  }));
  const otherRepos = ssrInit.repositories.filter(id => id !== ssrInit.repoId);
  const repoSummary = otherRepos.length > 0
    ? ` Default fixture workspace: \`${ssrInit.repoId}\` at \`${ssrInit.revId}\` (\`${ssrInit.filePath}\`); also includes ${otherRepos.map(id => `\`${id}\``).join(' and ')}.`
    : '';
  return {
    title: WORKBENCH_TITLE,
    description: WORKBENCH_DESCRIPTION,
    fixtureSummary: `Interactive 12-view client-side workbench running on local static fixtures modeled on \`ord\` CLI output with no daemon or server required.${repoSummary}`,
    views: extractWorkbenchViews(rawIndexHtml)
  };
}

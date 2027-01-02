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

export const workbenchCoreCssFiles = [
  'tokens.css',
  'control-states.css',
  'styles.css',
  'workbench-layout.css',
  'workbench-controls.css',
  'workbench-extensions.css',
  'interactive-readouts.css'
];

export const workbenchLazyCssChunks = {
  'cli-drawer': ['cli-drawer.css', 'cli-drawer-autocomplete.css'],
  'pr-workbench': ['pr-workbench.css', 'pr-workbench-readouts.css'],
  'workbench-views': [
    'view-conflict-resolver.css',
    'view-bridge-proofs.css',
    'view-offline-proofs.css',
    'view-more-secondary.css',
    'view-agent-evolog.css',
    'workbench-views.css',
    'workbench-secondary-views.css'
  ],
  'workbench-agent-rehearsal': ['workbench-agent-rehearsal.css'],
  'walkthrough-chrome': ['walkthrough-chrome.css']
};

export const workbenchCoreJsFiles = [
  'live-announcer.js',
  'aria-state.js',
  'keyboard-widgets.js',
  'home-fixtures.js',
  'hunk-selection.js',
  'workbench-controls.js',
  'home-workbench.js',
  'fixtures.js',
  'repo-fixtures.js',
  'shell-bus.js',
  'workbench-mobile-chrome.js',
  'app.js'
];

export const workbenchLazyChunks = {
  'command-router': [
    'ord-cli-builders.js',
    'command-router.js'
  ],
  'shell-state-cache': [
    'shell-state-cache.js'
  ],
  'focus-manager': [
    'focus-manager.js'
  ],
  'app-view-adapters': [
    'app-view-adapters.js'
  ],
  'hunk-patch-engine': [
    'hunk-patch-engine.js'
  ],
  'proof-eval': [
    'fixtures-offline-proofs.js',
    'view-offline-proofs-eval.js'
  ],
  'view-conflict-resolver': [
    'fixtures-conflict-resolver.js',
    'resolver-receipt.js',
    'view-conflict-resolver.js'
  ],
  'view-git-bridge': [
    'fixtures-git-bridge.js',
    'view-git-bridge.js'
  ],
  'view-offline-proofs': [
    'view-offline-proofs.js'
  ],
  'view-action-log': [
    'fixtures-action-log.js',
    'action-log-controls.js',
    'view-action-log.js'
  ],
  'view-rehearsal-matrix': [
    'fixtures-rehearsal.js',
    'view-rehearsal-matrix.js'
  ],
  'workbench-extensions': [
    'workbench-extensions.js'
  ],
  'pr-workbench': [
    'pr-fixtures.js',
    'pr-workbench-comments.js',
    'pr-workbench-cli.js',
    'pr-workbench.js'
  ],
  'view-agent-ops': [
    'fixtures-agent-ops.js',
    'view-agent-controls.js',
    'view-agent-cli.js',
    'view-agent-events.js',
    'view-agent-evolog.js',
    'view-agent-ops.js'
  ],
  'view-trust-hosted': [
    'fixtures-trust-hosted.js',
    'view-trust-hosted-controls.js',
    'view-trust-hosted-cli.js',
    'view-trust-hosted-events.js',
    'view-trust-hosted.js'
  ],
  'cli-drawer': [
    'command-router-help.js',
    'cli-drawer-autocomplete.js',
    'cli-drawer.js'
  ],
  'workbench-controls-cmds': [
    'repo-doctor.js',
    'workbench-branches-history.js',
    'workbench-controls-cmds.js'
  ],
  'repo-fixtures-auth-v2': [
    'home-fixtures-auth-v2.js',
    'repo-fixtures-auth-v2.js'
  ],
  'repo-fixtures-core-sdk': [
    'home-fixtures-core-sdk.js',
    'repo-fixtures-core-sdk.js'
  ]
};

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

function escapeRegex(str) {
  return String(str).replace(/[.+?^${}()|[\]\\]/g, '\\$&');
}

function matchesSparse(sparse, filePath) {
  if (!sparse || !sparse.enabled || !Array.isArray(sparse.patterns) || sparse.patterns.length === 0) {
    return true;
  }
  return sparse.patterns.some(pat => {
    const normalized = String(pat || '').trim().replace(/^\/+/, '');
    if (!normalized) return true;
    if (normalized.indexOf('*') === -1) {
      const trimmed = normalized.replace(/\/+$/, '');
      return new RegExp(`^${escapeRegex(trimmed)}(?:/|$)`).test(filePath);
    }
    const reStr = normalized
      .split('**')
      .map(part => part.split('*').map(escapeRegex).join('[^/]*'))
      .join('.*');
    return new RegExp(`^${reStr}$`).test(filePath);
  });
}

export function prerenderInitialWorkingCopy({ readProto, escapeHtmlAttr, escapeHtmlText }) {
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
          ? `<label class="hunk-select-label"><input type="checkbox" class="hunk-select-checkbox" data-hunk-id="${escapeHtmlAttr(hunk.id)}" checked aria-label="Select hunk ${escapeHtmlAttr(hunk.header)} for patch operation">Select</label>`
          : '';
      const linesHtml = (hunk.lines || [])
        .map(line => {
          const oldCls = line.type === 'del' ? 'line-num is-del' : 'line-num';
          const newCls = line.type === 'add' ? 'line-num is-add' : 'line-num';
          const oldTxt = line.oldLine !== null ? String(line.oldLine) : '';
          const newTxt = line.newLine !== null ? String(line.newLine) : '';
          return `<div class="diff-line diff-line-${escapeHtmlAttr(line.type)}"><span class="${oldCls}">${oldTxt}</span><span class="${newCls}">${newTxt}</span><span class="line-code">${escapeHtmlText(line.text)}</span></div>`;
        })
        .join('');
      return (
        `<div class="hunk-block" data-hunk-id="${escapeHtmlAttr(hunk.id)}">` +
        `<div class="hunk-header">` +
        `<div class="hunk-header-left"><span class="hunk-range">${escapeHtmlText(hunk.header)}</span>` +
        `<span class="hunk-status-pill is-${escapeHtmlAttr(hunk.status)}" data-hunk-status="${escapeHtmlAttr(hunk.status)}"${statusBadgeId}>${escapeHtmlText(hunk.status.toUpperCase())}</span></div>` +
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
        `<li class="${liClass}" data-file="${escapeHtmlAttr(filePath)}"${sparseAttr}>` +
        `<button type="button" class="file-select-btn" data-file="${escapeHtmlAttr(filePath)}" aria-pressed="${isSelected ? 'true' : 'false'}">` +
        `<span class="file-name">${escapeHtmlText(filePath)}</span>` +
        `<span class="${badgeClass}">${escapeHtmlText(status)}</span>` +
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
                ? `<button type="button" class="wb-link-btn" data-shelf-id="${escapeHtmlAttr(item.id)}" data-shelf-control="quick-apply">Apply</button>` +
                  `<button type="button" class="wb-link-btn" data-shelf-id="${escapeHtmlAttr(item.id)}" data-shelf-control="quick-pop">Pop</button>`
                : `<button type="button" class="wb-link-btn" data-shelf-id="${escapeHtmlAttr(item.id)}" data-shelf-control="quick-show">Show</button>`;
            return (
              `<li class="patch-shelf-item" data-shelf-id="${escapeHtmlAttr(item.id)}" data-shelf-kind="${escapeHtmlAttr(item.kind)}">` +
              `<div class="patch-shelf-row">` +
              `<button type="button" class="patch-shelf-name-btn" data-shelf-id="${escapeHtmlAttr(item.id)}" data-shelf-control="toggle" aria-expanded="false">${escapeHtmlText(label)}</button>` +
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
  });
  const repositories = (fixtures.repositories || []).map(r => r.id).filter(Boolean);
  return { revId: rev.id, repoId, repositories, filePath: selectedFile, diffHtml: hunksHtml, fileTreeHtml, patchShelfHtml, statusOutput };
}

export function packageWorkbenchIndex({
  rawHtml,
  coreCssInline,
  coreJsUrl,
  ssrInit,
  origin,
  socialImagePath = '/assets/social-workbench.jpg',
  socialImageAlt = 'Ordinality Workbench social card.',
  renderMasthead,
  buildWorkbenchJsonLd,
  escapeHtmlAttr,
  escapeHtmlText,
  rewriteAssetRefs,
  minifyHtml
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

  const workbenchTitle = WORKBENCH_TITLE;
  const workbenchDescription = WORKBENCH_DESCRIPTION;
  const escapedSocialImageAlt = escapeHtmlAttr(socialImageAlt);
  const workbenchHead = [
    `<title>${workbenchTitle}</title>`,
    `  <meta name="description" content="${workbenchDescription}">`,
    '  <meta name="theme-color" content="#F8FAFC">',
    `  <link rel="canonical" href="${origin}/workbench/">`,
    '  <link rel="icon" href="/assets/ordinality-icon.svg" type="image/svg+xml">',
    '  <meta property="og:type" content="website">',
    '  <meta property="og:locale" content="en_US">',
    '  <meta property="og:site_name" content="Ordinality">',
    `  <meta property="og:url" content="${origin}/workbench/">`,
    `  <meta property="og:title" content="${workbenchTitle}">`,
    `  <meta property="og:description" content="${workbenchDescription}">`,
    `  <meta property="og:image" content="${origin}${socialImagePath}">`,
    '  <meta property="og:image:type" content="image/jpeg">',
    '  <meta property="og:image:width" content="1200">',
    '  <meta property="og:image:height" content="630">',
    `  <meta property="og:image:alt" content="${escapedSocialImageAlt}">`,
    '  <meta name="twitter:card" content="summary_large_image">',
    `  <meta name="twitter:title" content="${workbenchTitle}">`,
    `  <meta name="twitter:description" content="${workbenchDescription}">`,
    `  <meta name="twitter:image" content="${origin}${socialImagePath}">`,
    `  <meta name="twitter:image:alt" content="${escapedSocialImageAlt}">`
  ].join('\n');

  const fileTreeTarget = '<ul class="file-tree-list" data-purpose="file-tree-list" id="file-tree-list" aria-label="Working copy files"></ul>';
  const fileTreePrerendered = `<ul class="file-tree-list" data-purpose="file-tree-list" id="file-tree-list" data-ssr-rev="${escapeHtmlAttr(ssrInit.revId)}" data-ssr-file="${escapeHtmlAttr(ssrInit.filePath)}" aria-label="Working copy files">${ssrInit.fileTreeHtml}</ul>`;
  const patchShelfTarget = '<div class="patch-shelf-section" id="patch-shelf-section" data-purpose="patch-shelf"></div>';
  const patchShelfPrerendered = `<div class="patch-shelf-section" id="patch-shelf-section" data-purpose="patch-shelf">${ssrInit.patchShelfHtml}</div>`;
  const diffContainerTarget = '<div class="unified-diff-view wb-2d-scroll" data-purpose="unified-diff-view" id="diff-container" tabindex="0" role="region" aria-label="File diff code"></div>';
  const diffContainerPrerendered = `<div class="unified-diff-view wb-2d-scroll" data-purpose="unified-diff-view" id="diff-container" data-ssr-rev="${escapeHtmlAttr(ssrInit.revId)}" data-ssr-file="${escapeHtmlAttr(ssrInit.filePath)}" tabindex="0" role="region" aria-label="File diff for ${escapeHtmlAttr(ssrInit.filePath)} at ${escapeHtmlAttr(ssrInit.revId)}">${ssrInit.diffHtml}</div>`;
  const cmdPreTarget = '<pre class="command-output-pre" id="command-output-pre" tabindex="0" role="region" aria-label="Command output"></pre>';
  const cmdPrePrerendered = `<pre class="command-output-pre" id="command-output-pre" tabindex="0" role="region" aria-label="Command output">${escapeHtmlText(ssrInit.statusOutput)}</pre>`;
  if (
    !rawHtml.includes(fileTreeTarget) ||
    !rawHtml.includes(patchShelfTarget) ||
    !rawHtml.includes(diffContainerTarget) ||
    !rawHtml.includes(cmdPreTarget)
  ) {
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
  readProto,
  read,
  createHash,
  addStaticText,
  addText,
  workbenchAssetUrls,
  cspHashes,
  origin,
  workbenchSocialCard,
  renderMasthead,
  buildWorkbenchJsonLd,
  escapeHtmlAttr,
  escapeHtmlText,
  rewriteAssetRefs,
  minifyCss,
  minifyJs,
  minifyHtml
}) {
  const coreCssRaw = [
    ...workbenchCoreCssFiles.map(name =>
      readProto(name).replaceAll('@import "./tokens.css";', '').replaceAll('@import "./control-states.css";', '')
    ),
    read('workbench-masthead.css')
  ].join('\n');
  const coreCssInline = minifyCss(coreCssRaw);
  cspHashes.workbenchStyleHash = `'sha256-${createHash('sha256').update(coreCssInline).digest('base64')}'`;

  const styleUrlMap = {};
  for (const [styleName, files] of Object.entries(workbenchLazyCssChunks)) {
    const styleRaw = files
      .map(name => readProto(name).replaceAll('@import "./tokens.css";', '').replaceAll('@import "./control-states.css";', ''))
      .join('\n');
    styleUrlMap[styleName] = addStaticText(
      `/workbench/chunks/${styleName}.css`,
      'text/css',
      styleRaw,
      workbenchAssetUrls
    );
  }

  const { coreJs: cliEnvelopeCoreJs, buildersJs: cliEnvelopeBuildersJs } = splitCliEnvelope(
    readProto('cli-envelope.js')
  );

  const chunkUrlMap = {};
  for (const [chunkName, files] of Object.entries(workbenchLazyChunks)) {
    const prefix = chunkName === 'command-router' ? `${cliEnvelopeBuildersJs}\n;\n` : '';
    const chunkRaw = prefix + files.map(name => `${readProto(name)}\n;`).join('\n');
    chunkUrlMap[chunkName] = addStaticText(
      `/workbench/chunks/${chunkName}.js`,
      'text/javascript',
      minifyJs(chunkRaw, `chunks/${chunkName}.js`),
      workbenchAssetUrls
    );
  }

  const chunkLoaderSnippet = `(function(global){'use strict';var CHUNKS=${JSON.stringify(chunkUrlMap)};var STYLES=${JSON.stringify(styleUrlMap)};var inflight=Object.create(null);var loaded=Object.create(null);var styleInflight=Object.create(null);var styleLoaded=Object.create(null);function loadChunk(name){if(loaded[name])return Promise.resolve();if(inflight[name])return inflight[name];var url=CHUNKS[name];if(!url)return Promise.resolve();inflight[name]=new Promise(function(resolve,reject){var s=document.createElement('script');s.src=url;s.async=false;s.onload=function(){loaded[name]=true;resolve();};s.onerror=function(){delete inflight[name];reject(new Error('Failed to load workbench chunk: '+name));};document.head.appendChild(s);});return inflight[name];}function loadStyle(name){if(styleLoaded[name])return Promise.resolve();if(styleInflight[name])return styleInflight[name];var url=STYLES[name];if(!url)return Promise.resolve();styleInflight[name]=new Promise(function(resolve,reject){var l=document.createElement('link');l.rel='stylesheet';l.href=url;l.onload=function(){styleLoaded[name]=true;resolve();};l.onerror=function(){delete styleInflight[name];reject(new Error('Failed to load workbench style: '+name));};document.head.appendChild(l);});return styleInflight[name];}global.OrdWorkbenchLoader={chunks:CHUNKS,styles:STYLES,loadChunk:loadChunk,loadStyle:loadStyle,isLoaded:function(name){return Boolean(loaded[name]);},isStyleLoaded:function(name){return Boolean(styleLoaded[name]);}};})(window);\n`;

  const coreJsRaw =
    chunkLoaderSnippet +
    `${cliEnvelopeCoreJs}\n;\n` +
    workbenchCoreJsFiles.map(name => `${readProto(name)}\n;`).join('\n');
  const coreJsUrl = addStaticText(
    '/workbench/workbench-core.js',
    'text/javascript',
    minifyJs(coreJsRaw, 'workbench-core.js'),
    workbenchAssetUrls
  );

  const rawIndexHtml = readProto('index.html');
  const ssrInit = prerenderInitialWorkingCopy({ readProto, escapeHtmlAttr, escapeHtmlText });
  addText('/workbench/', 'text/html', packageWorkbenchIndex({
    rawHtml: rawIndexHtml,
    coreCssInline,
    coreJsUrl,
    ssrInit,
    origin,
    socialImagePath: workbenchSocialCard.assetPath,
    socialImageAlt: workbenchSocialCard.alt,
    renderMasthead,
    buildWorkbenchJsonLd,
    escapeHtmlAttr,
    escapeHtmlText,
    rewriteAssetRefs,
    minifyHtml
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

import vm from 'node:vm';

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
  'cli-envelope.js',
  'ord-cli-builders.js',
  'live-announcer.js',
  'focus-manager.js',
  'aria-state.js',
  'keyboard-widgets.js',
  'command-router.js',
  'home-fixtures.js',
  'hunk-selection.js',
  'workbench-controls.js',
  'home-workbench.js',
  'fixtures.js',
  'repo-fixtures.js',
  'shell-bus.js',
  'shell-state-cache.js',
  'app.js'
];

export const workbenchLazyChunks = {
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
  return { revId: rev.id, filePath: selectedFile, diffHtml: hunksHtml, statusOutput };
}

export function packageWorkbenchIndex({
  rawHtml,
  coreCssUrl,
  coreJsUrl,
  ssrInit,
  origin,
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
  const subbarInner = headerMatch[1]
    .replace(/<div class="header-row-1-left wb-topbar-group">[\s\S]*?<\/div>\s*/, '')
    .replace(/\s*<a href="HowItWorks\.html">[^<]*<\/a>/g, '')
    .replace(/\s*<a href="TryIt\.html">[^<]*<\/a>/g, '');

  const subbarHtml = `<div class="workbench-subbar unified-header wb-topbar" data-purpose="workbench-subbar" role="region" aria-label="Workbench controls">${subbarInner}</div>`;
  const mastheadHtml = renderMasthead('/workbench/');

  const stylesheetRe = /\s*<link\s+rel="stylesheet"\s+href="\.\/[^"]+\.css"\s*>/g;
  const scriptRe = /\s*<script\s+src="\.\/[^"]+\.js"><\/script>/g;
  let coreCssInserted = false;
  let coreJsInserted = false;

  const workbenchTitle = 'Ordinality Workbench | Interactive browser walkthrough';
  const workbenchDescription =
    'Explore Ordinality in your browser: inspect working-copy diffs, review signed agent runs, try selective undo, and verify proofs interactively.';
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
    `  <meta property="og:image" content="${origin}/assets/social.jpg">`,
    '  <meta property="og:image:type" content="image/jpeg">',
    '  <meta property="og:image:width" content="1200">',
    '  <meta property="og:image:height" content="630">',
    '  <meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
    '  <meta name="twitter:card" content="summary_large_image">',
    `  <meta name="twitter:title" content="${workbenchTitle}">`,
    `  <meta name="twitter:description" content="${workbenchDescription}">`,
    `  <meta name="twitter:image" content="${origin}/assets/social.jpg">`,
    '  <meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">'
  ].join('\n');

  const diffContainerTarget = '<div class="unified-diff-view wb-2d-scroll" data-purpose="unified-diff-view" id="diff-container" tabindex="0" role="region" aria-label="File diff code"></div>';
  const diffContainerPrerendered = `<div class="unified-diff-view wb-2d-scroll" data-purpose="unified-diff-view" id="diff-container" data-ssr-rev="${escapeHtmlAttr(ssrInit.revId)}" data-ssr-file="${escapeHtmlAttr(ssrInit.filePath)}" tabindex="0" role="region" aria-label="File diff for ${escapeHtmlAttr(ssrInit.filePath)} at ${escapeHtmlAttr(ssrInit.revId)}">${ssrInit.diffHtml}</div>`;
  const cmdPreTarget = '<pre class="command-output-pre" id="command-output-pre" tabindex="0" role="region" aria-label="Command output"></pre>';
  const cmdPrePrerendered = `<pre class="command-output-pre" id="command-output-pre" tabindex="0" role="region" aria-label="Command output">${escapeHtmlText(ssrInit.statusOutput)}</pre>`;
  if (!rawHtml.includes(diffContainerTarget) || !rawHtml.includes(cmdPreTarget)) {
    throw new Error('Failed to locate #diff-container or #command-output-pre in docs/prototypes/index.html for pre-rendering');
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
          '<div class="shell-footer-links">',
          '<div class="shell-footer-links">\n          <a href="/">Home</a>\n          <a href="/docs/">Docs</a>\n          <a href="/status/">Project status</a>'
        )
        .replace(diffContainerTarget, () => diffContainerPrerendered)
        .replace(cmdPreTarget, () => cmdPrePrerendered)
        .replace(stylesheetRe, () => {
          if (coreCssInserted) return '';
          coreCssInserted = true;
          return `\n  <link rel="stylesheet" href="${coreCssUrl}">`;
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

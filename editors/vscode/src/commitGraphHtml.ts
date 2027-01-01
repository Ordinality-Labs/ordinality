export interface CommitGraphHtmlOptions {
  readonly cspSource: string;
  readonly scriptUri: string;
  readonly styleUri: string;
}

/**
 * Builds the Commit Graph webview HTML shell with a strict Content Security Policy:
 * - No remote network requests (`default-src 'none'`).
 * - No inline scripts or inline styles (`script-src` and `style-src` restricted to `cspSource`).
 */
export function buildCommitGraphHtml(options: CommitGraphHtmlOptions): string {
  const csp = [
    "default-src 'none'",
    `style-src ${options.cspSource}`,
    `script-src ${options.cspSource}`,
    `img-src ${options.cspSource} data:`,
  ].join("; ");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="${csp}" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Ordinality Commit Graph</title>
  <link rel="stylesheet" href="${options.styleUri}" />
</head>
<body>
  <header>
    <h1 class="sr-only">Ordinality Commit Graph</h1>
    <div class="toolbar">
      <input
        id="filter-search"
        class="toolbar-input"
        type="search"
        placeholder="Filter description, Change ID, signer, ref..."
        aria-label="Filter revisions"
      />
      <select id="filter-ref" class="toolbar-select" aria-label="Filter by branch or ref">
        <option value="">All refs</option>
      </select>
      <label class="toolbar-toggle">
        <input id="filter-conflicts" type="checkbox" />
        <span>Conflicts</span>
      </label>
      <button id="btn-jump-wc" class="toolbar-btn" type="button" title="Jump to working copy (@)">
        Jump to @
      </button>
      <button id="btn-refresh" class="toolbar-btn" type="button" title="Refresh commit graph">
        Refresh
      </button>
    </div>
    <div id="repo-banner" class="repo-banner" hidden></div>
  </header>
  <main id="graph-container" class="graph-container" aria-label="Commit graph">
    <div id="filter-status" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
    <div id="empty-state" class="empty-state" role="status" aria-live="polite" aria-atomic="true">Loading commit graph...</div>
    <div id="graph-rows" class="graph-rows" role="listbox" aria-label="Revisions"></div>
    <div id="footer-bar" class="footer-bar" hidden>
      <button id="btn-load-more" class="load-more-btn" type="button">Load more revisions</button>
    </div>
  </main>
  <section id="detail-panel" class="detail-panel" hidden aria-label="Selected revision details">
    <div class="detail-header">
      <div class="detail-title-row">
        <span id="detail-change-id" class="detail-id"></span>
        <span id="detail-rev-id" class="detail-subid"></span>
        <button id="btn-close-detail" class="icon-btn" type="button" aria-label="Close details">×</button>
      </div>
      <div id="detail-description" class="detail-description"></div>
      <div id="detail-meta" class="detail-meta"></div>
      <div id="detail-refs" class="detail-refs"></div>
      <div class="detail-actions">
        <button class="action-btn" data-action="describe" type="button">Describe</button>
        <button class="action-btn" data-action="switch" type="button">Switch</button>
        <button class="action-btn" data-action="squash" type="button">Squash</button>
        <button class="action-btn" data-action="rebase" type="button">Rebase</button>
        <button class="action-btn" data-action="split" type="button">Split</button>
        <button class="action-btn" data-action="revert" type="button">Revert</button>
        <button class="action-btn" data-action="abandon" type="button">Abandon</button>
        <button class="action-btn" data-action="evolog" type="button">Evolution Log</button>
        <button class="action-btn" data-action="copyChangeId" type="button">Copy Change ID</button>
        <button class="action-btn" data-action="copyRevisionId" type="button">Copy Rev ID</button>
      </div>
    </div>
    <div class="detail-files-header">Changed files</div>
    <div id="detail-files-status" class="row-meta" role="status" aria-live="polite"></div>
    <div id="detail-files" class="detail-files"></div>
  </section>
  <script src="${options.scriptUri}"></script>
</body>
</html>
`;
}

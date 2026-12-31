import vm from 'node:vm';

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

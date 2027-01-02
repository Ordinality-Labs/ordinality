(function () {
  "use strict";

  const vscode =
    typeof acquireVsCodeApi === "function"
      ? acquireVsCodeApi()
      : { postMessage: () => {} };

  const LANE_COLORS = Array.from({ length: 8 }, (_, i) => `var(--ord-lane-${i})`);
  const ROW_HEIGHT = 28;
  const LANE_WIDTH = 14;
  const LANE_OFFSET = 10;
  const SVG_NS = "http://www.w3.org/2000/svg";
  const FILE_KIND_CHAR = { added: "A", deleted: "D", renamed: "R", copied: "R" };

  const state = {
    repoKey: "",
    repoName: "",
    status: "loading",
    message: "",
    rows: [],
    refs: [],
    totalCount: 0,
    maxLanes: 1,
    hasMore: false,
    selectedRevision: null,
    selectedFiles: null,
    selectedFromRev: null,
    selectedFilesError: null,
    searchText: "",
    selectedRef: "",
    conflictsOnly: false,
    revset: "",
    pendingJumpToWc: false,
    compare: null, // { base, target, fromRev, toRev, files, summary, error }
  };

  const EL_IDS = {
    search: "filter-search",
    ref: "filter-ref",
    conflicts: "filter-conflicts",
    revset: "filter-revset",
    revsetPreset: "filter-revset-preset",
    revsetClear: "btn-revset-clear",
    jumpWc: "btn-jump-wc",
    refresh: "btn-refresh",
    repoBanner: "repo-banner",
    compareBanner: "compare-banner",
    compareBannerText: "compare-banner-text",
    compareCancel: "btn-compare-cancel",
    filterStatus: "filter-status",
    emptyState: "empty-state",
    graphRows: "graph-rows",
    footerBar: "footer-bar",
    loadMore: "btn-load-more",
    detailPanel: "detail-panel",
    detailHeader: "detail-header",
    detailChangeId: "detail-change-id",
    detailRevId: "detail-rev-id",
    detailDesc: "detail-description",
    detailMeta: "detail-meta",
    detailRefs: "detail-refs",
    compareHeader: "compare-header",
    compareTitle: "compare-title",
    compareSummary: "compare-summary",
    compareSwap: "btn-compare-swap",
    compareExit: "btn-compare-exit",
    comparePin: "btn-compare-pin",
    compareWc: "btn-compare-wc",
    detailFilesStatus: "detail-files-status",
    detailFiles: "detail-files",
    closeDetail: "btn-close-detail",
  };
  const el = Object.fromEntries(
    Object.entries(EL_IDS).map(([k, id]) => [k, document.getElementById(id)])
  );

  const shortId = (id, len) => {
    if (!id) return "";
    const idx = id.indexOf(":");
    const body = idx >= 0 ? id.slice(idx + 1) : id;
    return body.length > len ? body.slice(0, len) : body;
  };
  const laneX = (lane) => LANE_OFFSET + lane * LANE_WIDTH;
  const laneColor = (colorIndex) => LANE_COLORS[Math.abs(colorIndex) % LANE_COLORS.length];

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    return node;
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  const makeBadge = (text, className) => makeEl("span", "badge " + className, text);
  const makeStaticRefBadge = (refName, className) =>
    makeBadge(refName, className + (state.selectedRef === refName ? " badge-active" : ""));

  function labelForRev(revId) {
    if (!revId) return "";
    const row = state.rows.find((r) => r.revision && r.revision.revision === revId);
    if (row) {
      const id = shortId(row.revision.change_id, 8) || shortId(revId, 8);
      return row.revision.working_copy ? `${id} (@)` : id;
    }
    return revId === "@" ? "@" : shortId(revId, 8);
  }

  function applyFilters() {
    vscode.postMessage({
      type: "filter",
      searchText: state.searchText,
      selectedRef: state.selectedRef,
      conflictsOnly: state.conflictsOnly,
    });
  }

  function syncRevsetControls() {
    const val = el.revset ? el.revset.value.trim() : state.revset;
    if (el.revsetClear) el.revsetClear.hidden = !(state.revset || val);
    if (el.revsetPreset) {
      const opts = Array.from(el.revsetPreset.options || el.revsetPreset.childNodes || []);
      el.revsetPreset.value = opts.some((o) => o && o.value === state.revset) ? state.revset : "";
    }
  }

  function applyRevset(expr) {
    const next = typeof expr === "string" ? expr.trim() : "";
    state.revset = next;
    if (el.revset && el.revset.value !== next) el.revset.value = next;
    syncRevsetControls();
    vscode.postMessage({ type: "setRevset", revset: next });
  }

  function makeRefBadge(refName, className) {
    const isActive = state.selectedRef === refName;
    const btn = makeEl("button", "badge badge-clickable " + className + (isActive ? " badge-active" : ""), refName);
    btn.type = "button";
    btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    btn.title = isActive ? `Clear ref filter: ${refName}` : `Filter by ${refName}`;
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      state.selectedRef = state.selectedRef === refName ? "" : refName;
      el.ref.value = state.selectedRef;
      applyFilters();
    });
    return btn;
  }

  function buildRowSvg(row, maxLanes) {
    const width = Math.max(24, LANE_OFFSET * 2 + Math.max(0, maxLanes - 1) * LANE_WIDTH);
    const cy = ROW_HEIGHT / 2;
    const svg = svgEl("svg", {
      class: "row-svg",
      width,
      height: ROW_HEIGHT,
      viewBox: `0 0 ${width} ${ROW_HEIGHT}`,
      "aria-hidden": "true",
    });

    for (const inc of row.incomingLanes || []) {
      const x = laneX(inc.lane);
      svg.appendChild(svgEl("line", { x1: x, y1: 0, x2: x, y2: cy, stroke: laneColor(inc.colorIndex), "stroke-width": 2 }));
    }

    for (const edge of row.edges || []) {
      const x1 = laneX(edge.fromLane);
      const x2 = laneX(edge.toLane);
      const attrs = { fill: "none", stroke: laneColor(edge.colorIndex), "stroke-width": 2 };
      if (edge.isEffective) attrs["stroke-dasharray"] = "3 2";
      const midY = cy + (ROW_HEIGHT - cy) * 0.55;
      attrs.d = x1 === x2 ? `M ${x1} ${cy} L ${x2} ${ROW_HEIGHT}` : `M ${x1} ${cy} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${ROW_HEIGHT}`;
      svg.appendChild(svgEl("path", attrs));
    }

    const cx = laneX(row.lane);
    const color = laneColor(row.colorIndex);
    const rev = row.revision;
    if (rev.has_conflict) {
      svg.appendChild(svgEl("polygon", {
        points: `${cx},${cy - 5} ${cx + 5},${cy} ${cx},${cy + 5} ${cx - 5},${cy}`,
        fill: "var(--vscode-errorForeground, var(--vscode-charts-red, #f14c4c))",
        stroke: "var(--ord-bg)",
        "stroke-width": 1.2,
      }));
    } else if (rev.working_copy) {
      svg.appendChild(svgEl("circle", {
        cx, cy, r: 5.5,
        fill: "var(--vscode-badge-background, var(--vscode-charts-blue, #007acc))",
        stroke: "var(--vscode-badge-foreground, var(--vscode-foreground, #ffffff))",
        "stroke-width": 1.8,
      }));
    } else {
      svg.appendChild(svgEl("circle", {
        cx, cy, r: row.isMerge ? 4.5 : 3.8,
        fill: row.isRoot ? "none" : color,
        stroke: color,
        "stroke-width": 2,
      }));
    }
    return svg;
  }

  function syncFilterFromHost(filter, repoChanged) {
    if (!filter || typeof filter !== "object") return;
    state.searchText = typeof filter.searchText === "string" ? filter.searchText : "";
    state.selectedRef = typeof filter.selectedRef === "string" ? filter.selectedRef : "";
    state.conflictsOnly = Boolean(filter.conflictsOnly);
    state.revset = typeof filter.revset === "string" ? filter.revset : "";
    const keepSearch = !repoChanged && document.activeElement === el.search && el.search.value.trim() === state.searchText;
    if (!keepSearch && el.search.value !== state.searchText) el.search.value = state.searchText;
    el.conflicts.checked = state.conflictsOnly;
    if (el.revset) {
      const keepRevset = !repoChanged && document.activeElement === el.revset && el.revset.value.trim() === state.revset;
      if (!keepRevset && el.revset.value !== state.revset) el.revset.value = state.revset;
    }
    syncRevsetControls();
  }

  function populateRefFilter() {
    const refs = new Set(state.refs || []);
    if (refs.size === 0) {
      for (const row of state.rows) {
        const r = row.revision;
        for (const b of r.branches || []) refs.add(b);
        for (const rm of r.remotes || []) refs.add(rm);
        for (const t of r.tags || []) refs.add(t);
      }
    }
    const targetRef = state.selectedRef || "";
    if (targetRef) refs.add(targetRef);
    el.ref.textContent = "";
    const allOpt = makeEl("option", "", "All refs");
    allOpt.value = "";
    el.ref.appendChild(allOpt);
    for (const ref of Array.from(refs).sort()) {
      const opt = makeEl("option", "", ref);
      opt.value = ref;
      el.ref.appendChild(opt);
    }
    el.ref.value = targetRef;
  }

  function findRowElement(revisionId) {
    if (!revisionId) return null;
    for (const rowEl of el.graphRows.querySelectorAll(".graph-row")) {
      if (rowEl.dataset.revision === revisionId) return rowEl;
    }
    return null;
  }

  function setActiveRowTabIndex(activeRowEl) {
    const rowEls = Array.from(el.graphRows.querySelectorAll(".graph-row"));
    if (rowEls.length === 0) return null;
    const target =
      (activeRowEl && rowEls.includes(activeRowEl) ? activeRowEl : null) ||
      findRowElement(state.selectedRevision) ||
      rowEls[0];
    for (const rowEl of rowEls) rowEl.tabIndex = rowEl === target ? 0 : -1;
    return target;
  }

  function updateRowSelection() {
    let selectedEl = null;
    const compareBase = state.compare ? state.compare.base : null;
    for (const rowEl of el.graphRows.querySelectorAll(".graph-row")) {
      const revId = rowEl.dataset.revision;
      const isSelected = revId === state.selectedRevision;
      rowEl.classList.toggle("selected", isSelected);
      rowEl.classList.toggle("compare-base", Boolean(compareBase) && revId === compareBase);
      rowEl.setAttribute("aria-selected", isSelected ? "true" : "false");
      if (isSelected) selectedEl = rowEl;
    }
    if (selectedEl) setActiveRowTabIndex(selectedEl);
  }

  function resetSelectionState() {
    state.selectedRevision = null;
    state.selectedFiles = null;
    state.selectedFromRev = null;
    state.selectedFilesError = null;
  }

  function updateCompareBanner() {
    if (!el.compareBanner || !el.compareBannerText) return;
    const cmp = state.compare;
    if (cmp && cmp.base && !cmp.target) {
      el.compareBannerText.textContent =
        `Compare base: ${labelForRev(cmp.base)} — select a target revision (Esc to cancel)`;
      el.compareBanner.hidden = false;
    } else if (cmp && cmp.base && cmp.target) {
      el.compareBannerText.textContent =
        `Comparing ${labelForRev(cmp.fromRev || cmp.base)} -> ${labelForRev(cmp.toRev || cmp.target)}`;
      el.compareBanner.hidden = false;
    } else {
      el.compareBannerText.textContent = "";
      el.compareBanner.hidden = true;
    }
  }

  function selectRow(rev) {
    state.selectedRevision = rev.revision;
    state.selectedFiles = null;
    state.selectedFromRev = null;
    state.selectedFilesError = null;
    updateRowSelection();
    renderDetailPanel();
    vscode.postMessage({ type: "inspectFiles", revision: rev.revision });
  }

  function startComparePin(revId) {
    state.compare = { base: revId, target: null, fromRev: null, toRev: null, files: null, summary: null, error: null };
    updateRowSelection();
    updateCompareBanner();
    renderDetailPanel();
  }

  function runCompare(fromRev, toRev) {
    state.compare = { base: fromRev, target: toRev, fromRev, toRev, files: null, summary: null, error: null };
    updateRowSelection();
    updateCompareBanner();
    renderDetailPanel();
    vscode.postMessage({ type: "compareRevisions", fromRev, toRev });
  }

  function compareWithWc(revId) {
    const wcRow = state.rows.find((r) => r.revision && r.revision.working_copy);
    runCompare(revId, wcRow ? wcRow.revision.revision : "@");
  }

  function swapCompare() {
    if (!state.compare || !state.compare.base || !state.compare.target) return;
    runCompare(state.compare.toRev || state.compare.target, state.compare.fromRev || state.compare.base);
  }

  function restoreGraphFocus(preferredRev) {
    const targetRow = findRowElement(preferredRev) || el.graphRows.querySelector(".graph-row");
    if (targetRow) {
      setActiveRowTabIndex(targetRow);
      targetRow.focus();
    } else if (el.search) {
      el.search.focus();
    }
  }

  function exitCompare(restoreFocus) {
    const prevBase = state.compare ? state.compare.base : null;
    const focusInCompare =
      Boolean(document.activeElement) &&
      (el.detailPanel.contains(document.activeElement) ||
        Boolean(el.compareBanner && el.compareBanner.contains(document.activeElement)));
    state.compare = null;
    updateRowSelection();
    updateCompareBanner();
    renderDetailPanel();
    if (restoreFocus && (focusInCompare || !document.activeElement || document.activeElement === document.body)) {
      restoreGraphFocus(state.selectedRevision || prevBase);
    }
  }

  const onRowActivate = (rev) => (state.compare && state.compare.base ? runCompare(state.compare.base, rev.revision) : selectRow(rev));

  function clearAllFilters() {
    state.searchText = "";
    state.selectedRef = "";
    state.conflictsOnly = false;
    el.search.value = "";
    el.ref.value = "";
    el.conflicts.checked = false;
  }

  function focusAndSelectWcRow(wcRow) {
    const rowEl = findRowElement(wcRow.revision.revision);
    if (rowEl) {
      setActiveRowTabIndex(rowEl);
      if (typeof rowEl.scrollIntoView === "function") rowEl.scrollIntoView({ block: "center" });
      rowEl.focus();
    }
    selectRow(wcRow.revision);
  }

  function closeDetailPanel(restoreFocus) {
    const prevRevision = state.selectedRevision;
    const focusInDetail = Boolean(document.activeElement) && el.detailPanel.contains(document.activeElement);
    resetSelectionState();
    updateRowSelection();
    renderDetailPanel();
    if (restoreFocus && (focusInDetail || !document.activeElement || document.activeElement === document.body)) {
      restoreGraphFocus(prevRevision);
    }
  }

  function focusRowAt(index) {
    const rowEls = el.graphRows.querySelectorAll(".graph-row");
    if (rowEls.length === 0) return;
    const target = rowEls[Math.max(0, Math.min(index, rowEls.length - 1))];
    setActiveRowTabIndex(target);
    target.focus();
    if (typeof target.scrollIntoView === "function") target.scrollIntoView({ block: "nearest" });
  }

  function jumpToWorkingCopy() {
    const wcRow = state.rows.find((r) => r.revision && r.revision.working_copy);
    if (wcRow) { focusAndSelectWcRow(wcRow); return; }
    if (state.searchText || state.selectedRef || state.conflictsOnly) {
      clearAllFilters();
      state.pendingJumpToWc = true;
      applyFilters();
    } else if (state.revset) {
      state.pendingJumpToWc = true;
      applyRevset("");
    }
  }

  function renderFileList(files, errorMsg, onRetry, onOpenFile) {
    el.detailFiles.textContent = "";
    if (el.detailFilesStatus) { el.detailFilesStatus.textContent = ""; el.detailFilesStatus.hidden = true; }
    if (errorMsg) {
      const errorBox = makeEl("div", "detail-files-error");
      errorBox.setAttribute("role", "alert");
      errorBox.appendChild(makeEl("div", "detail-files-error-message", errorMsg));
      const retryBtn = makeEl("button", "toolbar-btn detail-files-retry-btn", "Retry");
      retryBtn.type = "button";
      retryBtn.addEventListener("click", onRetry);
      errorBox.appendChild(retryBtn);
      el.detailFiles.appendChild(errorBox);
      return;
    }
    const statusText = files === null ? "Loading changed files..." : files.length === 0 ? "(no file changes)" : "";
    if (statusText) {
      if (el.detailFilesStatus) { el.detailFilesStatus.textContent = statusText; el.detailFilesStatus.hidden = false; }
      else el.detailFiles.appendChild(makeEl("div", "row-meta", statusText));
      return;
    }
    for (const file of files) {
      const item = makeEl("button", "file-item");
      item.type = "button";
      item.appendChild(makeEl("span", `file-kind file-kind-${file.change}`, FILE_KIND_CHAR[file.change] || "M"));
      item.appendChild(makeEl("span", "file-path", file.old_path ? `${file.old_path} -> ${file.path}` : file.path));
      const hasStats = typeof file.insertions === "number" || typeof file.deletions === "number";
      item.appendChild(makeEl("span", "file-stats", hasStats ? `+${file.insertions || 0} -${file.deletions || 0}` : ""));
      item.addEventListener("click", () => onOpenFile(file));
      el.detailFiles.appendChild(item);
    }
  }

  function renderDetailPanel() {
    const cmp = state.compare;
    if (cmp && cmp.base && cmp.target) {
      el.detailPanel.hidden = false;
      if (el.detailHeader) el.detailHeader.hidden = true;
      if (el.compareHeader) el.compareHeader.hidden = false;
      const fromRev = cmp.fromRev || cmp.base;
      const toRev = cmp.toRev || cmp.target;
      if (el.compareTitle) el.compareTitle.textContent = `${labelForRev(fromRev)} -> ${labelForRev(toRev)}`;
      if (el.compareSummary) {
        const s = cmp.summary;
        el.compareSummary.textContent = s
          ? `${s.files} ${s.files === 1 ? "file" : "files"} (+${s.insertions || 0} -${s.deletions || 0})`
          : "";
      }
      renderFileList(
        cmp.files,
        cmp.error,
        () => runCompare(cmp.base, cmp.target),
        (file) => vscode.postMessage({
          type: "openFileDiff",
          fromRev: cmp.fromRev || cmp.base || undefined,
          toRev: cmp.toRev || cmp.target,
          path: file.path,
          change: file.change,
          oldPath: file.old_path || undefined,
        })
      );
      return;
    }

    if (el.detailHeader) el.detailHeader.hidden = false;
    if (el.compareHeader) el.compareHeader.hidden = true;
    const row = state.selectedRevision ? state.rows.find((r) => r.revision.revision === state.selectedRevision) : null;
    if (!row) { el.detailPanel.hidden = true; return; }

    const rev = row.revision;
    el.detailPanel.hidden = false;
    el.detailChangeId.textContent = shortId(rev.change_id, 12);
    el.detailRevId.textContent = `rev ${shortId(rev.revision, 12)}`;
    el.detailDesc.textContent = rev.description || "(no description)";

    el.detailMeta.textContent = "";
    const metaNodes = [];
    if (rev.signer) metaNodes.push(document.createTextNode(rev.signer));
    const relTime = row.relativeTime || rev.timestamp || "";
    if (relTime) {
      const timeSpan = makeEl("span", "detail-time", relTime);
      if (rev.timestamp) timeSpan.title = rev.timestamp;
      metaNodes.push(timeSpan);
    }
    if (rev.agent_run) metaNodes.push(document.createTextNode(`run ${shortId(rev.agent_run, 8)}`));
    metaNodes.forEach((node, idx) => {
      if (idx > 0) el.detailMeta.appendChild(document.createTextNode(" · "));
      el.detailMeta.appendChild(node);
    });

    el.detailRefs.textContent = "";
    if (rev.working_copy) el.detailRefs.appendChild(makeBadge("@", "badge-wc"));
    if (rev.has_conflict) el.detailRefs.appendChild(makeBadge("conflict", "badge-conflict"));
    for (const b of rev.branches || []) el.detailRefs.appendChild(makeRefBadge(b, "badge-branch"));
    for (const rm of rev.remotes || []) el.detailRefs.appendChild(makeRefBadge(rm, "badge-remote"));
    for (const t of rev.tags || []) el.detailRefs.appendChild(makeRefBadge(t, "badge-tag"));

    renderFileList(
      state.selectedFiles,
      state.selectedFilesError,
      () => {
        state.selectedFiles = null;
        state.selectedFromRev = null;
        state.selectedFilesError = null;
        renderDetailPanel();
        vscode.postMessage({ type: "inspectFiles", revision: rev.revision });
      },
      (file) => vscode.postMessage({
        type: "openFileDiff",
        fromRev: state.selectedFromRev || rev.parents[0] || undefined,
        toRev: rev.revision,
        path: file.path,
        change: file.change,
        oldPath: file.old_path || undefined,
      })
    );
  }

  function appendRevsetClearAction(container) {
    const actions = makeEl("div", "empty-state-actions");
    const clearBtn = makeEl("button", "toolbar-btn revset-error-clear-btn", "Clear revset");
    clearBtn.type = "button";
    clearBtn.addEventListener("click", () => applyRevset(""));
    actions.appendChild(clearBtn);
    container.appendChild(actions);
  }

  function render() {
    const activeEl = document.activeElement;
    const focusWasInGraph = Boolean(activeEl && el.graphRows.contains(activeEl));
    const focusWasInDetail = Boolean(activeEl && el.detailPanel.contains(activeEl));
    const activeRow =
      activeEl && typeof activeEl.closest === "function"
        ? activeEl.closest(".graph-row")
        : activeEl && activeEl.classList && activeEl.classList.contains("graph-row")
          ? activeEl
          : null;
    const focusedRev = activeRow ? activeRow.dataset.revision || null : null;
    const prevRowEls = focusWasInGraph ? Array.from(el.graphRows.querySelectorAll(".graph-row")) : [];
    const focusedIndex = activeRow ? prevRowEls.indexOf(activeRow) : -1;

    el.repoBanner.hidden = !state.repoName;
    if (state.repoName) el.repoBanner.textContent = `Repository: ${state.repoName}`;
    updateCompareBanner();
    el.graphRows.textContent = "";

    if (state.status !== "ready") {
      const isError = state.status === "error";
      if (el.filterStatus) el.filterStatus.textContent = "";
      el.emptyState.setAttribute("role", isError ? "alert" : "status");
      el.emptyState.setAttribute("aria-live", isError ? "assertive" : "polite");
      el.emptyState.hidden = false;
      el.emptyState.textContent = state.message || "Loading commit graph...";
      if (isError && state.revset) appendRevsetClearAction(el.emptyState);
      el.footerBar.hidden = true;
      el.detailPanel.hidden = true;
      if ((focusWasInGraph || focusWasInDetail) && el.search) el.search.focus();
      return;
    }

    el.emptyState.setAttribute("role", "status");
    el.emptyState.setAttribute("aria-live", "polite");

    if (state.rows.length === 0) {
      if (el.filterStatus) el.filterStatus.textContent = "";
      el.emptyState.hidden = false;
      el.emptyState.textContent =
        state.totalCount === 0
          ? state.revset ? "No revisions match the current revset." : "No revisions found in this repository."
          : "No revisions match the current filter.";
      if (state.totalCount === 0 && state.revset) appendRevsetClearAction(el.emptyState);
    } else {
      el.emptyState.hidden = true;
      el.emptyState.textContent = "";
      if (el.filterStatus) {
        const hasFilter = Boolean(state.revset || state.searchText || state.selectedRef || state.conflictsOnly);
        el.filterStatus.textContent = hasFilter
          ? `Showing ${state.rows.length} matching ${state.rows.length === 1 ? "revision" : "revisions"}.`
          : "";
      }

      let activeTabIndex = 0;
      const matchRev = focusedRev || state.selectedRevision;
      if (matchRev) {
        const matchIdx = state.rows.findIndex((r) => r.revision.revision === matchRev);
        if (matchIdx >= 0) activeTabIndex = matchIdx;
        else if (focusedRev && focusedIndex >= 0) activeTabIndex = Math.min(focusedIndex, state.rows.length - 1);
      }

      const compareBase = state.compare ? state.compare.base : null;
      for (let i = 0; i < state.rows.length; i++) {
        const row = state.rows[i];
        const rev = row.revision;
        const isSelected = state.selectedRevision === rev.revision;
        const rowEl = makeEl(
          "div",
          "graph-row" + (isSelected ? " selected" : "") + (compareBase === rev.revision ? " compare-base" : "")
        );
        rowEl.setAttribute("role", "option");
        rowEl.setAttribute("aria-selected", isSelected ? "true" : "false");
        rowEl.dataset.revision = rev.revision;
        rowEl.tabIndex = i === activeTabIndex ? 0 : -1;

        rowEl.appendChild(buildRowSvg(row, state.maxLanes));
        rowEl.appendChild(makeEl("span", "row-change-id", shortId(rev.change_id, 8)));

        const badgesEl = makeEl("span", "row-badges");
        if (rev.working_copy) badgesEl.appendChild(makeBadge("@", "badge-wc"));
        if (rev.has_conflict) badgesEl.appendChild(makeBadge("conflict", "badge-conflict"));
        for (const b of rev.branches || []) badgesEl.appendChild(makeStaticRefBadge(b, "badge-branch"));
        for (const rm of rev.remotes || []) badgesEl.appendChild(makeStaticRefBadge(rm, "badge-remote"));
        for (const t of rev.tags || []) badgesEl.appendChild(makeStaticRefBadge(t, "badge-tag"));
        if (badgesEl.childNodes.length > 0) rowEl.appendChild(badgesEl);

        rowEl.appendChild(makeEl("span", "row-subject", (rev.description || "").split(/\r?\n/)[0] || "(no description)"));

        const metaEl = makeEl("span", "row-meta");
        if (rev.signer) metaEl.appendChild(makeEl("span", "row-signer", rev.signer));
        if (row.relativeTime) {
          const timeEl = makeEl("span", "row-time", row.relativeTime);
          if (rev.timestamp) timeEl.title = rev.timestamp;
          metaEl.appendChild(timeEl);
        }
        rowEl.appendChild(metaEl);

        const rowIndex = i;
        rowEl.addEventListener("click", () => onRowActivate(rev));
        rowEl.addEventListener("keydown", (ev) => {
          if (ev.key === "ArrowDown") { ev.preventDefault(); focusRowAt(rowIndex + 1); }
          else if (ev.key === "ArrowUp") { ev.preventDefault(); focusRowAt(rowIndex - 1); }
          else if (ev.key === "Home") { ev.preventDefault(); focusRowAt(0); }
          else if (ev.key === "End") { ev.preventDefault(); focusRowAt(state.rows.length - 1); }
          else if (ev.target === rowEl && (ev.key === "Enter" || ev.key === " ")) { ev.preventDefault(); onRowActivate(rev); }
          else if (ev.target === rowEl && !ev.ctrlKey && !ev.metaKey && !ev.altKey && typeof ev.key === "string" && ev.key.toLowerCase() === "m") {
            ev.preventDefault();
            startComparePin(rev.revision);
          }
        });
        el.graphRows.appendChild(rowEl);
      }
    }

    el.footerBar.hidden = !state.hasMore;
    renderDetailPanel();

    if (focusWasInGraph || (focusWasInDetail && el.detailPanel.hidden)) {
      const rowEls = el.graphRows.querySelectorAll(".graph-row");
      let restored = focusedRev ? findRowElement(focusedRev) : null;
      if (!restored && rowEls.length > 0) restored = rowEls[focusedIndex >= 0 ? Math.min(focusedIndex, rowEls.length - 1) : 0];
      if (restored) { setActiveRowTabIndex(restored); restored.focus(); }
      else if (el.search) el.search.focus();
    }
  }

  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && typeof ev.key === "string" && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      el.search.focus();
      el.search.select();
      return;
    }
    if (ev.key !== "Escape") return;
    if (document.activeElement === el.search) {
      ev.preventDefault();
      if (el.search.value !== "" || state.searchText !== "") { el.search.value = ""; state.searchText = ""; applyFilters(); }
      else { el.search.blur(); restoreGraphFocus(state.selectedRevision); }
    } else if (el.revset && document.activeElement === el.revset) {
      ev.preventDefault();
      if (el.revset.value !== "" || state.revset !== "") applyRevset("");
      else { el.revset.blur(); restoreGraphFocus(state.selectedRevision); }
    } else if (state.compare) {
      ev.preventDefault();
      exitCompare(true);
    } else if (state.selectedRevision) {
      ev.preventDefault();
      closeDetailPanel(true);
    } else if (state.searchText || state.selectedRef || state.conflictsOnly) {
      ev.preventDefault();
      clearAllFilters();
      applyFilters();
    } else if (state.revset) {
      ev.preventDefault();
      applyRevset("");
    }
  });

  el.search.addEventListener("keydown", (ev) => { if (ev.key === "ArrowDown" && state.rows.length > 0) { ev.preventDefault(); focusRowAt(0); } });
  el.search.addEventListener("input", () => { state.searchText = el.search.value.trim(); applyFilters(); });
  el.ref.addEventListener("change", () => { state.selectedRef = el.ref.value; applyFilters(); });
  el.conflicts.addEventListener("change", () => { state.conflictsOnly = el.conflicts.checked; applyFilters(); });

  if (el.revset) {
    el.revset.addEventListener("input", syncRevsetControls);
    el.revset.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); applyRevset(el.revset.value); }
      else if (ev.key === "ArrowDown" && state.rows.length > 0) { ev.preventDefault(); focusRowAt(0); }
    });
  }
  if (el.revsetPreset) el.revsetPreset.addEventListener("change", () => applyRevset(el.revsetPreset.value));
  if (el.revsetClear) el.revsetClear.addEventListener("click", () => applyRevset(""));
  if (el.compareCancel) el.compareCancel.addEventListener("click", () => exitCompare(true));
  if (el.compareSwap) el.compareSwap.addEventListener("click", swapCompare);
  if (el.compareExit) el.compareExit.addEventListener("click", () => exitCompare(true));
  if (el.comparePin) el.comparePin.addEventListener("click", () => { if (state.selectedRevision) startComparePin(state.selectedRevision); });
  if (el.compareWc) el.compareWc.addEventListener("click", () => { if (state.selectedRevision) compareWithWc(state.selectedRevision); });
  if (el.jumpWc) el.jumpWc.addEventListener("click", jumpToWorkingCopy);
  el.refresh.addEventListener("click", () => vscode.postMessage({ type: "refresh" }));
  el.loadMore.addEventListener("click", () => vscode.postMessage({ type: "loadMore" }));
  el.closeDetail.addEventListener("click", () => closeDetailPanel(true));

  for (const btn of document.querySelectorAll(".action-btn")) {
    const action = btn.getAttribute("data-action");
    if (!action) continue;
    btn.addEventListener("click", () => {
      if (!state.selectedRevision) return;
      const row = state.rows.find((r) => r.revision.revision === state.selectedRevision);
      if (row) vscode.postMessage({ type: "action", action, revision: row.revision.revision, changeId: row.revision.change_id });
    });
  }

  window.addEventListener("message", (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "graphData") {
      const nextRepoKey = typeof msg.repoKey === "string" ? msg.repoKey : "";
      const repoChanged = state.repoKey !== nextRepoKey;
      state.repoKey = nextRepoKey;
      if (repoChanged) { resetSelectionState(); state.compare = null; }
      state.status = msg.status || "ready";
      state.message = msg.message || "";
      state.repoName = msg.repoName || "";
      state.rows = Array.isArray(msg.rows) ? msg.rows : [];
      state.refs = Array.isArray(msg.refs) ? msg.refs : [];
      state.totalCount = typeof msg.totalCount === "number" ? msg.totalCount : state.rows.length;
      state.maxLanes = typeof msg.maxLanes === "number" ? msg.maxLanes : 1;
      state.hasMore = Boolean(msg.hasMore);
      syncFilterFromHost(msg.filter, repoChanged);
      populateRefFilter();
      render();
      if (state.pendingJumpToWc) {
        state.pendingJumpToWc = false;
        const wcRow = state.rows.find((r) => r.revision && r.revision.working_copy);
        if (wcRow) focusAndSelectWcRow(wcRow);
      }
    } else if (msg.type === "revisionFiles" && msg.revision === state.selectedRevision) {
      if (msg.status === "error") {
        state.selectedFiles = null;
        state.selectedFromRev = null;
        state.selectedFilesError = typeof msg.errorMessage === "string" && msg.errorMessage ? msg.errorMessage : "Failed to load changed files.";
      } else {
        state.selectedFilesError = null;
        state.selectedFiles = Array.isArray(msg.files) ? msg.files : [];
        state.selectedFromRev = msg.fromRev || null;
      }
      renderDetailPanel();
    } else if (msg.type === "compareFiles" && state.compare) {
      const reqFrom = msg.requestedFromRev || msg.fromRev;
      const reqTo = msg.requestedToRev || msg.toRev;
      if (reqFrom === state.compare.base && reqTo === state.compare.target) {
        if (msg.status === "error") {
          state.compare.files = null;
          state.compare.summary = null;
          state.compare.error = typeof msg.errorMessage === "string" && msg.errorMessage ? msg.errorMessage : "Failed to compare revisions.";
        } else {
          state.compare.error = null;
          state.compare.files = Array.isArray(msg.files) ? msg.files : [];
          state.compare.summary = msg.summary || null;
          state.compare.fromRev = msg.fromRev || state.compare.base;
          state.compare.toRev = msg.toRev || state.compare.target;
        }
        updateCompareBanner();
        renderDetailPanel();
      }
    }
  });

  vscode.postMessage({ type: "ready" });
})();

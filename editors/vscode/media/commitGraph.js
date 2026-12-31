(function () {
  "use strict";

  const vscode =
    typeof acquireVsCodeApi === "function"
      ? acquireVsCodeApi()
      : { postMessage: function () {} };

  const LANE_COLORS = [
    "var(--ord-lane-0)",
    "var(--ord-lane-1)",
    "var(--ord-lane-2)",
    "var(--ord-lane-3)",
    "var(--ord-lane-4)",
    "var(--ord-lane-5)",
    "var(--ord-lane-6)",
    "var(--ord-lane-7)",
  ];
  const ROW_HEIGHT = 28;
  const LANE_WIDTH = 14;
  const LANE_OFFSET = 10;
  const SVG_NS = "http://www.w3.org/2000/svg";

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
    pendingJumpToWc: false,
  };

  const elSearch = document.getElementById("filter-search");
  const elRef = document.getElementById("filter-ref");
  const elConflicts = document.getElementById("filter-conflicts");
  const elJumpWc = document.getElementById("btn-jump-wc");
  const elRefresh = document.getElementById("btn-refresh");
  const elRepoBanner = document.getElementById("repo-banner");
  const elEmptyState = document.getElementById("empty-state");
  const elGraphRows = document.getElementById("graph-rows");
  const elFooterBar = document.getElementById("footer-bar");
  const elLoadMore = document.getElementById("btn-load-more");
  const elDetailPanel = document.getElementById("detail-panel");
  const elDetailChangeId = document.getElementById("detail-change-id");
  const elDetailRevId = document.getElementById("detail-rev-id");
  const elDetailDesc = document.getElementById("detail-description");
  const elDetailMeta = document.getElementById("detail-meta");
  const elDetailRefs = document.getElementById("detail-refs");
  const elDetailFilesStatus = document.getElementById("detail-files-status");
  const elDetailFiles = document.getElementById("detail-files");
  const elCloseDetail = document.getElementById("btn-close-detail");

  function shortId(id, len) {
    if (!id) return "";
    const idx = id.indexOf(":");
    const body = idx >= 0 ? id.slice(idx + 1) : id;
    return body.length > len ? body.slice(0, len) : body;
  }

  function laneX(lane) {
    return LANE_OFFSET + lane * LANE_WIDTH;
  }

  function laneColor(colorIndex) {
    return LANE_COLORS[Math.abs(colorIndex) % LANE_COLORS.length];
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function makeBadge(text, className) {
    const span = document.createElement("span");
    span.className = "badge " + className;
    span.textContent = text;
    return span;
  }

  function applyFilters() {
    vscode.postMessage({
      type: "filter",
      searchText: state.searchText,
      selectedRef: state.selectedRef,
      conflictsOnly: state.conflictsOnly,
    });
  }

  function makeRefBadge(refName, className) {
    const isActive = state.selectedRef === refName;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className =
      "badge badge-clickable " + className + (isActive ? " badge-active" : "");
    btn.textContent = refName;
    btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    btn.title = isActive ? `Clear ref filter: ${refName}` : `Filter by ${refName}`;
    btn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      state.selectedRef = state.selectedRef === refName ? "" : refName;
      elRef.value = state.selectedRef;
      applyFilters();
    });
    return btn;
  }

  function buildRowSvg(row, maxLanes) {
    const width = Math.max(24, LANE_OFFSET * 2 + Math.max(0, maxLanes - 1) * LANE_WIDTH);
    const cy = ROW_HEIGHT / 2;
    const svg = svgEl("svg", {
      class: "row-svg",
      width: width,
      height: ROW_HEIGHT,
      viewBox: `0 0 ${width} ${ROW_HEIGHT}`,
      "aria-hidden": "true",
    });

    // Incoming vertical lines from the row above into the center of this row.
    for (const inc of row.incomingLanes || []) {
      const x = laneX(inc.lane);
      svg.appendChild(
        svgEl("line", {
          x1: x,
          y1: 0,
          x2: x,
          y2: cy,
          stroke: laneColor(inc.colorIndex),
          "stroke-width": 2,
        })
      );
    }

    // Outgoing edges from this row downward toward the next row.
    for (const edge of row.edges || []) {
      const x1 = laneX(edge.fromLane);
      const x2 = laneX(edge.toLane);
      const stroke = laneColor(edge.colorIndex);
      const attrs = {
        fill: "none",
        stroke: stroke,
        "stroke-width": 2,
      };
      if (edge.isEffective) {
        attrs["stroke-dasharray"] = "3 2";
      }
      if (x1 === x2) {
        attrs.d = `M ${x1} ${cy} L ${x2} ${ROW_HEIGHT}`;
      } else {
        const midY = cy + (ROW_HEIGHT - cy) * 0.55;
        attrs.d = `M ${x1} ${cy} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${ROW_HEIGHT}`;
      }
      svg.appendChild(svgEl("path", attrs));
    }

    // Node glyph at (laneX(row.lane), cy).
    const cx = laneX(row.lane);
    const color = laneColor(row.colorIndex);
    const rev = row.revision;
    if (rev.has_conflict) {
      svg.appendChild(
        svgEl("polygon", {
          points: `${cx},${cy - 5} ${cx + 5},${cy} ${cx},${cy + 5} ${cx - 5},${cy}`,
          fill: "var(--vscode-errorForeground, var(--vscode-charts-red, #f14c4c))",
          stroke: "var(--ord-bg)",
          "stroke-width": 1.2,
        })
      );
    } else if (rev.working_copy) {
      svg.appendChild(
        svgEl("circle", {
          cx: cx,
          cy: cy,
          r: 5.5,
          fill: "var(--vscode-badge-background, var(--vscode-charts-blue, #007acc))",
          stroke: "var(--vscode-badge-foreground, var(--vscode-foreground, #ffffff))",
          "stroke-width": 1.8,
        })
      );
    } else {
      svg.appendChild(
        svgEl("circle", {
          cx: cx,
          cy: cy,
          r: row.isMerge ? 4.5 : 3.8,
          fill: row.isRoot ? "none" : color,
          stroke: color,
          "stroke-width": 2,
        })
      );
    }

    return svg;
  }

  function syncFilterFromHost(filter, repoChanged) {
    if (!filter || typeof filter !== "object") return;
    const nextSearch = typeof filter.searchText === "string" ? filter.searchText : "";
    const nextRef = typeof filter.selectedRef === "string" ? filter.selectedRef : "";
    const nextConflicts = Boolean(filter.conflictsOnly);
    state.searchText = nextSearch;
    state.selectedRef = nextRef;
    state.conflictsOnly = nextConflicts;
    const keepActiveSearch =
      !repoChanged && document.activeElement === elSearch && elSearch.value.trim() === nextSearch;
    if (!keepActiveSearch && elSearch.value !== nextSearch) elSearch.value = nextSearch;
    elConflicts.checked = nextConflicts;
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
    if (targetRef && !refs.has(targetRef)) {
      refs.add(targetRef);
    }
    elRef.textContent = "";
    const allOpt = document.createElement("option");
    allOpt.value = "";
    allOpt.textContent = "All refs";
    elRef.appendChild(allOpt);
    for (const ref of Array.from(refs).sort()) {
      const opt = document.createElement("option");
      opt.value = ref;
      opt.textContent = ref;
      elRef.appendChild(opt);
    }
    elRef.value = targetRef;
  }

  function setActiveRowTabIndex(activeRowEl) {
    const rowEls = Array.from(elGraphRows.querySelectorAll(".graph-row"));
    if (rowEls.length === 0) return null;
    const target =
      (activeRowEl && rowEls.includes(activeRowEl) ? activeRowEl : null) ||
      findRowElement(state.selectedRevision) ||
      rowEls[0];
    for (const rowEl of rowEls) {
      rowEl.tabIndex = rowEl === target ? 0 : -1;
    }
    return target;
  }

  function updateRowSelection() {
    let selectedEl = null;
    for (const rowEl of elGraphRows.querySelectorAll(".graph-row")) {
      const isSelected = rowEl.dataset.revision === state.selectedRevision;
      rowEl.classList.toggle("selected", isSelected);
      rowEl.setAttribute("aria-selected", isSelected ? "true" : "false");
      if (isSelected) selectedEl = rowEl;
    }
    if (selectedEl) setActiveRowTabIndex(selectedEl);
  }

  function findRowElement(revisionId) {
    if (!revisionId) return null;
    const rowEls = elGraphRows.querySelectorAll(".graph-row");
    for (const rowEl of rowEls) {
      if (rowEl.dataset.revision === revisionId) {
        return rowEl;
      }
    }
    return null;
  }

  function selectRow(rev) {
    state.selectedRevision = rev.revision;
    state.selectedFiles = null;
    state.selectedFromRev = null;
    state.selectedFilesError = null;
    updateRowSelection();
    renderDetailPanel();
    vscode.postMessage({
      type: "inspectFiles",
      revision: rev.revision,
    });
  }

  function closeDetailPanel(restoreFocus) {
    const prevRevision = state.selectedRevision;
    const focusWasInDetail =
      Boolean(document.activeElement) && elDetailPanel.contains(document.activeElement);
    state.selectedRevision = null;
    state.selectedFiles = null;
    state.selectedFromRev = null;
    state.selectedFilesError = null;
    updateRowSelection();
    renderDetailPanel();
    if (restoreFocus && (focusWasInDetail || !document.activeElement || document.activeElement === document.body)) {
      const targetRow =
        findRowElement(prevRevision) || elGraphRows.querySelector(".graph-row");
      if (targetRow) {
        setActiveRowTabIndex(targetRow);
        targetRow.focus();
      } else if (elSearch) {
        elSearch.focus();
      }
    }
  }

  function focusRowAt(index) {
    const rowEls = elGraphRows.querySelectorAll(".graph-row");
    if (rowEls.length === 0) return;
    const clamped = Math.max(0, Math.min(index, rowEls.length - 1));
    const target = rowEls[clamped];
    setActiveRowTabIndex(target);
    target.focus();
    if (typeof target.scrollIntoView === "function") {
      target.scrollIntoView({ block: "nearest" });
    }
  }

  function jumpToWorkingCopy() {
    const wcRow = state.rows.find((r) => r.revision && r.revision.working_copy);
    if (wcRow) {
      const rowEl = findRowElement(wcRow.revision.revision);
      if (rowEl) {
        setActiveRowTabIndex(rowEl);
        if (typeof rowEl.scrollIntoView === "function") {
          rowEl.scrollIntoView({ block: "center" });
        }
        rowEl.focus();
      }
      selectRow(wcRow.revision);
      return;
    }

    const hasActiveFilter = Boolean(
      state.searchText || state.selectedRef || state.conflictsOnly
    );
    if (hasActiveFilter) {
      state.searchText = "";
      state.selectedRef = "";
      state.conflictsOnly = false;
      elSearch.value = "";
      elRef.value = "";
      elConflicts.checked = false;
      state.pendingJumpToWc = true;
      applyFilters();
    }
  }

  function renderDetailPanel() {
    if (!state.selectedRevision) {
      elDetailPanel.hidden = true;
      return;
    }
    const row = state.rows.find(
      (r) => r.revision.revision === state.selectedRevision
    );
    if (!row) {
      elDetailPanel.hidden = true;
      return;
    }
    const rev = row.revision;
    elDetailPanel.hidden = false;
    elDetailChangeId.textContent = shortId(rev.change_id, 12);
    elDetailRevId.textContent = `rev ${shortId(rev.revision, 12)}`;
    elDetailDesc.textContent = rev.description || "(no description)";

    elDetailMeta.textContent = "";
    const metaNodes = [];
    if (rev.signer) {
      metaNodes.push(document.createTextNode(rev.signer));
    }
    const relTime = row.relativeTime || rev.timestamp || "";
    if (relTime) {
      const timeSpan = document.createElement("span");
      timeSpan.className = "detail-time";
      timeSpan.textContent = relTime;
      if (rev.timestamp) {
        timeSpan.title = rev.timestamp;
      }
      metaNodes.push(timeSpan);
    }
    if (rev.agent_run) {
      metaNodes.push(document.createTextNode(`run ${shortId(rev.agent_run, 8)}`));
    }
    for (let i = 0; i < metaNodes.length; i++) {
      if (i > 0) {
        elDetailMeta.appendChild(document.createTextNode(" · "));
      }
      elDetailMeta.appendChild(metaNodes[i]);
    }

    elDetailRefs.textContent = "";
    if (rev.working_copy) elDetailRefs.appendChild(makeBadge("@", "badge-wc"));
    if (rev.has_conflict) elDetailRefs.appendChild(makeBadge("conflict", "badge-conflict"));
    for (const b of rev.branches || []) elDetailRefs.appendChild(makeRefBadge(b, "badge-branch"));
    for (const rm of rev.remotes || []) elDetailRefs.appendChild(makeRefBadge(rm, "badge-remote"));
    for (const t of rev.tags || []) elDetailRefs.appendChild(makeRefBadge(t, "badge-tag"));

    elDetailFiles.textContent = "";
    if (elDetailFilesStatus) {
      elDetailFilesStatus.textContent = "";
      elDetailFilesStatus.hidden = true;
    }
    if (state.selectedFilesError) {
      const errorBox = document.createElement("div");
      errorBox.className = "detail-files-error";
      errorBox.setAttribute("role", "alert");
      const errorText = document.createElement("div");
      errorText.className = "detail-files-error-message";
      errorText.textContent = state.selectedFilesError;
      errorBox.appendChild(errorText);
      const retryBtn = document.createElement("button");
      retryBtn.type = "button";
      retryBtn.className = "toolbar-btn detail-files-retry-btn";
      retryBtn.textContent = "Retry";
      retryBtn.addEventListener("click", function () {
        state.selectedFiles = null;
        state.selectedFromRev = null;
        state.selectedFilesError = null;
        renderDetailPanel();
        vscode.postMessage({ type: "inspectFiles", revision: rev.revision });
      });
      errorBox.appendChild(retryBtn);
      elDetailFiles.appendChild(errorBox);
    } else {
      const statusText =
        state.selectedFiles === null
          ? "Loading changed files..."
          : state.selectedFiles.length === 0
            ? "(no file changes)"
            : "";
      if (statusText) {
        if (elDetailFilesStatus) {
          elDetailFilesStatus.textContent = statusText;
          elDetailFilesStatus.hidden = false;
        } else {
          const msgEl = document.createElement("div");
          msgEl.className = "row-meta";
          msgEl.textContent = statusText;
          elDetailFiles.appendChild(msgEl);
        }
      } else {
        for (const file of state.selectedFiles) {
          const item = document.createElement("button");
          item.type = "button";
          item.className = "file-item";

          const kindChar =
            file.change === "added"
              ? "A"
              : file.change === "deleted"
                ? "D"
                : file.change === "renamed" || file.change === "copied"
                  ? "R"
                  : "M";
          const kindSpan = document.createElement("span");
          kindSpan.className = `file-kind file-kind-${file.change}`;
          kindSpan.textContent = kindChar;

          const pathSpan = document.createElement("span");
          pathSpan.className = "file-path";
          pathSpan.textContent = file.old_path
            ? `${file.old_path} -> ${file.path}`
            : file.path;

          const statsSpan = document.createElement("span");
          statsSpan.className = "file-stats";
          if (
            typeof file.insertions === "number" ||
            typeof file.deletions === "number"
          ) {
            statsSpan.textContent = `+${file.insertions || 0} -${file.deletions || 0}`;
          }

          item.appendChild(kindSpan);
          item.appendChild(pathSpan);
          item.appendChild(statsSpan);

          item.addEventListener("click", function () {
            vscode.postMessage({
              type: "openFileDiff",
              fromRev: state.selectedFromRev || rev.parents[0] || undefined,
              toRev: rev.revision,
              path: file.path,
              change: file.change,
              oldPath: file.old_path || undefined,
            });
          });
          elDetailFiles.appendChild(item);
        }
      }
    }
  }

  function render() {
    const activeEl = document.activeElement;
    const focusWasInGraph = Boolean(activeEl && elGraphRows.contains(activeEl));
    const focusWasInDetail = Boolean(activeEl && elDetailPanel.contains(activeEl));
    const activeRow =
      activeEl && typeof activeEl.closest === "function"
        ? activeEl.closest(".graph-row")
        : activeEl && activeEl.classList && activeEl.classList.contains("graph-row")
          ? activeEl
          : null;
    const focusedRev = activeRow ? activeRow.dataset.revision || null : null;
    const prevRowEls = focusWasInGraph
      ? Array.from(elGraphRows.querySelectorAll(".graph-row"))
      : [];
    const focusedIndex = activeRow ? prevRowEls.indexOf(activeRow) : -1;

    if (state.repoName) {
      elRepoBanner.hidden = false;
      elRepoBanner.textContent = `Repository: ${state.repoName}`;
    } else {
      elRepoBanner.hidden = true;
    }

    elGraphRows.textContent = "";

    if (state.status !== "ready") {
      const isError = state.status === "error";
      elEmptyState.setAttribute("role", isError ? "alert" : "status");
      elEmptyState.setAttribute("aria-live", isError ? "assertive" : "polite");
      elEmptyState.hidden = false;
      elEmptyState.textContent = state.message || "Loading commit graph...";
      elFooterBar.hidden = true;
      elDetailPanel.hidden = true;
      if ((focusWasInGraph || focusWasInDetail) && elSearch) {
        elSearch.focus();
      }
      return;
    }

    elEmptyState.setAttribute("role", "status");
    elEmptyState.setAttribute("aria-live", "polite");

    if (state.rows.length === 0) {
      elEmptyState.hidden = false;
      elEmptyState.textContent =
        state.totalCount === 0
          ? "No revisions found in this repository."
          : "No revisions match the current filter.";
    } else {
      elEmptyState.hidden = true;
      elEmptyState.textContent = "";

      let activeTabIndex = 0;
      const matchRev = focusedRev || state.selectedRevision;
      if (matchRev) {
        const matchIdx = state.rows.findIndex((r) => r.revision.revision === matchRev);
        if (matchIdx >= 0) {
          activeTabIndex = matchIdx;
        } else if (focusedRev && focusedIndex >= 0) {
          activeTabIndex = Math.min(focusedIndex, state.rows.length - 1);
        }
      }

      for (let i = 0; i < state.rows.length; i++) {
        const row = state.rows[i];
        const rev = row.revision;
        const isSelected = state.selectedRevision === rev.revision;
        const rowEl = document.createElement("div");
        rowEl.className = "graph-row" + (isSelected ? " selected" : "");
        rowEl.setAttribute("role", "option");
        rowEl.setAttribute("aria-selected", isSelected ? "true" : "false");
        rowEl.dataset.revision = rev.revision;
        rowEl.tabIndex = i === activeTabIndex ? 0 : -1;

        rowEl.appendChild(buildRowSvg(row, state.maxLanes));

        const idEl = document.createElement("span");
        idEl.className = "row-change-id";
        idEl.textContent = shortId(rev.change_id, 8);
        rowEl.appendChild(idEl);

        const badgesEl = document.createElement("span");
        badgesEl.className = "row-badges";
        if (rev.working_copy) badgesEl.appendChild(makeBadge("@", "badge-wc"));
        if (rev.has_conflict) badgesEl.appendChild(makeBadge("conflict", "badge-conflict"));
        for (const b of rev.branches || []) badgesEl.appendChild(makeRefBadge(b, "badge-branch"));
        for (const rm of rev.remotes || []) badgesEl.appendChild(makeRefBadge(rm, "badge-remote"));
        for (const t of rev.tags || []) badgesEl.appendChild(makeRefBadge(t, "badge-tag"));
        if (badgesEl.childNodes.length > 0) {
          rowEl.appendChild(badgesEl);
        }

        const subjectEl = document.createElement("span");
        subjectEl.className = "row-subject";
        subjectEl.textContent =
          (rev.description || "").split(/\r?\n/)[0] || "(no description)";
        rowEl.appendChild(subjectEl);

        const metaEl = document.createElement("span");
        metaEl.className = "row-meta";
        if (rev.signer) {
          const signerEl = document.createElement("span");
          signerEl.className = "row-signer";
          signerEl.textContent = rev.signer;
          metaEl.appendChild(signerEl);
        }
        const relTime = row.relativeTime || "";
        if (relTime) {
          const timeEl = document.createElement("span");
          timeEl.className = "row-time";
          timeEl.textContent = relTime;
          if (rev.timestamp) {
            timeEl.title = rev.timestamp;
          }
          metaEl.appendChild(timeEl);
        }
        rowEl.appendChild(metaEl);

        const rowIndex = i;
        rowEl.addEventListener("click", function () {
          selectRow(rev);
        });
        rowEl.addEventListener("keydown", function (ev) {
          if (ev.key === "ArrowDown") {
            ev.preventDefault();
            focusRowAt(rowIndex + 1);
          } else if (ev.key === "ArrowUp") {
            ev.preventDefault();
            focusRowAt(rowIndex - 1);
          } else if (ev.key === "Home") {
            ev.preventDefault();
            focusRowAt(0);
          } else if (ev.key === "End") {
            ev.preventDefault();
            focusRowAt(state.rows.length - 1);
          } else if (
            ev.target === rowEl &&
            (ev.key === "Enter" || ev.key === " ")
          ) {
            ev.preventDefault();
            selectRow(rev);
          }
        });
        elGraphRows.appendChild(rowEl);
      }
    }

    elFooterBar.hidden = !state.hasMore;
    renderDetailPanel();

    if (focusWasInGraph || (focusWasInDetail && elDetailPanel.hidden)) {
      const rowEls = elGraphRows.querySelectorAll(".graph-row");
      let restored = focusedRev ? findRowElement(focusedRev) : null;
      if (!restored && rowEls.length > 0) {
        const fallbackIdx =
          focusedIndex >= 0 ? Math.min(focusedIndex, rowEls.length - 1) : 0;
        restored = rowEls[fallbackIdx];
      }
      if (restored) {
        setActiveRowTabIndex(restored);
        restored.focus();
      } else if (elSearch) {
        elSearch.focus();
      }
    }
  }

  function isTypingTarget(target) {
    if (!target || typeof target.tagName !== "string") return false;
    const tag = target.tagName.toUpperCase();
    if (tag === "TEXTAREA" || tag === "SELECT") return true;
    if (tag === "INPUT") {
      const type = (target.type || "").toLowerCase();
      return !["checkbox", "radio", "button", "submit", "reset"].includes(type);
    }
    return Boolean(target.isContentEditable);
  }

  document.addEventListener("keydown", function (ev) {
    if (
      ev.key === "/" &&
      !ev.ctrlKey &&
      !ev.metaKey &&
      !ev.altKey &&
      !isTypingTarget(ev.target)
    ) {
      ev.preventDefault();
      elSearch.focus();
      elSearch.select();
      return;
    }

    if (ev.key === "Escape") {
      if (document.activeElement === elSearch) {
        ev.preventDefault();
        if (elSearch.value !== "" || state.searchText !== "") {
          elSearch.value = "";
          state.searchText = "";
          applyFilters();
        } else {
          elSearch.blur();
          const targetRow =
            findRowElement(state.selectedRevision) ||
            elGraphRows.querySelector(".graph-row");
          if (targetRow) {
            setActiveRowTabIndex(targetRow);
            targetRow.focus();
          }
        }
        return;
      }
      if (state.selectedRevision) {
        ev.preventDefault();
        closeDetailPanel(true);
        return;
      }
      if (state.searchText || state.selectedRef || state.conflictsOnly) {
        ev.preventDefault();
        elSearch.value = "";
        state.searchText = "";
        elRef.value = "";
        state.selectedRef = "";
        elConflicts.checked = false;
        state.conflictsOnly = false;
        applyFilters();
      }
    }
  });

  elSearch.addEventListener("keydown", function (ev) {
    if (ev.key === "ArrowDown" && state.rows.length > 0) {
      ev.preventDefault();
      focusRowAt(0);
    }
  });

  elSearch.addEventListener("input", function () {
    state.searchText = elSearch.value.trim();
    applyFilters();
  });

  elRef.addEventListener("change", function () {
    state.selectedRef = elRef.value;
    applyFilters();
  });

  elConflicts.addEventListener("change", function () {
    state.conflictsOnly = elConflicts.checked;
    applyFilters();
  });

  if (elJumpWc) {
    elJumpWc.addEventListener("click", function () {
      jumpToWorkingCopy();
    });
  }

  elRefresh.addEventListener("click", function () {
    vscode.postMessage({ type: "refresh" });
  });

  elLoadMore.addEventListener("click", function () {
    vscode.postMessage({ type: "loadMore" });
  });

  elCloseDetail.addEventListener("click", function () {
    closeDetailPanel(true);
  });

  for (const btn of document.querySelectorAll(".action-btn")) {
    btn.addEventListener("click", function () {
      if (!state.selectedRevision) return;
      const row = state.rows.find(
        (r) => r.revision.revision === state.selectedRevision
      );
      if (!row) return;
      vscode.postMessage({
        type: "action",
        action: btn.getAttribute("data-action"),
        revision: row.revision.revision,
        changeId: row.revision.change_id,
      });
    });
  }

  window.addEventListener("message", function (event) {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "graphData") {
      const nextRepoKey = typeof msg.repoKey === "string" ? msg.repoKey : "";
      const repoChanged = state.repoKey !== nextRepoKey;
      state.repoKey = nextRepoKey;
      if (repoChanged) {
        state.selectedRevision = null;
        state.selectedFiles = null;
        state.selectedFromRev = null;
        state.selectedFilesError = null;
      }
      state.status = msg.status || "ready";
      state.message = msg.message || "";
      state.repoName = msg.repoName || "";
      state.rows = Array.isArray(msg.rows) ? msg.rows : [];
      state.refs = Array.isArray(msg.refs) ? msg.refs : [];
      state.totalCount =
        typeof msg.totalCount === "number" ? msg.totalCount : state.rows.length;
      state.maxLanes = typeof msg.maxLanes === "number" ? msg.maxLanes : 1;
      state.hasMore = Boolean(msg.hasMore);
      syncFilterFromHost(msg.filter, repoChanged);
      populateRefFilter();
      render();
      if (state.pendingJumpToWc) {
        state.pendingJumpToWc = false;
        const wcRow = state.rows.find(
          (r) => r.revision && r.revision.working_copy
        );
        if (wcRow) {
          const rowEl = findRowElement(wcRow.revision.revision);
          if (rowEl) {
            setActiveRowTabIndex(rowEl);
            if (typeof rowEl.scrollIntoView === "function") {
              rowEl.scrollIntoView({ block: "center" });
            }
            rowEl.focus();
          }
          selectRow(wcRow.revision);
        }
      }
    } else if (msg.type === "revisionFiles") {
      if (msg.revision === state.selectedRevision) {
        if (msg.status === "error") {
          state.selectedFiles = null;
          state.selectedFromRev = null;
          state.selectedFilesError =
            typeof msg.errorMessage === "string" && msg.errorMessage.length > 0
              ? msg.errorMessage
              : "Failed to load changed files.";
        } else {
          state.selectedFilesError = null;
          state.selectedFiles = Array.isArray(msg.files) ? msg.files : [];
          state.selectedFromRev = msg.fromRev || null;
        }
        renderDetailPanel();
      }
    }
  });

  vscode.postMessage({ type: "ready" });
})();

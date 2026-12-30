(function () {
  "use strict";

  const vscode =
    typeof acquireVsCodeApi === "function"
      ? acquireVsCodeApi()
      : { postMessage: function () {} };

  const LANE_COLORS = [
    "#58a6ff",
    "#3fb950",
    "#d2a8ff",
    "#f0883e",
    "#ff7b72",
    "#79c0ff",
    "#56d364",
    "#e3b341",
  ];
  const ROW_HEIGHT = 28;
  const LANE_WIDTH = 14;
  const LANE_OFFSET = 10;
  const SVG_NS = "http://www.w3.org/2000/svg";

  const state = {
    repoName: "",
    status: "loading",
    message: "",
    rows: [],
    maxLanes: 1,
    hasMore: false,
    selectedRevision: null,
    selectedFiles: null,
    selectedFromRev: null,
    searchText: "",
    selectedRef: "",
    conflictsOnly: false,
  };

  const elSearch = document.getElementById("filter-search");
  const elRef = document.getElementById("filter-ref");
  const elConflicts = document.getElementById("filter-conflicts");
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
          fill: "#da3633",
          stroke: "#ffffff",
          "stroke-width": 1.2,
        })
      );
    } else if (rev.working_copy) {
      svg.appendChild(
        svgEl("circle", {
          cx: cx,
          cy: cy,
          r: 5.5,
          fill: "#1f6feb",
          stroke: "#ffffff",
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

  function populateRefFilter() {
    const refs = new Set();
    for (const row of state.rows) {
      const r = row.revision;
      for (const b of r.branches || []) refs.add(b);
      for (const rm of r.remotes || []) refs.add(rm);
      for (const t of r.tags || []) refs.add(t);
    }
    const previous = state.selectedRef;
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
    elRef.value = refs.has(previous) ? previous : "";
    state.selectedRef = elRef.value;
  }

  function matchesFilters(row) {
    const rev = row.revision;
    if (state.conflictsOnly && !rev.has_conflict) {
      return false;
    }
    if (state.selectedRef) {
      const allRefs = [
        ...(rev.branches || []),
        ...(rev.remotes || []),
        ...(rev.tags || []),
      ];
      if (!allRefs.includes(state.selectedRef)) {
        return false;
      }
    }
    if (state.searchText) {
      const q = state.searchText.toLowerCase();
      const haystack = [
        rev.change_id,
        rev.revision,
        rev.description,
        rev.signer,
        ...(rev.branches || []),
        ...(rev.remotes || []),
        ...(rev.tags || []),
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(q)) {
        return false;
      }
    }
    return true;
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

    const metaParts = [rev.signer, rev.timestamp];
    if (rev.agent_run) metaParts.push(`run ${shortId(rev.agent_run, 8)}`);
    elDetailMeta.textContent = metaParts.filter(Boolean).join(" · ");

    elDetailRefs.textContent = "";
    if (rev.working_copy) elDetailRefs.appendChild(makeBadge("@", "badge-wc"));
    if (rev.has_conflict) elDetailRefs.appendChild(makeBadge("conflict", "badge-conflict"));
    for (const b of rev.branches || []) elDetailRefs.appendChild(makeBadge(b, "badge-branch"));
    for (const rm of rev.remotes || []) elDetailRefs.appendChild(makeBadge(rm, "badge-remote"));
    for (const t of rev.tags || []) elDetailRefs.appendChild(makeBadge(t, "badge-tag"));

    elDetailFiles.textContent = "";
    if (state.selectedFiles === null) {
      const loading = document.createElement("div");
      loading.className = "row-meta";
      loading.textContent = "Loading changed files...";
      elDetailFiles.appendChild(loading);
    } else if (state.selectedFiles.length === 0) {
      const none = document.createElement("div");
      none.className = "row-meta";
      none.textContent = "(no file changes)";
      elDetailFiles.appendChild(none);
    } else {
      for (const file of state.selectedFiles) {
        const item = document.createElement("div");
        item.className = "file-item";
        item.setAttribute("role", "button");
        item.tabIndex = 0;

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

        const openDiff = function () {
          vscode.postMessage({
            type: "openFileDiff",
            fromRev: state.selectedFromRev || rev.parents[0] || undefined,
            toRev: rev.revision,
            path: file.path,
            change: file.change,
            oldPath: file.old_path || undefined,
          });
        };
        item.addEventListener("click", openDiff);
        item.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            openDiff();
          }
        });
        elDetailFiles.appendChild(item);
      }
    }
  }

  function render() {
    if (state.repoName) {
      elRepoBanner.hidden = false;
      elRepoBanner.textContent = `Repository: ${state.repoName}`;
    } else {
      elRepoBanner.hidden = true;
    }

    elGraphRows.textContent = "";

    if (state.status !== "ready") {
      elEmptyState.hidden = false;
      elEmptyState.textContent = state.message || "Loading commit graph...";
      elFooterBar.hidden = true;
      elDetailPanel.hidden = true;
      return;
    }

    const filtered = state.rows.filter(matchesFilters);
    if (filtered.length === 0) {
      elEmptyState.hidden = false;
      elEmptyState.textContent =
        state.rows.length === 0
          ? "No revisions found in this repository."
          : "No revisions match the current filter.";
    } else {
      elEmptyState.hidden = true;
      for (const row of filtered) {
        const rev = row.revision;
        const rowEl = document.createElement("div");
        rowEl.className =
          "graph-row" +
          (state.selectedRevision === rev.revision ? " selected" : "");
        rowEl.setAttribute("role", "listitem");
        rowEl.tabIndex = 0;

        rowEl.appendChild(buildRowSvg(row, state.maxLanes));

        const idEl = document.createElement("span");
        idEl.className = "row-change-id";
        idEl.textContent = shortId(rev.change_id, 8);
        rowEl.appendChild(idEl);

        const badgesEl = document.createElement("span");
        badgesEl.className = "row-badges";
        if (rev.working_copy) badgesEl.appendChild(makeBadge("@", "badge-wc"));
        if (rev.has_conflict) badgesEl.appendChild(makeBadge("conflict", "badge-conflict"));
        for (const b of rev.branches || []) badgesEl.appendChild(makeBadge(b, "badge-branch"));
        for (const rm of rev.remotes || []) badgesEl.appendChild(makeBadge(rm, "badge-remote"));
        for (const t of rev.tags || []) badgesEl.appendChild(makeBadge(t, "badge-tag"));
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
        metaEl.textContent = rev.signer || "";
        rowEl.appendChild(metaEl);

        const selectRow = function () {
          state.selectedRevision = rev.revision;
          state.selectedFiles = null;
          state.selectedFromRev = null;
          render();
          vscode.postMessage({
            type: "inspectFiles",
            revision: rev.revision,
          });
        };
        rowEl.addEventListener("click", selectRow);
        rowEl.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            selectRow();
          }
        });
        elGraphRows.appendChild(rowEl);
      }
    }

    elFooterBar.hidden = !state.hasMore;
    renderDetailPanel();
  }

  elSearch.addEventListener("input", function () {
    state.searchText = elSearch.value.trim();
    render();
  });

  elRef.addEventListener("change", function () {
    state.selectedRef = elRef.value;
    render();
  });

  elConflicts.addEventListener("change", function () {
    state.conflictsOnly = elConflicts.checked;
    render();
  });

  elRefresh.addEventListener("click", function () {
    vscode.postMessage({ type: "refresh" });
  });

  elLoadMore.addEventListener("click", function () {
    vscode.postMessage({ type: "loadMore" });
  });

  elCloseDetail.addEventListener("click", function () {
    state.selectedRevision = null;
    state.selectedFiles = null;
    render();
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
      state.status = msg.status || "ready";
      state.message = msg.message || "";
      state.repoName = msg.repoName || "";
      state.rows = Array.isArray(msg.rows) ? msg.rows : [];
      state.maxLanes = typeof msg.maxLanes === "number" ? msg.maxLanes : 1;
      state.hasMore = Boolean(msg.hasMore);
      populateRefFilter();
      render();
    } else if (msg.type === "revisionFiles") {
      if (msg.revision === state.selectedRevision) {
        state.selectedFiles = Array.isArray(msg.files) ? msg.files : [];
        state.selectedFromRev = msg.fromRev || null;
        renderDetailPanel();
      }
    }
  });

  vscode.postMessage({ type: "ready" });
})();

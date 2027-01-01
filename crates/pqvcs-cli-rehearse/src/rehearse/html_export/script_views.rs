//! View renderers (Matrix, inline SVG Graph, and Waves) for the unified
//! offline HTML rehearsal viewer.

pub(super) const JS_VIEWS: &str = r##"
(function () {
  "use strict";
  const CTX = window.__ORD_CTX;
  if (!CTX) return;
  const {
    DATA, CANDIDATES, GRAPH_EDGES, state, waveByCand, splitsByCand,
    escHtml, shortId, getPair, candidateMatchesSearch, cellMatchesFilters,
    candidateMatchesClassFilter, getSortedCandidateIndices, renderAll, renderDetails, announce
  } = CTX;

  // =========================================================================
  // 1. MATRIX VIEW (Compact angled-header <= 32, Virtualized window > 32)
  // =========================================================================
  const VIRTUAL_THRESHOLD = 32;
  const V_CELL = 28;
  const V_ROW_HDR = 156;
  const V_COL_HDR = 28;
  let vScrollBound = false;
  let vCurrentOrder = [];

  function vMetrics(zoom) {
    const s = (zoom || 100) / 100;
    return {
      cell: Math.max(14, Math.round(V_CELL * s)),
      rowHdr: Math.max(78, Math.round(V_ROW_HDR * s)),
      colHdr: Math.max(14, Math.round(V_COL_HDR * s)),
      fontSize: Math.max(9, Math.min(18, Math.round(11 * s))),
      hdrFontSize: Math.max(9, Math.min(15, Math.round(10.5 * s)))
    };
  }

  function glyphInfo(pair, isSelf) {
    if (isSelf) return { ch: "-", cls: "g-self" };
    if (!pair) return { ch: "?", cls: "g-unattempted" };
    if (pair.class === "clean-disjoint") return { ch: "·", cls: "g-disjoint" };
    if (pair.class === "clean-overlap") return { ch: "~", cls: "g-overlap" };
    if (pair.class === "conflict") return { ch: "×", cls: "g-conflict" };
    return { ch: "!", cls: "g-error" };
  }

  function renderCompactMatrix(stage, order) {
    stage.classList.remove("virtual-mode");
    const selA = state.selection && state.selection.type === "pair" ? state.selection.a : state.selectedCandidate;
    const selB = state.selection && state.selection.type === "pair" ? state.selection.b : state.selectedCandidate;

    const card = document.createElement("div");
    card.className = "matrix-card";
    card.id = "matrix-card";
    card.style.transform = "scale(" + (state.zoom / 100) + ")";

    const wrap = document.createElement("div");
    wrap.className = "matrix-compact-wrap";

    const colHdrs = document.createElement("div");
    colHdrs.className = "matrix-col-headers";
    for (const cIdx of order) {
      const cand = CANDIDATES[cIdx];
      const hdr = document.createElement("div");
      hdr.className = "matrix-col-hdr";
      const lbl = document.createElement("button");
      lbl.type = "button";
      lbl.className = "angled-label" +
        (cIdx === selB ? " highlighted" : "") +
        (!candidateMatchesSearch(cIdx) ? " dimmed" : "");
      lbl.textContent = cand.label;
      lbl.title = cand.label;
      lbl.addEventListener("click", () => {
        state.selectedCandidate = cIdx;
        state.selection = { type: "candidate", idx: cIdx };
        renderAll();
      });
      hdr.appendChild(lbl);
      colHdrs.appendChild(hdr);
    }
    wrap.appendChild(colHdrs);

    const rowsEl = document.createElement("div");
    rowsEl.className = "matrix-rows";
    for (const rIdx of order) {
      const rowCand = CANDIDATES[rIdx];
      const rowEl = document.createElement("div");
      rowEl.className = "matrix-row";

      const rowLbl = document.createElement("button");
      rowLbl.type = "button";
      rowLbl.setAttribute("data-row-cand", String(rIdx));
      rowLbl.className = "matrix-row-label" +
        (rIdx === selA ? " highlighted" : "") +
        (!candidateMatchesSearch(rIdx) ? " dimmed" : "");
      rowLbl.textContent = rowCand.label;
      rowLbl.title = rowCand.label;
      rowLbl.addEventListener("click", () => {
        state.selectedCandidate = rIdx;
        state.selection = { type: "candidate", idx: rIdx };
        renderAll();
      });
      rowEl.appendChild(rowLbl);

      for (const cIdx of order) {
        const isSelf = rIdx === cIdx;
        const pair = getPair(rIdx, cIdx);
        const g = glyphInfo(pair, isSelf);
        const isSelected = state.selection && state.selection.type === "pair" && state.selection.a === rIdx && state.selection.b === cIdx;
        const isCrosshair = !isSelected && (rIdx === selA || cIdx === selB);
        const dimmed = !cellMatchesFilters(pair, rIdx, cIdx, isSelf);

        const cell = document.createElement("button");
        cell.type = "button";
        cell.disabled = isSelf;
        cell.className = "m-cell" +
          (isSelected ? " selected" : isCrosshair ? " crosshair" : "") +
          (dimmed ? " dimmed" : "");
        cell.title = isSelf ? rowCand.label : (rowCand.label + " × " + CANDIDATES[cIdx].label + " (" + (pair ? pair.class : "unattempted") + ")");
        cell.innerHTML = '<span class="' + g.cls + '">' + g.ch + '</span>';

        if (!isSelf) {
          cell.addEventListener("click", () => {
            state.selectedCandidate = rIdx;
            state.selection = { type: "pair", a: rIdx, b: cIdx };
            renderAll();
          });
        }
        rowEl.appendChild(cell);
      }
      rowsEl.appendChild(rowEl);
    }
    wrap.appendChild(rowsEl);
    card.appendChild(wrap);
    stage.innerHTML = "";
    stage.appendChild(card);
  }

  function paintVirtualWindow() {
    const shell = document.getElementById("vmatrix-shell");
    const layer = document.getElementById("vmatrix-layer");
    if (!shell || !layer) return;
    const order = vCurrentOrder;
    const n = order.length;
    const m = vMetrics(state.zoom);
    const selA = state.selection && state.selection.type === "pair" ? state.selection.a : state.selectedCandidate;
    const selB = state.selection && state.selection.type === "pair" ? state.selection.b : state.selectedCandidate;
    const scrollTop = shell.scrollTop;
    const scrollLeft = shell.scrollLeft;
    const viewW = shell.clientWidth || 860;
    const viewH = shell.clientHeight || 580;

    const rStart = Math.max(0, Math.floor((scrollTop - m.colHdr) / m.cell) - 1);
    const rEnd = Math.min(n, Math.ceil((scrollTop + viewH - m.colHdr) / m.cell) + 1);
    const cStart = Math.max(0, Math.floor((scrollLeft - m.rowHdr) / m.cell) - 1);
    const cEnd = Math.min(n, Math.ceil((scrollLeft + viewW - m.rowHdr) / m.cell) + 1);

    const frag = document.createDocumentFragment();

    // Sticky top-left corner cell
    const corner = document.createElement("div");
    corner.className = "vmatrix-corner";
    corner.style.left = scrollLeft + "px";
    corner.style.top = scrollTop + "px";
    corner.style.width = m.rowHdr + "px";
    corner.style.height = m.colHdr + "px";
    frag.appendChild(corner);

    // Sticky column headers for visible columns
    for (let ci = cStart; ci < cEnd; ci++) {
      const cIdx = order[ci];
      const colEl = document.createElement("button");
      colEl.type = "button";
      colEl.className = "vmatrix-hdr-col" +
        (cIdx === selB ? " highlighted" : "") +
        (!candidateMatchesSearch(cIdx) ? " dimmed" : "");
      colEl.style.left = (m.rowHdr + ci * m.cell) + "px";
      colEl.style.top = scrollTop + "px";
      colEl.style.width = m.cell + "px";
      colEl.style.height = m.colHdr + "px";
      colEl.style.fontSize = m.hdrFontSize + "px";
      colEl.textContent = String(cIdx + 1);
      colEl.title = (cIdx + 1) + ": " + CANDIDATES[cIdx].label;
      colEl.addEventListener("click", () => {
        state.selectedCandidate = cIdx;
        state.selection = { type: "candidate", idx: cIdx };
        renderDetails();
        paintVirtualWindow();
      });
      frag.appendChild(colEl);
    }

    // Sticky row headers + visible cells
    for (let ri = rStart; ri < rEnd; ri++) {
      const rIdx = order[ri];
      const top = m.colHdr + ri * m.cell;
      const rowEl = document.createElement("button");
      rowEl.type = "button";
      rowEl.className = "vmatrix-hdr-row" +
        (rIdx === selA ? " highlighted" : "") +
        (!candidateMatchesSearch(rIdx) ? " dimmed" : "");
      rowEl.style.left = scrollLeft + "px";
      rowEl.style.top = top + "px";
      rowEl.style.width = m.rowHdr + "px";
      rowEl.style.height = m.cell + "px";
      rowEl.style.fontSize = m.hdrFontSize + "px";
      rowEl.textContent = (rIdx + 1) + " " + CANDIDATES[rIdx].label;
      rowEl.title = CANDIDATES[rIdx].label;
      rowEl.addEventListener("click", () => {
        state.selectedCandidate = rIdx;
        state.selection = { type: "candidate", idx: rIdx };
        renderDetails();
        paintVirtualWindow();
      });
      frag.appendChild(rowEl);

      for (let ci = cStart; ci < cEnd; ci++) {
        const cIdx = order[ci];
        const isSelf = rIdx === cIdx;
        const pair = getPair(rIdx, cIdx);
        const g = glyphInfo(pair, isSelf);
        const isSelected = state.selection && state.selection.type === "pair" && state.selection.a === rIdx && state.selection.b === cIdx;
        const isCrosshair = !isSelected && (rIdx === selA || cIdx === selB);
        const dimmed = !cellMatchesFilters(pair, rIdx, cIdx, isSelf);

        const cell = document.createElement("button");
        cell.type = "button";
        cell.disabled = isSelf;
        cell.className = "vmatrix-cell" +
          (isSelected ? " selected" : isCrosshair ? " crosshair" : "") +
          (dimmed ? " dimmed" : "");
        cell.style.left = (m.rowHdr + ci * m.cell) + "px";
        cell.style.top = top + "px";
        cell.style.width = m.cell + "px";
        cell.style.height = m.cell + "px";
        cell.style.fontSize = m.fontSize + "px";
        cell.innerHTML = '<span class="' + g.cls + '">' + g.ch + '</span>';
        if (!isSelf) {
          cell.addEventListener("click", () => {
            state.selectedCandidate = rIdx;
            state.selection = { type: "pair", a: rIdx, b: cIdx };
            renderDetails();
            paintVirtualWindow();
          });
        }
        frag.appendChild(cell);
      }
    }

    layer.innerHTML = "";
    layer.appendChild(frag);
  }

  function renderVirtualMatrix(stage, order) {
    stage.classList.add("virtual-mode");
    vCurrentOrder = order;
    const n = order.length;
    const m = vMetrics(state.zoom);
    const totalW = m.rowHdr + n * m.cell;
    const totalH = m.colHdr + n * m.cell;

    let shell = document.getElementById("vmatrix-shell");
    if (!shell) {
      stage.innerHTML = "";
      shell = document.createElement("div");
      shell.id = "vmatrix-shell";
      shell.className = "vmatrix-shell";
      const spacer = document.createElement("div");
      spacer.id = "vmatrix-spacer";
      spacer.className = "vmatrix-spacer";
      const layer = document.createElement("div");
      layer.id = "vmatrix-layer";
      layer.className = "vmatrix-layer";
      spacer.appendChild(layer);
      shell.appendChild(spacer);
      stage.appendChild(shell);
      vScrollBound = false;
    }

    const spacer = document.getElementById("vmatrix-spacer");
    spacer.style.width = totalW + "px";
    spacer.style.height = totalH + "px";

    if (!vScrollBound) {
      let raf = 0;
      shell.addEventListener("scroll", () => {
        if (raf) return;
        raf = requestAnimationFrame(() => {
          raf = 0;
          paintVirtualWindow();
        });
      });
      vScrollBound = true;
    }
    paintVirtualWindow();
  }

  window.__ordZoomVirtualMatrix = function (prevZoom, nextZoom) {
    const shell = document.getElementById("vmatrix-shell");
    const spacer = document.getElementById("vmatrix-spacer");
    if (!shell || !spacer || vCurrentOrder.length === 0) return;
    const prev = vMetrics(prevZoom);
    const next = vMetrics(nextZoom);
    const n = vCurrentOrder.length;
    const viewW = shell.clientWidth || 860;
    const viewH = shell.clientHeight || 580;

    const anchorCol = (shell.scrollLeft + Math.max(0, viewW - prev.rowHdr) / 2) / prev.cell;
    const anchorRow = (shell.scrollTop + Math.max(0, viewH - prev.colHdr) / 2) / prev.cell;
    const hadScrollX = shell.scrollLeft > 0;
    const hadScrollY = shell.scrollTop > 0;

    spacer.style.width = (next.rowHdr + n * next.cell) + "px";
    spacer.style.height = (next.colHdr + n * next.cell) + "px";

    if (hadScrollX) {
      shell.scrollLeft = Math.max(0, Math.round(anchorCol * next.cell - Math.max(0, viewW - next.rowHdr) / 2));
    }
    if (hadScrollY) {
      shell.scrollTop = Math.max(0, Math.round(anchorRow * next.cell - Math.max(0, viewH - next.colHdr) / 2));
    }

    const infoEl = document.getElementById("matrix-window-info");
    if (infoEl) infoEl.textContent = "Windowed grid (" + n + " × " + n + ") · " + state.zoom + "%";
    paintVirtualWindow();
  };

  window.__ordRenderMatrix = function () {
    const stage = document.getElementById("matrix-stage");
    if (!stage) return;
    if (CANDIDATES.length === 0) {
      stage.innerHTML = '<div class="empty-state"><h2>No candidates rehearsed</h2><p>Run <code>ord rehearse pairs</code> or <code>ord rehearse plan</code> with at least one candidate to populate the matrix.</p></div>';
      return;
    }
    const order = getSortedCandidateIndices();
    const infoEl = document.getElementById("matrix-window-info");
    if (order.length > VIRTUAL_THRESHOLD) {
      if (infoEl) infoEl.textContent = "Windowed grid (" + order.length + " × " + order.length + ") · " + state.zoom + "%";
      renderVirtualMatrix(stage, order);
    } else {
      if (infoEl) infoEl.textContent = order.length + " × " + order.length + " symmetric matrix";
      renderCompactMatrix(stage, order);
    }
  };

  // =========================================================================
  // 2. GRAPH VIEW (Interactive Inline SVG with Pan, Zoom, Neighborhood)
  // =========================================================================
  let graphBounds = { minX: 0, minY: 0, width: 800, height: 600 };
  let graphPositions = [];
  let graphEventsBound = false;
  let graphFitted = false;

  function graphEdgeMatchesLegend(edge) {
    const f = state.graphLegendFilter;
    if (!f) return true;
    if (f === "pair-conflict") return edge.kind === "pair-conflict" || edge.kind === "error";
    if (f === "group-conflict") return edge.kind === "group-conflict";
    if (f === "order-overlap") return edge.kind === "order-dependent-conflict" || edge.kind === "clean-overlap";
    if (f === "order-effect") return edge.kind === "order-effect";
    return true;
  }

  function applyGraphTransform() {
    const g = document.getElementById("graph-world");
    if (!g) return;
    g.setAttribute("transform", "translate(" + state.graphPanX + "," + state.graphPanY + ") scale(" + state.graphScale + ")");
  }
  window.__ordApplyGraphTransform = applyGraphTransform;

  function fitGraph() {
    const vp = document.getElementById("graph-viewport");
    if (!vp) return;
    const vw = vp.clientWidth || 880;
    const vh = vp.clientHeight || 600;
    const pad = 48;
    const sx = (vw - pad * 2) / Math.max(1, graphBounds.width);
    const sy = (vh - pad * 2) / Math.max(1, graphBounds.height);
    const scale = Math.max(0.2, Math.min(1.4, Math.min(sx, sy)));
    state.graphScale = scale;
    state.zoom = Math.round(scale * 100);
    state.graphPanX = (vw - graphBounds.width * scale) / 2 - graphBounds.minX * scale;
    state.graphPanY = (vh - graphBounds.height * scale) / 2 - graphBounds.minY * scale;
    const lbl = document.getElementById("zoom-label");
    if (lbl) lbl.textContent = state.zoom + "%";
    applyGraphTransform();
  }
  window.__ordFitGraph = fitGraph;

  function computeGraphPositions() {
    const n = CANDIDATES.length;
    const positions = new Array(n);
    if (n <= 24) {
      const radius = Math.max(150, n * 24);
      const cx = radius + 120;
      const cy = radius + 80;
      for (let i = 0; i < n; i++) {
        const angle = (2 * Math.PI * i) / Math.max(1, n) - Math.PI / 2;
        positions[i] = { x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) };
      }
      graphBounds = { minX: 0, minY: 0, width: cx * 2, height: cy * 2 };
    } else {
      const cols = Math.ceil(Math.sqrt(n));
      const cellX = 160;
      const cellY = 78;
      for (let i = 0; i < n; i++) {
        const col = i % cols;
        const row = Math.floor(i / cols);
        positions[i] = { x: 100 + col * cellX, y: 70 + row * cellY };
      }
      const rows = Math.ceil(n / cols);
      graphBounds = { minX: 0, minY: 0, width: 200 + cols * cellX, height: 140 + rows * cellY };
    }
    return positions;
  }

  window.__ordRenderGraph = function () {
    const vp = document.getElementById("graph-viewport");
    if (!vp) return;
    if (CANDIDATES.length === 0) {
      vp.innerHTML = '<div class="empty-state"><h2>No graph nodes</h2><p>No candidates are present in this rehearsal.</p></div>';
      return;
    }

    const pos = computeGraphPositions();
    graphPositions = pos;
    const selNode = (state.selection && state.selection.type === "candidate") ? state.selection.idx : null;
    const selEdge = (state.selection && state.selection.type === "edge") ? state.selection.edgeIdx : null;
    const neighbors = new Set();
    if (selNode != null) {
      neighbors.add(selNode);
      for (const e of GRAPH_EDGES) {
        if (e.a === selNode) neighbors.add(e.b);
        if (e.b === selNode) neighbors.add(e.a);
      }
    } else if (selEdge != null && GRAPH_EDGES[selEdge]) {
      neighbors.add(GRAPH_EDGES[selEdge].a);
      neighbors.add(GRAPH_EDGES[selEdge].b);
    }

    const legendMatchedNodes = new Set();
    const parts = ['<svg id="rehearsal-svg" role="group" aria-label="Conflict graph"><g id="graph-world">'];
    // Edges first
    GRAPH_EDGES.forEach((e, eIdx) => {
      const pa = pos[e.a];
      const pb = pos[e.b];
      if (!pa || !pb) return;
      const isConflictEdge = e.kind !== "clean-overlap";
      let matchesFilter = graphEdgeMatchesLegend(e);
      if (state.conflictOnly && !state.overlapOnly && !isConflictEdge) matchesFilter = false;
      if (state.overlapOnly && !state.conflictOnly && isConflictEdge) matchesFilter = false;
      const matchesSearch = !state.search || candidateMatchesSearch(e.a) || candidateMatchesSearch(e.b);
      if (matchesFilter && matchesSearch) {
        legendMatchedNodes.add(e.a);
        legendMatchedNodes.add(e.b);
      }
      const inNeighborhood = neighbors.size === 0 || (selEdge != null ? eIdx === selEdge : (e.a === selNode || e.b === selNode));
      const dimmed = !matchesFilter || !matchesSearch || !inNeighborhood;
      const cls = "g-edge kind-" + escHtml(e.kind) + (eIdx === selEdge ? " selected" : "") + (dimmed ? " dimmed" : "");
      const edgeLabel = CANDIDATES[e.a].label + " — " + CANDIDATES[e.b].label + " (" + e.kind + ")";
      parts.push('<line class="' + cls + '" data-edge="' + eIdx + '" tabindex="0" role="button" aria-label="' + escHtml(edgeLabel) + '" x1="' + pa.x.toFixed(1) + '" y1="' + pa.y.toFixed(1) + '" x2="' + pb.x.toFixed(1) + '" y2="' + pb.y.toFixed(1) + '"><title>' + escHtml(edgeLabel) + '</title></line>');
    });

    // Nodes
    const nodeR = CANDIDATES.length > 40 ? 11 : 18;
    CANDIDATES.forEach((c, idx) => {
      const p = pos[idx];
      const matchesLegend = !state.graphLegendFilter || legendMatchedNodes.has(idx);
      const matches = candidateMatchesSearch(idx) && candidateMatchesClassFilter(idx) && matchesLegend;
      const inNeighborhood = neighbors.size === 0 || neighbors.has(idx);
      const isSelected = idx === selNode;
      const dimmed = !matches || !inNeighborhood;
      const cls = "g-node state-" + escHtml(c.state) +
        (isSelected ? " selected" : (neighbors.has(idx) && neighbors.size > 0 ? " neighbor" : "")) +
        (dimmed ? " dimmed" : "");
      const waveInfo = waveByCand.get(idx);
      const badgeText = waveInfo ? ("W" + waveInfo.wave) : (idx + 1);
      parts.push('<g class="' + cls + '" data-node="' + idx + '" tabindex="0" role="button" aria-label="' + escHtml(c.label + " (" + c.state + ")") + '">');
      parts.push('<circle class="g-node-circle" cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="' + nodeR + '"/>');
      parts.push('<text class="g-node-badge" x="' + p.x.toFixed(1) + '" y="' + (p.y + 3.5).toFixed(1) + '" text-anchor="middle">' + escHtml(badgeText) + '</text>');
      parts.push('<text class="g-node-label" x="' + p.x.toFixed(1) + '" y="' + (p.y + nodeR + 14).toFixed(1) + '" text-anchor="middle">' + escHtml(c.label.length > 26 ? c.label.slice(0, 25) + "…" : c.label) + '</text>');
      parts.push('</g>');
    });

    parts.push('</g></svg>');
    vp.innerHTML = parts.join("");

    function activateNode(el) {
      const idx = Number(el.getAttribute("data-node"));
      state.selectedCandidate = idx;
      state.selection = { type: "candidate", idx: idx };
      renderAll();
    }
    function activateEdge(el) {
      const eIdx = Number(el.getAttribute("data-edge"));
      const edge = GRAPH_EDGES[eIdx];
      if (edge) state.selectedCandidate = edge.a;
      state.selection = { type: "edge", edgeIdx: eIdx };
      renderAll();
    }

    vp.querySelectorAll(".g-node").forEach(el => {
      el.addEventListener("click", ev => {
        ev.stopPropagation();
        activateNode(el);
      });
      el.addEventListener("keydown", ev => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          ev.stopPropagation();
          activateNode(el);
        }
      });
    });
    vp.querySelectorAll(".g-edge").forEach(el => {
      el.addEventListener("click", ev => {
        ev.stopPropagation();
        activateEdge(el);
      });
      el.addEventListener("keydown", ev => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          ev.stopPropagation();
          activateEdge(el);
        }
      });
    });

    if (!graphEventsBound) {
      let dragging = false;
      let startX = 0;
      let startY = 0;
      vp.addEventListener("mousedown", e => {
        if (e.target && e.target.closest && (e.target.closest(".g-node") || e.target.closest(".g-edge"))) return;
        dragging = true;
        startX = e.clientX - state.graphPanX;
        startY = e.clientY - state.graphPanY;
        vp.classList.add("dragging");
      });
      window.addEventListener("mousemove", e => {
        if (!dragging) return;
        state.graphPanX = e.clientX - startX;
        state.graphPanY = e.clientY - startY;
        applyGraphTransform();
      });
      window.addEventListener("mouseup", () => {
        if (!dragging) return;
        dragging = false;
        vp.classList.remove("dragging");
      });
      vp.addEventListener("wheel", e => {
        if (state.mode !== "graph") return;
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.12 : 0.89;
        state.graphScale = Math.max(0.2, Math.min(3.0, state.graphScale * factor));
        state.zoom = Math.round(state.graphScale * 100);
        const lbl = document.getElementById("zoom-label");
        if (lbl) lbl.textContent = state.zoom + "%";
        applyGraphTransform();
      }, { passive: false });
      graphEventsBound = true;
    }
    if (state.mode === "graph" && !graphFitted) {
      graphFitted = true;
      fitGraph();
    } else {
      applyGraphTransform();
    }
  };

  function buildStandaloneSvgCss(tok) {
    return [
      ".g-edge{fill:none}",
      ".g-edge.kind-pair-conflict{stroke:" + tok("--conflict") + ";stroke-width:2.2}",
      ".g-edge.kind-group-conflict{stroke:" + tok("--conflict") + ";stroke-width:2.2;stroke-dasharray:6 3}",
      ".g-edge.kind-order-dependent-conflict{stroke:" + tok("--overlap") + ";stroke-width:2.2;stroke-dasharray:5 3}",
      ".g-edge.kind-order-effect{stroke:" + tok("--order-effect") + ";stroke-width:2;stroke-dasharray:2 3}",
      ".g-edge.kind-clean-overlap{stroke:" + tok("--overlap") + ";stroke-width:1.5}",
      ".g-edge.kind-error{stroke:" + tok("--conflict") + ";stroke-width:2;stroke-dasharray:2 2}",
      ".g-edge.selected{stroke-width:3.6}",
      ".g-edge.dimmed{stroke:" + tok("--dimmed-stroke") + ";stroke-width:1.2}",
      ".g-node-circle{stroke-width:2;fill:" + tok("--surface") + ";stroke:" + tok("--accent") + "}",
      ".g-node.state-rehearsed .g-node-circle{stroke:" + tok("--ok") + "}",
      ".g-node.state-conflicts-with-base .g-node-circle{fill:" + tok("--conflict-soft") + ";stroke:" + tok("--conflict") + "}",
      ".g-node.state-unavailable .g-node-circle{fill:" + tok("--surface-subtle") + ";stroke:" + tok("--subtle-text") + ";stroke-dasharray:3 2}",
      ".g-node.selected .g-node-circle{stroke:" + tok("--accent") + ";stroke-width:3.2;fill:" + tok("--accent-bg") + "}",
      ".g-node.neighbor .g-node-circle{stroke-width:2.6}",
      ".g-node.dimmed .g-node-circle{fill:" + tok("--dimmed-bg") + ";stroke:" + tok("--dimmed-border") + "}",
      ".g-node.dimmed .g-node-label{fill:" + tok("--dimmed-text") + "}",
      ".g-node.dimmed .g-node-badge{fill:" + tok("--dimmed-muted") + "}",
      ".g-node-label{font-family:" + tok("--mono") + ";font-size:11px;fill:" + tok("--text") + "}",
      ".g-node-badge{font-family:" + tok("--mono") + ";font-size:9.5px;fill:" + tok("--muted") + "}"
    ].join("\n");
  }

  function exportStandaloneSvg() {
    if (CANDIDATES.length === 0) { announce("No conflict graph to export"); return; }
    if (state.mode !== "graph" || !document.getElementById("rehearsal-svg")) window.__ordRenderGraph();
    const svg = document.getElementById("rehearsal-svg");
    if (!svg) { announce("No conflict graph to export"); return; }
    const svgNs = svg.namespaceURI || ("http" + "://www.w3.org/2000/svg");
    const clone = svg.cloneNode(true);
    const minX = Math.floor(graphBounds.minX || 0);
    const minY = Math.floor(graphBounds.minY || 0);
    const w = Math.max(1, Math.ceil(graphBounds.width));
    const h = Math.max(1, Math.ceil(graphBounds.height));
    clone.setAttribute("xmlns", svgNs);
    clone.setAttribute("viewBox", minX + " " + minY + " " + w + " " + h);
    clone.setAttribute("width", String(w));
    clone.setAttribute("height", String(h));
    const clonedWorld = clone.querySelector("#graph-world");
    if (clonedWorld) clonedWorld.removeAttribute("transform");
    const cs = window.getComputedStyle(document.documentElement);
    const tok = n => (cs.getPropertyValue(n) || "").trim();
    const styleEl = document.createElementNS(svgNs, "style");
    styleEl.textContent = buildStandaloneSvgCss(tok);
    const bgRect = document.createElementNS(svgNs, "rect");
    bgRect.setAttribute("x", String(minX));
    bgRect.setAttribute("y", String(minY));
    bgRect.setAttribute("width", String(w));
    bgRect.setAttribute("height", String(h));
    bgRect.setAttribute("fill", tok("--bg") || "#f8f9ff");
    const first = clone.firstChild;
    clone.insertBefore(styleEl, first);
    clone.insertBefore(bgRect, first);
    const xml = new XMLSerializer().serializeToString(clone);
    const url = URL.createObjectURL(new Blob([xml], { type: "image/svg+xml;charset=utf-8" }));
    const filename = "ordinality-rehearsal-graph.svg";
    const a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(() => { URL.revokeObjectURL(url); }, 0);
    announce("Downloaded " + filename);
  }
  window.__ordExportStandaloneSvg = exportStandaloneSvg;
  window.__ordExportGraphSvg = exportStandaloneSvg;

  // =========================================================================
  // 3. WAVES VIEW (stage === "plan")
  // =========================================================================
  window.__ordRenderWaves = function () {
    const container = document.getElementById("waves-scroll");
    if (!container) return;
    const wp = DATA.waves;
    if (!wp) {
      container.innerHTML = '<div class="empty-state"><h2>Waves unavailable</h2><p>Run <code>ord rehearse plan --format html</code> to generate verified waves and group simulations.</p></div>';
      return;
    }

    const parts = [];
    // Summary bar: real-conflict vs file-overlap waves
    parts.push('<div class="waves-summary-bar"><div class="waves-metrics">');
    parts.push('<span class="metric-chip">Real-conflict waves: <strong>' + wp.real_conflict_waves + '</strong></span>');
    parts.push('<span class="metric-chip">File-overlap waves: <strong>' + wp.file_overlap_waves + '</strong></span>');
    parts.push('<span class="metric-chip">Splits: <strong>' + (wp.splits || []).length + '</strong></span>');
    parts.push('<span class="metric-chip">Excluded: <strong>' + (wp.excluded || []).length + '</strong></span>');
    parts.push('</div><p class="waves-note">' + escHtml(wp.rule) + ' &mdash; ' + escHtml(wp.note) + '</p></div>');

    const wFilter = state.wavesLegendFilter;
    // Wave lanes
    if (wp.waves && wp.waves.length > 0) {
      parts.push('<div class="waves-grid">');
      for (const w of wp.waves) {
        const badgeCls = w.verified ? "verified" : "overlap";
        const badgeTxt = w.verified ? ("verified · " + shortId(w.tree)) : "unverified";
        parts.push('<div class="wave-lane"><div class="wave-lane-hdr"><h3 class="wave-lane-title">Wave ' + w.wave + ' (' + (w.members || []).length + ')</h3><span class="badge ' + badgeCls + '">' + escHtml(badgeTxt) + '</span></div><div class="wave-members">');
        for (const m of w.members || []) {
          const cand = CANDIDATES[m.index];
          const isSel = state.selection && state.selection.type === "candidate" && state.selection.idx === m.index;
          let matchesWaveLegend = true;
          if (wFilter === "verified") matchesWaveLegend = !!w.verified;
          else if (wFilter === "split") matchesWaveLegend = splitsByCand.has(m.index);
          else if (wFilter === "excluded") matchesWaveLegend = false;
          const matches = candidateMatchesSearch(m.index) && candidateMatchesClassFilter(m.index) && matchesWaveLegend;
          parts.push('<button type="button" class="wave-member-btn' + (isSel ? ' selected' : '') + (!matches ? ' dimmed' : '') + '" data-cand="' + m.index + '">');
          parts.push('<span class="wave-member-name">' + escHtml(cand ? cand.label : ("#" + m.index)) + '</span>');
          parts.push('<span class="wave-member-exp">' + escHtml(m.explanation) + '</span>');
          parts.push('</button>');
        }
        parts.push('</div></div>');
      }
      parts.push('</div>');
    } else {
      parts.push('<div class="section-card"><h3>Repair Waves</h3><p class="waves-note">No candidates were placed into repair waves.</p></div>');
    }

    // Wave Splits
    if (wp.splits && wp.splits.length > 0) {
      parts.push('<div class="section-card"><h3>Wave Splits (' + wp.splits.length + ')</h3><div class="callout-list">');
      for (const sp of wp.splits) {
        const cand = CANDIDATES[sp.moved_candidate];
        const paths = (sp.conflicts || []).map(c => c.path + " (" + c.kind + ")").join(", ");
        const splitDimmed = (wFilter && wFilter !== "split") || !candidateMatchesSearch(sp.moved_candidate);
        parts.push('<button type="button" class="split-callout' + (splitDimmed ? ' dimmed' : '') + '" data-cand="' + sp.moved_candidate + '">');
        parts.push('<strong>Wave ' + sp.original_wave + ' &rarr; Wave ' + sp.into_wave + ': ' + escHtml(cand ? cand.label : ("#" + sp.moved_candidate)) + '</strong>');
        parts.push('<span>' + escHtml(sp.reason) + (paths ? ' · ' + escHtml(paths) : '') + '</span>');
        parts.push('</button>');
      }
      parts.push('</div></div>');
    }

    // Excluded Candidates
    if (wp.excluded && wp.excluded.length > 0) {
      parts.push('<div class="section-card"><h3>Excluded Candidates (' + wp.excluded.length + ')</h3><div class="callout-list">');
      for (const ex of wp.excluded) {
        const cand = CANDIDATES[ex.index];
        const exDimmed = (wFilter && wFilter !== "excluded") || !candidateMatchesSearch(ex.index);
        parts.push('<button type="button" class="excluded-item' + (exDimmed ? ' dimmed' : '') + '" data-cand="' + ex.index + '">');
        parts.push('<span><strong>' + escHtml(cand ? cand.label : ("#" + ex.index)) + '</strong>' + (ex.reason ? ' &mdash; ' + escHtml(ex.reason) : '') + '</span>');
        parts.push('<span class="badge ' + escHtml(ex.state) + '">' + escHtml(ex.state) + '</span>');
        parts.push('</button>');
      }
      parts.push('</div></div>');
    }

    // Group Order Simulations (non-clean groups highlighted)
    if (DATA.groups && Array.isArray(DATA.groups.simulated) && DATA.groups.simulated.length > 0) {
      const nonClean = [];
      DATA.groups.simulated.forEach((g, idx) => {
        if (g.class !== "clean") nonClean.push({ g, idx });
      });
      parts.push('<div class="section-card"><h3>Group Order Simulations (' + nonClean.length + ' non-clean / ' + DATA.groups.simulated.length + ' total)</h3><div class="callout-list">');
      if (nonClean.length === 0) {
        parts.push('<p class="waves-note">All ' + DATA.groups.simulated.length + ' simulated groups merged cleanly across every tested order.</p>');
      } else {
        for (const item of nonClean) {
          const g = item.g;
          const isSel = state.selection && state.selection.type === "group" && state.selection.groupIdx === item.idx;
          const matches = !state.search || g.key.toLowerCase().includes(state.search) || (g.members || []).some(candidateMatchesSearch);
          parts.push('<button type="button" class="group-card' + (isSel ? ' selected' : '') + (!matches ? ' dimmed' : '') + '" data-group="' + item.idx + '">');
          parts.push('<div class="detail-sec-hdr"><span class="wave-member-name">' + escHtml(g.key) + '</span><span class="badge ' + escHtml(g.class) + '">' + escHtml(g.class) + '</span></div>');
          for (const o of g.orders || []) {
            parts.push('<div class="order-row"><span>' + escHtml((o.order_keys || []).join(" -> ")) + '</span><span>' + escHtml(o.outcome) + (o.tree ? ' · ' + escHtml(shortId(o.tree)) : '') + '</span></div>');
          }
          parts.push('</button>');
        }
      }
      parts.push('</div></div>');
    }

    container.innerHTML = parts.join("");

    container.querySelectorAll("[data-cand]").forEach(btn => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.getAttribute("data-cand"));
        state.selectedCandidate = idx;
        state.selection = { type: "candidate", idx: idx };
        renderAll();
      });
    });
    container.querySelectorAll("[data-group]").forEach(btn => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.getAttribute("data-group"));
        const g = DATA.groups && DATA.groups.simulated ? DATA.groups.simulated[idx] : null;
        if (g && g.members && g.members.length > 0) state.selectedCandidate = g.members[0];
        state.selection = { type: "group", groupIdx: idx };
        renderAll();
      });
    });
  };

  window.__ordFocusCandidate = function (idx) {
    if (state.mode === "matrix") {
      const shell = document.getElementById("vmatrix-shell");
      if (shell && vCurrentOrder.length > 0) {
        const pos = vCurrentOrder.indexOf(idx);
        if (pos >= 0) {
          const m = vMetrics(state.zoom);
          const targetTop = Math.max(0, m.colHdr + pos * m.cell - Math.max(0, (shell.clientHeight || 580) - m.colHdr) / 2);
          shell.scrollTop = targetTop;
          paintVirtualWindow();
        }
      } else {
        const rowBtn = document.querySelector('.matrix-row-label[data-row-cand="' + idx + '"]');
        if (rowBtn && rowBtn.scrollIntoView) rowBtn.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
    } else if (state.mode === "graph") {
      const vp = document.getElementById("graph-viewport");
      const p = graphPositions[idx];
      if (vp && p) {
        const vw = vp.clientWidth || 880;
        const vh = vp.clientHeight || 600;
        state.graphPanX = vw / 2 - p.x * state.graphScale;
        state.graphPanY = vh / 2 - p.y * state.graphScale;
        applyGraphTransform();
      }
    } else if (state.mode === "waves") {
      const el = document.querySelector('#waves-scroll [data-cand="' + idx + '"]');
      if (el && el.scrollIntoView) el.scrollIntoView({ block: "nearest" });
    }
  };

  if (window.__ORD_BOOT) window.__ORD_BOOT();
})();
"##;

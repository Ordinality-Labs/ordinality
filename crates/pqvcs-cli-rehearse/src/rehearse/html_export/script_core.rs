//! Core vanilla JavaScript controller for the unified offline HTML rehearsal viewer.
//!
//! Handles payload indexing, filtering, search, mode switching, theme cycling,
//! keyboard navigation, zoom/fit state, and the persistent 340px detail sidebar.

pub(super) const JS_CORE: &str = r#"
(function () {
  "use strict";

  const rawEl = document.getElementById("ord-rehearsal-data");
  if (!rawEl) return;
  const DATA = JSON.parse(rawEl.textContent || "{}");
  const CANDIDATES = Array.isArray(DATA.candidates) ? DATA.candidates : [];
  const PAIRS = Array.isArray(DATA.pairs) ? DATA.pairs : [];
  const IS_PLAN = DATA.stage === "plan";

  function escHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function shortId(id) {
    if (!id) return "none";
    const s = String(id);
    const colon = s.indexOf(":");
    const start = colon >= 0 ? colon + 1 : 0;
    return s.length > start + 10 ? s.slice(0, start + 10) : s;
  }

  function shellArg(value) {
    const s = String(value == null ? "" : value);
    if (/^[A-Za-z0-9._:/@-]+$/.test(s)) return s;
    return "'" + s.replace(/'/g, "'\\''") + "'";
  }

  // O(1) Pair lookup indexed by min:max
  const pairMap = new Map();
  const conflictCountByCand = new Int32Array(CANDIDATES.length);
  const overlapCountByCand = new Int32Array(CANDIDATES.length);
  const pathsByCand = Array.from({ length: CANDIDATES.length }, () => new Set());

  for (let i = 0; i < CANDIDATES.length; i++) {
    const c = CANDIDATES[i];
    if (Array.isArray(c.conflicts)) {
      for (const cf of c.conflicts) pathsByCand[i].add(cf.path.toLowerCase());
    }
  }
  for (let i = 0; i < PAIRS.length; i++) {
    const p = PAIRS[i];
    const lo = Math.min(p.a, p.b);
    const hi = Math.max(p.a, p.b);
    pairMap.set(lo + ":" + hi, p);
    if (p.class === "conflict" || p.class === "error") {
      conflictCountByCand[lo]++;
      conflictCountByCand[hi]++;
    } else if (p.class === "clean-overlap") {
      overlapCountByCand[lo]++;
      overlapCountByCand[hi]++;
    }
    if (Array.isArray(p.shared_paths)) {
      for (const sp of p.shared_paths) {
        const lower = sp.toLowerCase();
        pathsByCand[lo].add(lower);
        pathsByCand[hi].add(lower);
      }
    }
    if (Array.isArray(p.conflicts)) {
      for (const cf of p.conflicts) {
        const lower = cf.path.toLowerCase();
        pathsByCand[lo].add(lower);
        pathsByCand[hi].add(lower);
      }
    }
  }

  function getPair(a, b) {
    if (a === b) return null;
    const lo = Math.min(a, b);
    const hi = Math.max(a, b);
    return pairMap.get(lo + ":" + hi) || null;
  }

  // Wave lookup per candidate
  const waveByCand = new Map();
  const splitsByCand = new Map();
  if (DATA.waves && Array.isArray(DATA.waves.waves)) {
    for (const w of DATA.waves.waves) {
      for (const m of w.members || []) {
        waveByCand.set(m.index, { wave: w.wave, verified: w.verified, explanation: m.explanation, tree: w.tree });
      }
    }
    for (const sp of DATA.waves.splits || []) {
      const list = splitsByCand.get(sp.moved_candidate) || [];
      list.push(sp);
      splitsByCand.set(sp.moved_candidate, list);
    }
  }

  // Group lookup per candidate
  const groupsByCand = new Map();
  if (DATA.groups && Array.isArray(DATA.groups.simulated)) {
    DATA.groups.simulated.forEach((g, idx) => {
      for (const m of g.members || []) {
        const list = groupsByCand.get(m) || [];
        list.push({ groupIdx: idx, group: g });
        groupsByCand.set(m, list);
        if (Array.isArray(g.conflicts) && pathsByCand[m]) {
          for (const cf of g.conflicts) pathsByCand[m].add(cf.path.toLowerCase());
        }
      }
    });
  }

  // Build unified graph edges: from DATA.graph.edges if present, else non-disjoint PAIRS
  const GRAPH_EDGES = [];
  if (DATA.graph && Array.isArray(DATA.graph.edges)) {
    for (const e of DATA.graph.edges) {
      const primaryKind = (e.evidence && e.evidence.length > 0) ? e.evidence[0].kind : "pair-conflict";
      GRAPH_EDGES.push({ a: e.a, b: e.b, kind: primaryKind, evidence: e.evidence || [], pair: getPair(e.a, e.b) });
    }
  } else {
    for (const p of PAIRS) {
      if (p.class === "clean-disjoint") continue;
      const kind = p.class === "conflict" ? "pair-conflict" : p.class;
      GRAPH_EDGES.push({
        a: p.a,
        b: p.b,
        kind: kind,
        evidence: [{
          kind: kind,
          paths: p.conflicts && p.conflicts.length > 0 ? p.conflicts.map(c => c.path) : (p.shared_paths || []),
          group: null,
          orders: []
        }],
        pair: p
      });
    }
  }

  const state = {
    mode: (IS_PLAN && DATA.waves) ? "waves" : "matrix",
    sortBy: "index",
    conflictOnly: false,
    overlapOnly: false,
    matrixLegendFilter: null,
    graphLegendFilter: null,
    wavesLegendFilter: null,
    search: "",
    zoom: 100,
    graphPanX: 0,
    graphPanY: 0,
    graphScale: 1,
    theme: "auto",
    deferred: new Set(),
    selectedCandidate: CANDIDATES.length > 0 ? 0 : null,
    selection: null
  };

  let activeConflictPairs = 0;
  let activeOverlapPairs = 0;
  let activeHotspots = [];

  function isDeferred(idx) {
    return Boolean(state.deferred && state.deferred.has(idx));
  }

  function addHotspotPath(map, path) {
    if (!path) return;
    map.set(path, (map.get(path) || 0) + 1);
  }

  function recomputeActiveMetrics() {
    conflictCountByCand.fill(0);
    overlapCountByCand.fill(0);
    activeConflictPairs = 0;
    activeOverlapPairs = 0;
    const hotspotMap = new Map();
    for (let i = 0; i < CANDIDATES.length; i++) {
      if (isDeferred(i)) continue;
      const c = CANDIDATES[i];
      if (Array.isArray(c.conflicts)) {
        for (const cf of c.conflicts) addHotspotPath(hotspotMap, cf.path);
      }
    }
    for (let i = 0; i < PAIRS.length; i++) {
      const p = PAIRS[i];
      if (isDeferred(p.a) || isDeferred(p.b)) continue;
      const lo = Math.min(p.a, p.b);
      const hi = Math.max(p.a, p.b);
      if (p.class === "conflict" || p.class === "error") {
        conflictCountByCand[lo]++;
        conflictCountByCand[hi]++;
        activeConflictPairs++;
      } else if (p.class === "clean-overlap") {
        overlapCountByCand[lo]++;
        overlapCountByCand[hi]++;
        activeOverlapPairs++;
      }
      if (Array.isArray(p.conflicts)) {
        for (const cf of p.conflicts) addHotspotPath(hotspotMap, cf.path);
      }
    }
    if (DATA.groups && Array.isArray(DATA.groups.simulated)) {
      for (const g of DATA.groups.simulated) {
        if ((g.members || []).some(isDeferred)) continue;
        if (Array.isArray(g.conflicts)) {
          for (const cf of g.conflicts) addHotspotPath(hotspotMap, cf.path);
        }
      }
    }
    activeHotspots = Array.from(hotspotMap.entries())
      .map(([path, count]) => ({ path, count }))
      .sort((a, b) => (b.count - a.count) || (a.path < b.path ? -1 : (a.path > b.path ? 1 : 0)));
  }
  recomputeActiveMetrics();

  // Pick a helpful initial selection
  function computeDefaultSelection(mode) {
    if (CANDIDATES.length === 0) return { selection: null, selectedCandidate: null };
    if (mode === "matrix") {
      const firstConflict = PAIRS.find(p => p.class === "conflict" || p.class === "error");
      const firstOverlap = PAIRS.find(p => p.class === "clean-overlap");
      const pick = firstConflict || firstOverlap || PAIRS[0];
      if (pick) {
        return { selection: { type: "pair", a: pick.a, b: pick.b }, selectedCandidate: pick.a };
      }
      return { selection: { type: "candidate", idx: 0 }, selectedCandidate: 0 };
    }
    if (DATA.waves && DATA.waves.waves && DATA.waves.waves.length > 0 && DATA.waves.waves[0].members.length > 0) {
      const firstIdx = DATA.waves.waves[0].members[0].index;
      return { selection: { type: "candidate", idx: firstIdx }, selectedCandidate: firstIdx };
    }
    return { selection: { type: "candidate", idx: 0 }, selectedCandidate: 0 };
  }

  function initSelection() {
    const def = computeDefaultSelection(state.mode);
    state.selection = def.selection;
    state.selectedCandidate = def.selectedCandidate;
  }
  initSelection();

  function candidateMatchesSearch(idx) {
    const q = state.search;
    if (!q) return true;
    const c = CANDIDATES[idx];
    if (!c) return false;
    if (c.label.toLowerCase().includes(q) || c.name.toLowerCase().includes(q)) return true;
    if (c.head && c.head.toLowerCase().includes(q)) return true;
    if (c.state.toLowerCase().includes(q)) return true;
    for (const p of pathsByCand[idx]) {
      if (p.includes(q)) return true;
    }
    return false;
  }

  function pairMatchesFilters(pair, a, b) {
    const cls = pair ? pair.class : "unattempted";
    if (state.matrixLegendFilter && state.matrixLegendFilter !== "self") {
      if (cls !== state.matrixLegendFilter) return false;
    }
    if (state.conflictOnly && state.overlapOnly) {
      if (cls !== "conflict" && cls !== "error" && cls !== "clean-overlap") return false;
    } else if (state.conflictOnly) {
      if (cls !== "conflict" && cls !== "error") return false;
    } else if (state.overlapOnly) {
      if (cls !== "clean-overlap") return false;
    }
    if (!state.search) return true;
    if (candidateMatchesSearch(a) || candidateMatchesSearch(b)) return true;
    if (pair) {
      if ((pair.shared_paths || []).some(p => p.toLowerCase().includes(state.search))) return true;
      if ((pair.conflicts || []).some(c => c.path.toLowerCase().includes(state.search) || c.kind.toLowerCase().includes(state.search))) return true;
    }
    return false;
  }

  function cellMatchesFilters(pair, a, b, isSelf) {
    if (isSelf) {
      if (state.matrixLegendFilter) {
        return state.matrixLegendFilter === "self" && (!state.search || candidateMatchesSearch(a));
      }
      return true;
    }
    if (state.matrixLegendFilter === "self") return false;
    return pairMatchesFilters(pair, a, b);
  }

  function candidateMatchesClassFilter(idx) {
    if (!state.conflictOnly && !state.overlapOnly) return true;
    const c = CANDIDATES[idx];
    const hasConflict = conflictCountByCand[idx] > 0 || (c && c.state === "conflicts-with-base");
    const hasOverlap = overlapCountByCand[idx] > 0;
    if (state.conflictOnly && state.overlapOnly) return hasConflict || hasOverlap;
    if (state.conflictOnly) return hasConflict;
    return hasOverlap;
  }

  function getSortedCandidateIndices() {
    const indices = CANDIDATES.map((_, i) => i);
    if (state.sortBy === "name") {
      indices.sort((a, b) => CANDIDATES[a].label.localeCompare(CANDIDATES[b].label));
    } else if (state.sortBy === "conflicts") {
      indices.sort((a, b) => (conflictCountByCand[b] - conflictCountByCand[a]) || (overlapCountByCand[b] - overlapCountByCand[a]) || (a - b));
    } else if (state.sortBy === "wave") {
      indices.sort((a, b) => {
        const wa = waveByCand.has(a) ? waveByCand.get(a).wave : 999999;
        const wb = waveByCand.has(b) ? waveByCand.get(b).wave : 999999;
        return (wa - wb) || (a - b);
      });
    }
    return indices;
  }

  function updateMatchCount() {
    const el = document.getElementById("match-count");
    if (!el) return;
    let matched = 0;
    let activeTotal = 0;
    for (let i = 0; i < CANDIDATES.length; i++) {
      if (isDeferred(i)) continue;
      activeTotal++;
      if (candidateMatchesSearch(i) && candidateMatchesClassFilter(i)) matched++;
    }
    el.textContent = matched + "/" + activeTotal;
  }

  function announce(msg) {
    const el = document.getElementById("viewer-status");
    if (el) el.textContent = msg;
  }

  function selectCandidate(idx) {
    if (!Number.isInteger(idx) || idx < 0 || idx >= CANDIDATES.length) return;
    state.selectedCandidate = idx;
    state.selection = { type: "candidate", idx: idx };
    renderAll();
    if (window.__ordFocusCandidate) window.__ordFocusCandidate(idx);
    announce("Selected candidate " + CANDIDATES[idx].label);
  }

  function renderDetails() {
    if (window.__ordRenderDetails) window.__ordRenderDetails();
  }

  function legendButtonHtml(mode, key, innerHtml, label, activeKey) {
    const pressed = activeKey === key ? "true" : "false";
    return '<button type="button" class="legend-btn" data-legend-mode="' + mode +
      '" data-legend-key="' + key + '" aria-pressed="' + pressed +
      '" aria-label="Filter by ' + escHtml(label) + '">' + innerHtml + '</button>';
  }

  function updateLegend() {
    const legendEl = document.getElementById("legend-pill");
    const hintEl = document.getElementById("legend-hint");
    if (!legendEl || !hintEl) return;
    if (state.mode === "matrix") {
      const active = state.matrixLegendFilter;
      legendEl.innerHTML =
        legendButtonHtml("matrix", "clean-disjoint", '<strong class="g-disjoint">&middot;</strong> Clean-disjoint', "clean-disjoint pairs", active) +
        legendButtonHtml("matrix", "clean-overlap", '<strong class="g-overlap">~</strong> Clean-overlap', "clean-overlap pairs", active) +
        legendButtonHtml("matrix", "conflict", '<strong class="g-conflict">&times;</strong> Conflict', "conflicting pairs", active) +
        legendButtonHtml("matrix", "error", '<strong class="g-error">!</strong> Error', "error pairs", active) +
        legendButtonHtml("matrix", "self", '<strong class="g-self">-</strong> Self', "self diagonal cells", active);
      hintEl.textContent = "Click any cell to inspect pair";
    } else if (state.mode === "graph") {
      const active = state.graphLegendFilter;
      legendEl.innerHTML =
        legendButtonHtml("graph", "pair-conflict", '<strong class="g-conflict">&mdash;</strong> pair-conflict', "pair-conflict edges", active) +
        legendButtonHtml("graph", "group-conflict", '<strong class="g-conflict">- -</strong> group-conflict', "group-conflict edges", active) +
        legendButtonHtml("graph", "order-overlap", '<strong class="g-overlap">- -</strong> order-dep / overlap', "order-dependent or overlap edges", active) +
        legendButtonHtml("graph", "order-effect", '<strong style="color:var(--order-effect)">&middot;&middot;</strong> order-effect', "order-effect edges", active);
      hintEl.textContent = "Drag to pan · Scroll to zoom · Click node or edge";
    } else {
      const active = state.wavesLegendFilter;
      legendEl.innerHTML =
        legendButtonHtml("waves", "verified", '<span class="badge verified">verified</span> Aggregate merge clean', "verified wave members", active) +
        legendButtonHtml("waves", "split", '<span class="badge overlap">split</span> Reassigned wave', "split candidates", active) +
        legendButtonHtml("waves", "excluded", '<span class="badge conflict">excluded</span> Base conflict / unavailable', "excluded candidates", active);
      hintEl.textContent = "Click any wave member, split, or group";
    }
    legendEl.querySelectorAll(".legend-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        const mode = btn.getAttribute("data-legend-mode");
        const key = btn.getAttribute("data-legend-key");
        let nextVal = null;
        if (mode === "matrix") {
          state.matrixLegendFilter = (state.matrixLegendFilter === key) ? null : key;
          nextVal = state.matrixLegendFilter;
        } else if (mode === "graph") {
          state.graphLegendFilter = (state.graphLegendFilter === key) ? null : key;
          nextVal = state.graphLegendFilter;
        } else if (mode === "waves") {
          state.wavesLegendFilter = (state.wavesLegendFilter === key) ? null : key;
          nextVal = state.wavesLegendFilter;
        }
        updateLegend();
        renderAll();
        announce(nextVal ? ("Filtered " + mode + " by " + nextVal) : ("Cleared " + mode + " legend filter"));
      });
    });
  }

  function switchMode(newMode, silent) {
    if (newMode === "waves" && (!IS_PLAN || !DATA.waves)) return;
    state.mode = newMode;
    document.querySelectorAll(".mode-tab").forEach(btn => {
      btn.setAttribute("aria-selected", btn.dataset.mode === newMode ? "true" : "false");
    });
    document.querySelectorAll(".view-panel").forEach(panel => {
      panel.hidden = panel.dataset.view !== newMode;
    });
    // Preserve selected candidate across mode switches
    if (state.selectedCandidate != null) {
      if (newMode === "graph" || newMode === "waves") {
        if (!state.selection || state.selection.type === "pair") {
          state.selection = { type: "candidate", idx: state.selectedCandidate };
        }
      }
    }
    updateLegend();
    renderAll();
    if (!silent) announce("Switched to " + newMode + " mode");
  }

  function setZoom(next) {
    const prevZoom = state.zoom;
    state.zoom = Math.max(50, Math.min(200, Math.round(next)));
    const lbl = document.getElementById("zoom-label");
    if (lbl) lbl.textContent = state.zoom + "%";
    if (state.mode === "matrix") {
      const card = document.getElementById("matrix-card");
      if (card) {
        card.style.transform = "scale(" + (state.zoom / 100) + ")";
      } else if (window.__ordZoomVirtualMatrix) {
        window.__ordZoomVirtualMatrix(prevZoom, state.zoom);
      }
    } else if (state.mode === "graph") {
      state.graphScale = state.zoom / 100;
      if (window.__ordApplyGraphTransform) window.__ordApplyGraphTransform();
    }
  }

  function fitActiveView() {
    if (state.mode === "graph" && window.__ordFitGraph) {
      window.__ordFitGraph();
    } else {
      setZoom(100);
    }
  }

  let isHydratingHash = false;
  function hashCtx() {
    const groups = (DATA.groups && Array.isArray(DATA.groups.simulated)) ? DATA.groups.simulated : [];
    return {
      hasWaves: Boolean(IS_PLAN && DATA.waves), hasOverlapFilter: Boolean(document.getElementById("overlap-filter-btn")),
      candidates: CANDIDATES, graphEdges: GRAPH_EDGES, groups: groups
    };
  }
  function writeHashState() {
    if (isHydratingHash || !window.__ordRehearseHash) return;
    window.__ordRehearseHash.writeHashState(hashCtx(), state, computeDefaultSelection(state.mode).selection);
  }

  function renderAll() {
    recomputeActiveMetrics();
    if (window.__ordRenderTriage) window.__ordRenderTriage();
    updateMatchCount();
    if (state.mode === "matrix" && window.__ordRenderMatrix) window.__ordRenderMatrix();
    if (state.mode === "graph" && window.__ordRenderGraph) window.__ordRenderGraph();
    if (state.mode === "waves" && window.__ordRenderWaves) window.__ordRenderWaves();
    renderDetails();
    writeHashState();
  }

  // Expose shared runtime for view renderers
  window.__ORD_CTX = {
    DATA, CANDIDATES, PAIRS, GRAPH_EDGES, IS_PLAN,
    state, pairMap, conflictCountByCand, overlapCountByCand, waveByCand, splitsByCand, groupsByCand,
    escHtml, shortId, shellArg, getPair, isDeferred,
    getActiveMetrics: () => ({ conflictPairs: activeConflictPairs, overlapPairs: activeOverlapPairs, hotspots: activeHotspots }),
    candidateMatchesSearch, pairMatchesFilters, cellMatchesFilters,
    candidateMatchesClassFilter, getSortedCandidateIndices, renderAll, renderDetails, setZoom, switchMode, announce, selectCandidate
  };

  // Wire topbar controls
  document.querySelectorAll(".mode-tab").forEach(btn => {
    btn.addEventListener("click", () => switchMode(btn.dataset.mode));
  });

  const conflictBtn = document.getElementById("conflict-filter-btn");
  if (conflictBtn) {
    conflictBtn.addEventListener("click", () => {
      state.conflictOnly = !state.conflictOnly;
      conflictBtn.setAttribute("aria-pressed", state.conflictOnly ? "true" : "false");
      renderAll();
    });
  }

  const overlapBtn = document.getElementById("overlap-filter-btn");
  if (overlapBtn) {
    overlapBtn.addEventListener("click", () => {
      state.overlapOnly = !state.overlapOnly;
      overlapBtn.setAttribute("aria-pressed", state.overlapOnly ? "true" : "false");
      renderAll();
    });
  }

  const clearDeferredBtn = document.getElementById("clear-deferred-btn");
  if (clearDeferredBtn) {
    clearDeferredBtn.addEventListener("click", () => {
      if (window.__ordClearDeferred) window.__ordClearDeferred();
    });
  }

  const searchInput = document.getElementById("candidate-search");
  if (searchInput) {
    searchInput.addEventListener("input", e => {
      state.search = e.target.value.trim().toLowerCase();
      renderAll();
    });
  }

  const sortSelect = document.getElementById("matrix-sort");
  if (sortSelect) {
    sortSelect.addEventListener("change", e => {
      state.sortBy = e.target.value;
      renderAll();
    });
  }

  const zoomIn = document.getElementById("zoom-in");
  const zoomOut = document.getElementById("zoom-out");
  const zoomReset = document.getElementById("zoom-reset");
  const zoomFit = document.getElementById("zoom-fit");
  if (zoomIn) zoomIn.addEventListener("click", () => setZoom(state.zoom + 15));
  if (zoomOut) zoomOut.addEventListener("click", () => setZoom(state.zoom - 15));
  if (zoomReset) zoomReset.addEventListener("click", () => setZoom(100));
  if (zoomFit) zoomFit.addEventListener("click", () => fitActiveView());

  // Resizable sidebar splitter (pointer drag + keyboard arrows)
  const workspaceEl = document.querySelector(".workspace");
  const splitterEl = document.getElementById("sidebar-splitter");
  const SIDEBAR_MIN = 280;
  const SIDEBAR_MAX = 640;
  const CANVAS_MIN = 320;
  let sidebarWidth = 340;

  function maxSidebarWidth() {
    const total = (workspaceEl && workspaceEl.clientWidth) || window.innerWidth || 1280;
    return Math.min(SIDEBAR_MAX, Math.max(SIDEBAR_MIN, total - CANVAS_MIN - 8));
  }

  function setSidebarWidth(px) {
    const maxW = maxSidebarWidth();
    const w = Math.max(SIDEBAR_MIN, Math.min(maxW, Math.round(px)));
    sidebarWidth = w;
    if (workspaceEl) workspaceEl.style.setProperty("--sidebar-width", w + "px");
    if (splitterEl) {
      splitterEl.setAttribute("aria-valuenow", String(w));
      splitterEl.setAttribute("aria-valuemax", String(maxW));
    }
  }

  if (splitterEl && workspaceEl) {
    let splitting = false;
    setSidebarWidth(sidebarWidth);
    splitterEl.addEventListener("mousedown", e => {
      if (e.button !== 0) return;
      e.preventDefault();
      splitting = true;
      splitterEl.classList.add("dragging");
    });
    window.addEventListener("mousemove", e => {
      if (!splitting) return;
      const rect = workspaceEl.getBoundingClientRect();
      setSidebarWidth(rect.right - e.clientX);
    });
    window.addEventListener("mouseup", () => {
      if (!splitting) return;
      splitting = false;
      splitterEl.classList.remove("dragging");
    });
    splitterEl.addEventListener("keydown", e => {
      const step = e.shiftKey ? 48 : 24;
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        setSidebarWidth(sidebarWidth + step);
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        setSidebarWidth(sidebarWidth - step);
      } else if (e.key === "Home") {
        e.preventDefault();
        setSidebarWidth(SIDEBAR_MIN);
      } else if (e.key === "End") {
        e.preventDefault();
        setSidebarWidth(maxSidebarWidth());
      }
    });
    window.addEventListener("resize", () => setSidebarWidth(sidebarWidth));
  }

  const shortcutsToggle = document.getElementById("shortcuts-toggle");
  const SHORTCUTS_STORAGE_KEY = "ord-rehearse-shortcuts-enabled";
  let shortcutsEnabled = true;
  try {
    if (window.localStorage && window.localStorage.getItem(SHORTCUTS_STORAGE_KEY) === "false") {
      shortcutsEnabled = false;
    }
  } catch (_err) {}
  function applyShortcutsState() {
    if (!shortcutsToggle) return;
    shortcutsToggle.setAttribute("aria-pressed", shortcutsEnabled ? "true" : "false");
    shortcutsToggle.textContent = "Keys";
    shortcutsToggle.setAttribute(
      "aria-label",
      shortcutsEnabled ? "Keys: single-key shortcuts on" : "Keys: single-key shortcuts off"
    );
  }
  applyShortcutsState();
  if (shortcutsToggle) {
    shortcutsToggle.addEventListener("click", () => {
      shortcutsEnabled = !shortcutsEnabled;
      applyShortcutsState();
      try {
        if (window.localStorage) {
          window.localStorage.setItem(SHORTCUTS_STORAGE_KEY, shortcutsEnabled ? "true" : "false");
        }
      } catch (_err) {}
      announce(shortcutsEnabled ? "Single-key shortcuts enabled" : "Single-key shortcuts disabled");
    });
  }

  const exportSvgBtn = document.getElementById("export-svg");
  if (exportSvgBtn) {
    if (CANDIDATES.length === 0) exportSvgBtn.disabled = true;
    exportSvgBtn.addEventListener("click", () => {
      if (window.__ordExportStandaloneSvg) window.__ordExportStandaloneSvg();
    });
  }

  const detailBody = document.getElementById("detail-body");
  if (detailBody) {
    detailBody.addEventListener("click", e => {
      const btn = e.target && e.target.closest ? e.target.closest("[data-jump-cand]") : null;
      if (!btn) return;
      selectCandidate(Number(btn.getAttribute("data-jump-cand")));
    });
  }

  const themeBtn = document.getElementById("theme-toggle");
  const themeOrder = ["auto", "light", "dark"];
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = themeOrder[(themeOrder.indexOf(state.theme) + 1) % themeOrder.length];
      state.theme = next;
      if (next === "auto") {
        document.documentElement.removeAttribute("data-theme");
      } else {
        document.documentElement.setAttribute("data-theme", next);
      }
      themeBtn.textContent = next === "auto" ? "Theme" : (next === "dark" ? "Dark" : "Light");
      themeBtn.setAttribute("aria-label", "Theme: " + next);
    });
  }

  const helpBtn = document.getElementById("help-toggle");
  const helpClose = document.getElementById("help-close");
  const helpDialog = document.getElementById("shortcut-guide");
  function toggleHelp(force) {
    if (!helpDialog || !helpBtn) return;
    const open = force != null ? force : helpDialog.hidden;
    helpDialog.hidden = !open;
    helpBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }
  if (helpBtn) helpBtn.addEventListener("click", () => toggleHelp());
  if (helpClose) helpClose.addEventListener("click", () => toggleHelp(false));

  function copyToClipboard(text, btn, statusMsg) {
    if (window.__ordRehearseHash) window.__ordRehearseHash.copyToClipboard(text, btn, statusMsg, announce);
  }
  const copyBtn = document.getElementById("copy-cli-btn");
  if (copyBtn) copyBtn.addEventListener("click", () => {
    const cmd = (document.getElementById("cli-command") || {}).textContent || "";
    copyToClipboard(cmd, copyBtn, "Rehearsal command copied to clipboard");
  });
  const copyLinkBtn = document.getElementById("copy-link-btn");
  if (copyLinkBtn) copyLinkBtn.addEventListener("click", () => {
    writeHashState();
    copyToClipboard(window.location.href, copyLinkBtn, "Link copied to clipboard");
  });

  // Keyboard navigation: /, j/k, Escape, +/-/0, f, ?
  document.addEventListener("keydown", e => {
    const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
    const inInput = tag === "input" || tag === "textarea" || tag === "select";

    if (e.key === "Escape") {
      if (helpDialog && !helpDialog.hidden) {
        toggleHelp(false);
        return;
      }
      if (searchInput && document.activeElement === searchInput) {
        searchInput.blur();
      }
      if (state.search || state.conflictOnly || state.overlapOnly ||
          state.matrixLegendFilter || state.graphLegendFilter || state.wavesLegendFilter) {
        state.search = "";
        state.conflictOnly = false;
        state.overlapOnly = false;
        state.matrixLegendFilter = null;
        state.graphLegendFilter = null;
        state.wavesLegendFilter = null;
        if (searchInput) searchInput.value = "";
        if (conflictBtn) conflictBtn.setAttribute("aria-pressed", "false");
        if (overlapBtn) overlapBtn.setAttribute("aria-pressed", "false");
        updateLegend();
        renderAll();
      }
      return;
    }

    if (inInput) return;
    if (!shortcutsEnabled) return;

    if (e.key === "/") {
      e.preventDefault();
      if (searchInput) searchInput.focus();
    } else if (e.key === "?") {
      e.preventDefault();
      toggleHelp();
    } else if (e.key === "+" || e.key === "=") {
      e.preventDefault();
      setZoom(state.zoom + 15);
    } else if (e.key === "-" || e.key === "_") {
      e.preventDefault();
      setZoom(state.zoom - 15);
    } else if (e.key === "0") {
      e.preventDefault();
      setZoom(100);
    } else if (e.key === "f" || e.key === "F") {
      e.preventDefault();
      fitActiveView();
    } else if (e.key === "j" || e.key === "ArrowDown" || e.key === "k" || e.key === "ArrowUp") {
      if (CANDIDATES.length === 0) return;
      e.preventDefault();
      const sorted = getSortedCandidateIndices();
      const cur = state.selectedCandidate != null ? sorted.indexOf(state.selectedCandidate) : -1;
      const delta = (e.key === "j" || e.key === "ArrowDown") ? 1 : -1;
      const nextPos = (cur + delta + sorted.length) % sorted.length;
      const nextCand = sorted[nextPos];
      state.selectedCandidate = nextCand;
      state.selection = { type: "candidate", idx: nextCand };
      renderAll();
    } else if (e.key === "1") {
      switchMode("matrix");
    } else if (e.key === "2") {
      switchMode("graph");
    } else if (e.key === "3" && IS_PLAN && DATA.waves) {
      switchMode("waves");
    }
  });

  function hydrateFromHash() {
    isHydratingHash = true;
    try {
      if (window.__ordRehearseHash) window.__ordRehearseHash.applyHashState(hashCtx(), state, { searchInput, sortSelect, conflictBtn, overlapBtn }, initSelection);
      switchMode(state.mode, true);
    } finally { isHydratingHash = false; }
  }
  window.addEventListener("hashchange", hydrateFromHash);
  window.__ORD_BOOT = function () { hydrateFromHash(); };
})();
"#;

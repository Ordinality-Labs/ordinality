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
    search: "",
    zoom: 100,
    graphPanX: 0,
    graphPanY: 0,
    graphScale: 1,
    theme: "auto",
    selectedCandidate: CANDIDATES.length > 0 ? 0 : null,
    selection: null
  };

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
    for (let i = 0; i < CANDIDATES.length; i++) {
      if (candidateMatchesSearch(i) && candidateMatchesClassFilter(i)) matched++;
    }
    el.textContent = matched + "/" + CANDIDATES.length;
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
    announce("Selected candidate " + CANDIDATES[idx].label);
  }

  function setCliCommand(candIdx) {
    const codeEl = document.getElementById("cli-command");
    if (!codeEl) return;
    const c = (candIdx != null && CANDIDATES[candIdx]) ? CANDIDATES[candIdx] : CANDIDATES[0];
    if (!c) {
      codeEl.textContent = "ord rehearse package --candidate <name>";
      return;
    }
    codeEl.textContent = "ord rehearse package --candidate " + shellArg(c.label);
  }

  function planContextHtml(candIdx) {
    const parts = [];
    if (!DATA.complete && DATA.incomplete_reason) {
      parts.push("Incomplete rehearsal: " + escHtml(DATA.incomplete_reason));
    }
    const w = waveByCand.get(candIdx);
    if (w) {
      parts.push("Wave " + w.wave + (w.verified ? " (verified)" : " (unverified)") + " · " + escHtml(w.explanation));
    } else if (IS_PLAN && DATA.waves) {
      const ex = (DATA.waves.excluded || []).find(e => e.index === candIdx);
      if (ex) {
        parts.push("Excluded (" + escHtml(ex.state) + ")" + (ex.reason ? ": " + escHtml(ex.reason) : ""));
      }
    }
    const splits = splitsByCand.get(candIdx);
    if (splits && splits.length > 0) {
      for (const sp of splits) {
        parts.push("Split from Wave " + sp.original_wave + " -> Wave " + sp.into_wave + ": " + escHtml(sp.reason));
      }
    }
    const gs = groupsByCand.get(candIdx) || [];
    const nonClean = gs.filter(x => x.group.class !== "clean");
    if (nonClean.length > 0) {
      parts.push("Non-clean groups: " + nonClean.map(x => escHtml(x.group.key) + " (" + escHtml(x.group.class) + ")").join(", "));
    }
    if (parts.length === 0) {
      return IS_PLAN ? "No wave splits or group anomalies." : "Pairwise stage (run `ord rehearse plan --format html` for waves & groups).";
    }
    return parts.join("<br>");
  }

  function renderDetails() {
    const heading = document.getElementById("detail-heading");
    const badge = document.getElementById("detail-status-badge");
    const body = document.getElementById("detail-body");
    if (!heading || !badge || !body) return;

    const sel = state.selection;
    if (!sel || CANDIDATES.length === 0) {
      heading.textContent = "Details";
      badge.textContent = "idle";
      badge.className = "badge";
      body.innerHTML = '<div class="context-box">Select any matrix cell, graph node, graph edge, wave member, or group to inspect paths, conflicts, and plan context.</div>';
      setCliCommand(null);
      return;
    }

    if (sel.type === "pair") {
      const left = CANDIDATES[sel.a];
      const right = CANDIDATES[sel.b];
      const pair = getPair(sel.a, sel.b);
      const cls = pair ? pair.class : "unattempted";
      heading.textContent = "Pair Details";
      badge.textContent = cls;
      badge.className = "badge " + escHtml(cls);
      setCliCommand(sel.a);

      const conflicts = (pair && pair.conflicts) || [];
      const shared = (pair && pair.shared_paths) || [];
      let html = '<div class="detail-title">' + escHtml(left.label) + ' &times; ' + escHtml(right.label) + '</div>';
      html += '<div class="detail-kv-list">';
      html += '<button type="button" class="detail-kv-row cand-jump-btn" data-jump-cand="' + sel.a + '" title="Inspect candidate ' + escHtml(left.label) + '"><span class="k">' + escHtml(left.label) + '</span><span class="v">' + escHtml(shortId(left.head)) + '</span></button>';
      html += '<button type="button" class="detail-kv-row cand-jump-btn" data-jump-cand="' + sel.b + '" title="Inspect candidate ' + escHtml(right.label) + '"><span class="k">' + escHtml(right.label) + '</span><span class="v">' + escHtml(shortId(right.head)) + '</span></button>';
      html += '</div>';

      if (conflicts.length > 0) {
        html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Conflicted Paths</span><span class="detail-sec-count">' + conflicts.length + '</span></div><div class="path-list">';
        for (const cf of conflicts) {
          html += '<div class="path-row conflict-row"><span class="path-name" title="' + escHtml(cf.path) + '">' + escHtml(cf.path) + '</span><span class="path-kind">(' + escHtml(cf.kind) + ')</span></div>';
        }
        html += '</div></div>';
      }

      if (pair && pair.error) {
        html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Merge Error</span></div><div class="context-box">' + escHtml(pair.error) + '</div></div>';
      }

      html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Shared Paths</span><span class="detail-sec-count">' + shared.length + '</span></div><div class="path-list">';
      if (shared.length === 0) {
        html += '<div class="path-row"><span class="path-name">None</span><span class="path-kind shared">disjoint</span></div>';
      } else {
        for (const sp of shared) {
          html += '<div class="path-row"><span class="path-name" title="' + escHtml(sp) + '">' + escHtml(sp) + '</span><span class="path-kind shared">shared</span></div>';
        }
      }
      html += '</div></div>';

      html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Plan Context</span></div><div class="context-box">' + planContextHtml(sel.a) + '</div></div>';
      body.innerHTML = html;
      return;
    }

    if (sel.type === "edge") {
      const edge = GRAPH_EDGES[sel.edgeIdx];
      if (!edge) return;
      const left = CANDIDATES[edge.a];
      const right = CANDIDATES[edge.b];
      heading.textContent = "Edge Details";
      badge.textContent = edge.kind;
      badge.className = "badge " + escHtml(edge.kind);
      setCliCommand(edge.a);

      let html = '<div class="detail-title">' + escHtml(left.label) + ' &mdash; ' + escHtml(right.label) + '</div>';
      html += '<div class="detail-kv-list">';
      html += '<button type="button" class="detail-kv-row cand-jump-btn" data-jump-cand="' + edge.a + '" title="Inspect candidate ' + escHtml(left.label) + '"><span class="k">' + escHtml(left.label) + '</span><span class="v">' + escHtml(shortId(left.head)) + '</span></button>';
      html += '<button type="button" class="detail-kv-row cand-jump-btn" data-jump-cand="' + edge.b + '" title="Inspect candidate ' + escHtml(right.label) + '"><span class="k">' + escHtml(right.label) + '</span><span class="v">' + escHtml(shortId(right.head)) + '</span></button>';
      html += '</div>';
      html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Evidence</span><span class="detail-sec-count">' + edge.evidence.length + '</span></div>';
      for (const ev of edge.evidence) {
        html += '<div class="context-box"><strong>' + escHtml(ev.kind) + '</strong>';
        if (ev.group) html += '<br>Group: <code>' + escHtml(ev.group) + '</code>';
        if (ev.paths && ev.paths.length > 0) html += '<br>Paths: ' + ev.paths.map(p => '<code>' + escHtml(p) + '</code>').join(", ");
        if (ev.orders && ev.orders.length > 0) html += '<br>Orders: ' + ev.orders.map(o => '<code>' + escHtml(o) + '</code>').join("; ");
        html += '</div>';
      }
      html += '</div>';
      if (edge.pair && edge.pair.conflicts && edge.pair.conflicts.length > 0) {
        html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Pair Conflicts</span><span class="detail-sec-count">' + edge.pair.conflicts.length + '</span></div><div class="path-list">';
        for (const cf of edge.pair.conflicts) {
          html += '<div class="path-row conflict-row"><span class="path-name">' + escHtml(cf.path) + '</span><span class="path-kind">(' + escHtml(cf.kind) + ')</span></div>';
        }
        html += '</div></div>';
      }
      body.innerHTML = html;
      return;
    }

    if (sel.type === "group") {
      const g = DATA.groups && DATA.groups.simulated ? DATA.groups.simulated[sel.groupIdx] : null;
      if (!g) return;
      heading.textContent = "Group Simulation";
      badge.textContent = g.class;
      badge.className = "badge " + escHtml(g.class);
      setCliCommand(g.members && g.members.length > 0 ? g.members[0] : 0);

      let html = '<div class="detail-title">' + escHtml(g.key) + '</div>';
      html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Order Outcomes</span><span class="detail-sec-count">' + (g.orders || []).length + '</span></div><div class="path-list">';
      for (const o of g.orders || []) {
        const orderStr = (o.order_keys || []).join(" -> ");
        html += '<div class="path-row' + (o.outcome === "conflict" || o.outcome === "error" ? ' conflict-row' : '') + '"><span class="path-name" title="' + escHtml(orderStr) + '">' + escHtml(orderStr) + '</span><span class="path-kind">' + escHtml(o.outcome) + '</span></div>';
      }
      html += '</div></div>';
      if (g.distinct_trees && g.distinct_trees.length > 0) {
        html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Distinct Trees</span><span class="detail-sec-count">' + g.distinct_trees.length + '</span></div><div class="path-list">';
        for (const t of g.distinct_trees) {
          html += '<div class="path-row"><span class="path-name">' + escHtml(shortId(t)) + '</span><span class="path-kind shared">tree</span></div>';
        }
        html += '</div></div>';
      }
      if (g.conflicts && g.conflicts.length > 0) {
        html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Conflicted Paths</span><span class="detail-sec-count">' + g.conflicts.length + '</span></div><div class="path-list">';
        for (const cf of g.conflicts) {
          html += '<div class="path-row conflict-row"><span class="path-name">' + escHtml(cf.path) + '</span><span class="path-kind">(' + escHtml(cf.kind) + ')</span></div>';
        }
        html += '</div></div>';
      }
      body.innerHTML = html;
      return;
    }

    // Candidate details
    const c = CANDIDATES[sel.idx];
    if (!c) return;
    heading.textContent = "Candidate Details";
    badge.textContent = c.state;
    badge.className = "badge " + escHtml(c.state);
    setCliCommand(sel.idx);

    let html = '<div class="detail-title">' + escHtml(c.label) + '</div>';
    html += '<div class="detail-kv-list">';
    html += '<div class="detail-kv-row"><span class="k">Head</span><span class="v">' + escHtml(shortId(c.head)) + '</span></div>';
    html += '<div class="detail-kv-row"><span class="k">Availability</span><span class="v">' + escHtml(c.availability) + '</span></div>';
    html += '<div class="detail-kv-row"><span class="k">Pair Conflicts / Overlaps</span><span class="v">' + conflictCountByCand[sel.idx] + ' / ' + overlapCountByCand[sel.idx] + '</span></div>';
    html += '</div>';

    if (c.reason) {
      html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Reason</span></div><div class="context-box">' + escHtml(c.reason) + '</div></div>';
    }
    if (c.conflicts && c.conflicts.length > 0) {
      html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Base Conflicts</span><span class="detail-sec-count">' + c.conflicts.length + '</span></div><div class="path-list">';
      for (const cf of c.conflicts) {
        html += '<div class="path-row conflict-row"><span class="path-name">' + escHtml(cf.path) + '</span><span class="path-kind">(' + escHtml(cf.kind) + ')</span></div>';
      }
      html += '</div></div>';
    }

    const neighborEdges = GRAPH_EDGES.filter(e => e.a === sel.idx || e.b === sel.idx);
    if (neighborEdges.length > 0) {
      html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Connected Neighbors</span><span class="detail-sec-count">' + neighborEdges.length + '</span></div><div class="path-list">';
      for (const e of neighborEdges.slice(0, 12)) {
        const other = e.a === sel.idx ? e.b : e.a;
        html += '<button type="button" class="path-row neighbor-jump-btn' + (e.kind.includes("conflict") || e.kind === "error" ? ' conflict-row' : '') + '" data-jump-cand="' + other + '" title="Inspect candidate ' + escHtml(CANDIDATES[other].label) + '"><span class="path-name">' + escHtml(CANDIDATES[other].label) + '</span><span class="path-kind">' + escHtml(e.kind) + '</span></button>';
      }
      html += '</div></div>';
    }

    html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Plan Context</span></div><div class="context-box">' + planContextHtml(sel.idx) + '</div></div>';
    body.innerHTML = html;
  }

  function updateLegend() {
    const legendEl = document.getElementById("legend-pill");
    const hintEl = document.getElementById("legend-hint");
    if (!legendEl || !hintEl) return;
    if (state.mode === "matrix") {
      legendEl.innerHTML =
        '<span class="legend-item"><strong class="g-disjoint">&middot;</strong> Clean-disjoint</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><strong class="g-overlap">~</strong> Clean-overlap</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><strong class="g-conflict">&times;</strong> Conflict</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><strong class="g-error">!</strong> Error</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><strong class="g-self">-</strong> Self</span>';
      hintEl.textContent = "Click any cell to inspect pair";
    } else if (state.mode === "graph") {
      legendEl.innerHTML =
        '<span class="legend-item"><strong class="g-conflict">&mdash;</strong> pair-conflict</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><strong class="g-conflict">- -</strong> group-conflict</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><strong class="g-overlap">- -</strong> order-dep / overlap</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><strong style="color:var(--order-effect)">&middot;&middot;</strong> order-effect</span>';
      hintEl.textContent = "Drag to pan · Scroll to zoom · Click node or edge";
    } else {
      legendEl.innerHTML =
        '<span class="legend-item"><span class="badge verified">verified</span> Aggregate merge clean</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><span class="badge overlap">split</span> Reassigned wave</span><span class="legend-sep"></span>' +
        '<span class="legend-item"><span class="badge conflict">excluded</span> Base conflict / unavailable</span>';
      hintEl.textContent = "Click any wave member, split, or group";
    }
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
    state.zoom = Math.max(50, Math.min(200, Math.round(next)));
    const lbl = document.getElementById("zoom-label");
    if (lbl) lbl.textContent = state.zoom + "%";
    if (state.mode === "matrix") {
      const card = document.getElementById("matrix-card");
      if (card) card.style.transform = "scale(" + (state.zoom / 100) + ")";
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
    escHtml, shortId, getPair, candidateMatchesSearch, pairMatchesFilters, candidateMatchesClassFilter,
    getSortedCandidateIndices, renderAll, renderDetails, setZoom, switchMode, announce, selectCandidate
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
      if (state.search || state.conflictOnly || state.overlapOnly) {
        state.search = "";
        state.conflictOnly = false;
        state.overlapOnly = false;
        if (searchInput) searchInput.value = "";
        if (conflictBtn) conflictBtn.setAttribute("aria-pressed", "false");
        if (overlapBtn) overlapBtn.setAttribute("aria-pressed", "false");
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

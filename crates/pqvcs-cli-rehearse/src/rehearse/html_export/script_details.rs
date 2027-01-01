//! Detail sidebar renderer and context-aware CLI command builder for the
//! unified offline HTML rehearsal viewer.
//!
//! Renders interactive path filter buttons, neighbor jump buttons, plan
//! context, and selection-specific `ord rehearse` commands.

pub(super) const JS_DETAILS: &str = r#"
(function () {
  "use strict";
  const CTX = window.__ORD_CTX;
  if (!CTX) return;
  const {
    DATA, CANDIDATES, GRAPH_EDGES, IS_PLAN, state,
    conflictCountByCand, overlapCountByCand, waveByCand, splitsByCand, groupsByCand,
    escHtml, shortId, shellArg, getPair, renderAll, announce
  } = CTX;

  function buildCliCommand(sel) {
    if (!sel || CANDIDATES.length === 0) {
      return "ord rehearse package --candidate <name>";
    }
    if (sel.type === "pair") {
      const left = CANDIDATES[sel.a];
      const right = CANDIDATES[sel.b];
      if (left && right) {
        return "ord rehearse pairs --candidate " + shellArg(left.label) + " --candidate " + shellArg(right.label);
      }
    }
    if (sel.type === "edge") {
      const edge = GRAPH_EDGES[sel.edgeIdx];
      if (edge) {
        const left = CANDIDATES[edge.a];
        const right = CANDIDATES[edge.b];
        if (left && right) {
          const needsPlan = edge.kind === "group-conflict" ||
            edge.kind === "order-dependent-conflict" ||
            edge.kind === "order-effect";
          const sub = needsPlan ? "plan" : "pairs";
          return "ord rehearse " + sub + " --candidate " + shellArg(left.label) + " --candidate " + shellArg(right.label);
        }
      }
    }
    if (sel.type === "group") {
      const g = DATA.groups && DATA.groups.simulated ? DATA.groups.simulated[sel.groupIdx] : null;
      if (g && Array.isArray(g.members) && g.members.length > 0) {
        const size = Math.max(3, Math.min(8, g.members.length));
        const args = g.members
          .map(idx => CANDIDATES[idx])
          .filter(Boolean)
          .map(c => "--candidate " + shellArg(c.label))
          .join(" ");
        if (args) return "ord rehearse plan --group-size " + size + " " + args;
      }
    }
    const idx = sel.type === "candidate" ? sel.idx : state.selectedCandidate;
    const c = (idx != null && CANDIDATES[idx]) ? CANDIDATES[idx] : CANDIDATES[0];
    if (!c) return "ord rehearse package --candidate <name>";
    if (c.state === "unavailable") {
      return "ord rehearse inventory --candidate " + shellArg(c.label);
    }
    const hasConflict = conflictCountByCand[idx] > 0 || c.state === "conflicts-with-base";
    if (!hasConflict && IS_PLAN && waveByCand.has(idx) && DATA.waves && Array.isArray(DATA.waves.waves)) {
      const wInfo = waveByCand.get(idx);
      const waveRow = DATA.waves.waves.find(w => w.wave === wInfo.wave);
      if (waveRow && Array.isArray(waveRow.members) && waveRow.members.length > 1) {
        const members = waveRow.members
          .slice(0, 8)
          .map(m => CANDIDATES[m.index])
          .filter(Boolean)
          .map(cand => "--candidate " + shellArg(cand.label))
          .join(" ");
        if (members) return "ord rehearse plan " + members;
      }
      return "ord rehearse plan --candidate " + shellArg(c.label);
    }
    return "ord rehearse package --candidate " + shellArg(c.label);
  }

  function setCliCommand(sel) {
    const codeEl = document.getElementById("cli-command");
    if (!codeEl) return;
    const cmd = buildCliCommand(sel);
    codeEl.textContent = cmd;
    codeEl.title = cmd;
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

  function pathButtonHtml(path, badgeText, isConflict) {
    const lower = String(path || "").toLowerCase();
    const active = state.search !== "" && state.search === lower;
    const cls = "path-btn" + (isConflict ? " conflict-row" : "");
    const kindCls = isConflict ? "path-kind" : "path-kind shared";
    return '<button type="button" class="' + cls + '" data-filter-path="' + escHtml(path) +
      '" aria-pressed="' + (active ? "true" : "false") +
      '" aria-label="Filter by path ' + escHtml(path) +
      '" title="Filter by path ' + escHtml(path) + '">' +
      '<span class="path-name">' + escHtml(path) + '</span>' +
      '<span class="' + kindCls + '">' + escHtml(badgeText) + '</span></button>';
  }

  function neighborsSectionHtml(candIdx) {
    const neighborEdges = GRAPH_EDGES.filter(e => e.a === candIdx || e.b === candIdx);
    if (neighborEdges.length === 0) return "";
    let html = '<div class="detail-sec"><div class="detail-sec-hdr"><span>Connected Neighbors</span><span class="detail-sec-count">' + neighborEdges.length + '</span></div><div class="path-list">';
    for (const e of neighborEdges.slice(0, 12)) {
      const other = e.a === candIdx ? e.b : e.a;
      const otherCand = CANDIDATES[other];
      if (!otherCand) continue;
      const isConflict = e.kind.includes("conflict") || e.kind === "error";
      html += '<button type="button" class="neighbor-btn neighbor-jump-btn' + (isConflict ? ' conflict-row' : '') +
        '" data-jump-cand="' + other + '" data-neighbor-idx="' + other +
        '" aria-label="Select neighbor ' + escHtml(otherCand.label) + ' (' + escHtml(e.kind) + ')"' +
        ' title="Select candidate ' + escHtml(otherCand.label) + '">' +
        '<span class="path-name">' + escHtml(otherCand.label) + '</span>' +
        '<span class="path-kind' + (isConflict ? '' : ' shared') + '">' + escHtml(e.kind) + '</span></button>';
    }
    html += '</div></div>';
    return html;
  }

  function bindDetailActions(body) {
    body.querySelectorAll(".path-btn[data-filter-path]").forEach(btn => {
      btn.addEventListener("click", () => {
        const path = btn.getAttribute("data-filter-path") || "";
        const lower = path.toLowerCase();
        const searchInput = document.getElementById("candidate-search");
        if (state.search === lower) {
          state.search = "";
          if (searchInput) searchInput.value = "";
          announce("Cleared path filter");
        } else {
          state.search = lower;
          if (searchInput) searchInput.value = path;
          announce("Filtered by path " + path);
        }
        renderAll();
      });
    });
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
      setCliCommand(sel);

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
          html += pathButtonHtml(cf.path, "(" + cf.kind + ")", true);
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
          html += pathButtonHtml(sp, "shared", false);
        }
      }
      html += '</div></div>';

      html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Plan Context</span></div><div class="context-box">' + planContextHtml(sel.a) + '</div></div>';
      html += neighborsSectionHtml(sel.a);
      body.innerHTML = html;
      bindDetailActions(body);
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
      setCliCommand(sel);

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
          html += pathButtonHtml(cf.path, "(" + cf.kind + ")", true);
        }
        html += '</div></div>';
      }
      html += neighborsSectionHtml(edge.a);
      body.innerHTML = html;
      bindDetailActions(body);
      return;
    }

    if (sel.type === "group") {
      const g = DATA.groups && DATA.groups.simulated ? DATA.groups.simulated[sel.groupIdx] : null;
      if (!g) return;
      heading.textContent = "Group Simulation";
      badge.textContent = g.class;
      badge.className = "badge " + escHtml(g.class);
      setCliCommand(sel);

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
          html += pathButtonHtml(cf.path, "(" + cf.kind + ")", true);
        }
        html += '</div></div>';
      }
      body.innerHTML = html;
      bindDetailActions(body);
      return;
    }

    // Candidate details
    const c = CANDIDATES[sel.idx];
    if (!c) return;
    heading.textContent = "Candidate Details";
    badge.textContent = c.state;
    badge.className = "badge " + escHtml(c.state);
    setCliCommand(sel);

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
        html += pathButtonHtml(cf.path, "(" + cf.kind + ")", true);
      }
      html += '</div></div>';
    }

    html += neighborsSectionHtml(sel.idx);
    html += '<div class="detail-sec"><div class="detail-sec-hdr"><span>Plan Context</span></div><div class="context-box">' + planContextHtml(sel.idx) + '</div></div>';
    body.innerHTML = html;
    bindDetailActions(body);
  }

  window.__ordRenderDetails = renderDetails;
})();
"#;

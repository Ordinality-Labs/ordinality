//! Waves view renderer (`stage === "plan"`) for the unified offline HTML
//! rehearsal viewer, including client-side deferral muting for wave members,
//! splits, excluded candidates, and affected simulated groups.

pub(super) const JS_WAVES: &str = r##"
(function () {
  "use strict";
  const CTX = window.__ORD_CTX;
  if (!CTX) return;
  const {
    DATA, CANDIDATES, state, splitsByCand,
    escHtml, shortId, isDeferred, candidateMatchesSearch,
    candidateMatchesClassFilter, renderAll
  } = CTX;

  window.__ordRenderWaves = function () {
    const container = document.getElementById("waves-scroll");
    if (!container) return;
    const wp = DATA.waves;
    if (!wp) {
      container.innerHTML = '<div class="empty-state"><h2>Waves unavailable</h2><p>Run <code>ord rehearse plan --format html</code> to generate verified waves and group simulations.</p></div>';
      return;
    }

    const parts = [];
    const deferredCount = state.deferred ? state.deferred.size : 0;
    // Summary bar: real-conflict vs file-overlap waves
    parts.push('<div class="waves-summary-bar"><div class="waves-metrics">');
    parts.push('<span class="metric-chip">Real-conflict waves: <strong>' + wp.real_conflict_waves + '</strong></span>');
    parts.push('<span class="metric-chip">File-overlap waves: <strong>' + wp.file_overlap_waves + '</strong></span>');
    parts.push('<span class="metric-chip">Splits: <strong>' + (wp.splits || []).length + '</strong></span>');
    parts.push('<span class="metric-chip">Excluded: <strong>' + (wp.excluded || []).length + '</strong></span>');
    if (deferredCount > 0) {
      parts.push('<span class="metric-chip deferred-metric-chip">Deferred (preview): <strong>' + deferredCount + '</strong></span>');
    }
    parts.push('</div><p class="waves-note">' + escHtml(wp.rule) + ' &mdash; ' + escHtml(wp.note) +
      (deferredCount > 0 ? ' (Deferred entries are muted in this client-side preview; re-run the CLI command to recompute verified waves.)' : '') +
      '</p></div>');

    const wFilter = state.wavesLegendFilter;
    // Wave lanes
    if (wp.waves && wp.waves.length > 0) {
      parts.push('<div class="waves-grid">');
      for (const w of wp.waves) {
        const badgeCls = w.verified ? "verified" : "overlap";
        const badgeTxt = w.verified ? ("verified · " + shortId(w.tree)) : "unverified";
        const members = w.members || [];
        const activeMembers = members.filter(m => !isDeferred(m.index)).length;
        const countLabel = deferredCount > 0 ? (activeMembers + "/" + members.length) : String(members.length);
        parts.push('<div class="wave-lane"><div class="wave-lane-hdr"><h3 class="wave-lane-title">Wave ' + w.wave + ' (' + countLabel + ')</h3><span class="badge ' + badgeCls + '">' + escHtml(badgeTxt) + '</span></div><div class="wave-members">');
        for (const m of members) {
          const cand = CANDIDATES[m.index];
          const isDef = isDeferred(m.index);
          const isSel = state.selection && state.selection.type === "candidate" && state.selection.idx === m.index;
          let matchesWaveLegend = true;
          if (wFilter === "verified") matchesWaveLegend = !!w.verified;
          else if (wFilter === "split") matchesWaveLegend = splitsByCand.has(m.index);
          else if (wFilter === "excluded") matchesWaveLegend = false;
          const matches = candidateMatchesSearch(m.index) && candidateMatchesClassFilter(m.index) && matchesWaveLegend;
          parts.push('<button type="button" class="wave-member-btn' + (isSel ? ' selected' : '') + (isDef ? ' deferred' : '') + (!matches ? ' dimmed' : '') + '" data-cand="' + m.index + '">');
          parts.push('<span class="wave-member-top"><span class="wave-member-name">' + escHtml(cand ? cand.label : ("#" + m.index)) + '</span>' + (isDef ? '<span class="badge deferred-badge">deferred</span>' : '') + '</span>');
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
        const isDef = isDeferred(sp.moved_candidate);
        const paths = (sp.conflicts || []).map(c => c.path + " (" + c.kind + ")").join(", ");
        const splitDimmed = (wFilter && wFilter !== "split") || !candidateMatchesSearch(sp.moved_candidate);
        parts.push('<button type="button" class="split-callout' + (isDef ? ' deferred' : '') + (splitDimmed ? ' dimmed' : '') + '" data-cand="' + sp.moved_candidate + '">');
        parts.push('<strong>Wave ' + sp.original_wave + ' &rarr; Wave ' + sp.into_wave + ': ' + escHtml(cand ? cand.label : ("#" + sp.moved_candidate)) + (isDef ? ' (deferred)' : '') + '</strong>');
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
        const isDef = isDeferred(ex.index);
        const exDimmed = (wFilter && wFilter !== "excluded") || !candidateMatchesSearch(ex.index);
        parts.push('<button type="button" class="excluded-item' + (isDef ? ' deferred' : '') + (exDimmed ? ' dimmed' : '') + '" data-cand="' + ex.index + '">');
        parts.push('<span><strong>' + escHtml(cand ? cand.label : ("#" + ex.index)) + '</strong>' + (ex.reason ? ' &mdash; ' + escHtml(ex.reason) : '') + (isDef ? ' (deferred)' : '') + '</span>');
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
          const isDefGroup = (g.members || []).some(isDeferred);
          const isSel = state.selection && state.selection.type === "group" && state.selection.groupIdx === item.idx;
          const matches = !state.search || g.key.toLowerCase().includes(state.search) || (g.members || []).some(candidateMatchesSearch);
          parts.push('<button type="button" class="group-card' + (isSel ? ' selected' : '') + (isDefGroup ? ' deferred' : '') + (!matches ? ' dimmed' : '') + '" data-group="' + item.idx + '">');
          parts.push('<div class="detail-sec-hdr"><span class="wave-member-name">' + escHtml(g.key) + '</span><span class="badge ' + (isDefGroup ? 'deferred-badge' : escHtml(g.class)) + '">' + escHtml(isDefGroup ? 'deferred' : g.class) + '</span></div>');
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
})();
"##;

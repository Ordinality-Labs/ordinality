//! URL hash state serialization and hydration helpers for the offline HTML rehearsal viewer.

pub(super) const JS_HASH: &str = r##"
(function () {
  "use strict";

  function parseNonNegInt(raw) {
    if (raw == null || !/^\d+$/.test(String(raw).trim())) return -1;
    const n = Number(String(raw).trim());
    return Number.isSafeInteger(n) && n >= 0 ? n : -1;
  }

  function resolveCandidateIdx(candidates, raw) {
    if (raw == null || !candidates || !candidates.length) return -1;
    const s = String(raw).trim();
    if (!s) return -1;
    const idx = parseNonNegInt(s);
    if (idx !== -1 && idx < candidates.length) return idx;
    const lower = s.toLowerCase();
    for (let i = 0; i < candidates.length; i++) {
      const c = candidates[i];
      if ((c.label && c.label.toLowerCase() === lower) || (c.name && c.name.toLowerCase() === lower)) {
        return i;
      }
    }
    return -1;
  }

  function selectionsEqual(a, b) {
    if (a === b) return true;
    if (!a || !b || a.type !== b.type) return false;
    if (a.type === "candidate") return a.idx === b.idx;
    if (a.type === "pair") return a.a === b.a && a.b === b.b;
    if (a.type === "edge") return a.edgeIdx === b.edgeIdx;
    if (a.type === "group") return a.groupIdx === b.groupIdx;
    return false;
  }

  function readHashState(ctx) {
    const hasWaves = Boolean(ctx.hasWaves);
    const defaultMode = hasWaves ? "waves" : "matrix";
    const out = {
      mode: defaultMode,
      sortBy: "index",
      search: "",
      conflictOnly: false,
      overlapOnly: false,
      deferred: [],
      selection: null,
      selectedCandidate: null
    };
    try {
      const raw = (window.location && window.location.hash) ? window.location.hash.replace(/^#/, "") : "";
      if (!raw) return out;
      const params = new URLSearchParams(raw);

      const mode = params.get("mode");
      if (mode === "matrix" || mode === "graph" || (mode === "waves" && hasWaves)) {
        out.mode = mode;
      }

      const sort = params.get("sort");
      if (sort === "index" || sort === "name" || sort === "conflicts" || (sort === "wave" && hasWaves)) {
        out.sortBy = sort;
      }

      const q = params.get("q");
      if (q) out.search = q.trim();

      const conflicts = params.get("conflicts");
      if (conflicts === "1" || conflicts === "true") out.conflictOnly = true;

      const overlaps = params.get("overlaps");
      if ((overlaps === "1" || overlaps === "true") && ctx.hasOverlapFilter) out.overlapOnly = true;

      const candidates = ctx.candidates || [];
      const graphEdges = ctx.graphEdges || [];
      const groups = ctx.groups || [];

      const deferRaw = params.get("defer");
      if (deferRaw) {
        const seen = new Set();
        for (const part of deferRaw.split(",")) {
          const idx = resolveCandidateIdx(candidates, part);
          if (idx !== -1) seen.add(idx);
        }
        out.deferred = Array.from(seen).sort((a, b) => a - b);
      }

      const pairRaw = params.get("pair");
      const edgeRaw = params.get("edge");
      const groupRaw = params.get("group");
      const candRaw = params.get("cand");

      if (pairRaw) {
        const parts = pairRaw.split(/[,:]/);
        if (parts.length === 2) {
          const a = resolveCandidateIdx(candidates, parts[0]);
          const b = resolveCandidateIdx(candidates, parts[1]);
          if (a !== -1 && b !== -1 && a !== b) {
            out.selection = { type: "pair", a: a, b: b };
            out.selectedCandidate = a;
          }
        }
      } else if (edgeRaw != null) {
        const edgeIdx = parseNonNegInt(edgeRaw);
        if (edgeIdx !== -1 && edgeIdx < graphEdges.length) {
          out.selection = { type: "edge", edgeIdx: edgeIdx };
          out.selectedCandidate = graphEdges[edgeIdx].a;
        }
      } else if (groupRaw != null) {
        const groupIdx = parseNonNegInt(groupRaw);
        if (groupIdx !== -1 && groupIdx < groups.length) {
          out.selection = { type: "group", groupIdx: groupIdx };
          const members = groups[groupIdx] && groups[groupIdx].members;
          if (members && members.length > 0) out.selectedCandidate = members[0];
        }
      } else if (candRaw != null) {
        const candIdx = resolveCandidateIdx(candidates, candRaw);
        if (candIdx !== -1) {
          out.selection = { type: "candidate", idx: candIdx };
          out.selectedCandidate = candIdx;
        }
      }
    } catch (_err) {}
    return out;
  }

  function writeHashState(ctx, state, defaultSel) {
    try {
      const defaultMode = ctx.hasWaves ? "waves" : "matrix";
      const params = new URLSearchParams();
      if (state.mode && state.mode !== defaultMode) params.set("mode", state.mode);
      if (state.sortBy && state.sortBy !== "index") params.set("sort", state.sortBy);
      if (state.search) params.set("q", state.search);
      if (state.conflictOnly) params.set("conflicts", "1");
      if (state.overlapOnly) params.set("overlaps", "1");
      if (state.deferred && state.deferred.size > 0) {
        const candLen = (ctx.candidates || []).length;
        const defList = Array.from(state.deferred)
          .filter(i => Number.isInteger(i) && i >= 0 && i < candLen)
          .sort((a, b) => a - b);
        if (defList.length > 0) params.set("defer", defList.join(","));
      }
      if (state.selection && !selectionsEqual(state.selection, defaultSel)) {
        const sel = state.selection;
        if (sel.type === "pair") params.set("pair", sel.a + "," + sel.b);
        else if (sel.type === "edge") params.set("edge", String(sel.edgeIdx));
        else if (sel.type === "group") params.set("group", String(sel.groupIdx));
        else if (sel.type === "candidate") params.set("cand", String(sel.idx));
      }
      const qs = params.toString();
      const nextHash = qs ? "#" + qs : "";
      let curHash = (window.location && window.location.hash) ? window.location.hash : "";
      if (curHash === "#") curHash = "";
      if (curHash === nextHash) return;
      const base = window.location.href.split("#")[0];
      if (window.history && typeof window.history.replaceState === "function") {
        window.history.replaceState(null, "", base + nextHash);
      }
    } catch (_err) {}
  }

  function copyToClipboard(text, btn, statusMsg, announceFn) {
    const done = () => {
      if (btn) {
        if (!btn._origLabel) btn._origLabel = btn.textContent || "Copy";
        if (btn._copyTimer) clearTimeout(btn._copyTimer);
        btn.textContent = "Copied";
        btn.classList.add("copied");
        btn._copyTimer = setTimeout(() => {
          btn.textContent = btn._origLabel || "Copy";
          btn.classList.remove("copied");
          btn._copyTimer = null;
        }, 1500);
      }
      if (statusMsg && announceFn) announceFn(statusMsg);
    };
    const fallback = () => {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try { document.execCommand("copy"); } catch (_err) {}
      document.body.removeChild(ta);
      done();
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(done).catch(fallback);
    } else {
      fallback();
    }
  }

  function applyHashState(ctx, state, controls, initSelection) {
    const h = readHashState(ctx);
    if (!h) return;
    state.mode = h.mode;
    state.sortBy = h.sortBy;
    state.search = h.search.toLowerCase();
    state.conflictOnly = h.conflictOnly;
    state.overlapOnly = h.overlapOnly;
    state.deferred = new Set(h.deferred || []);
    if (controls.searchInput) controls.searchInput.value = h.search;
    if (controls.sortSelect) controls.sortSelect.value = h.sortBy;
    if (controls.conflictBtn) controls.conflictBtn.setAttribute("aria-pressed", state.conflictOnly ? "true" : "false");
    if (controls.overlapBtn) controls.overlapBtn.setAttribute("aria-pressed", state.overlapOnly ? "true" : "false");
    if (h.selection) {
      state.selection = h.selection;
      state.selectedCandidate = h.selectedCandidate;
    } else if (initSelection) {
      initSelection();
    }
  }

  window.__ordRehearseHash = {
    readHashState: readHashState,
    writeHashState: writeHashState,
    applyHashState: applyHashState,
    copyToClipboard: copyToClipboard
  };
})();
"##;

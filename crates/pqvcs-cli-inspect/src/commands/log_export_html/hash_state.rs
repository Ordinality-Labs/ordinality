//! URL hash state serialization and hydration helpers for the offline HTML DAG viewer.

pub(super) const JS_HASH: &str = r#"
(function () {
  var VALID_KINDS = { 'working-copy': true, agent: true, conflicted: true, regular: true };

  function resolveNodeIdx(nodes, token) {
    if (!token || !nodes || !nodes.length) return -1;
    var needle = String(token).trim().toLowerCase();
    if (!needle) return -1;
    for (var i = 0; i < nodes.length; i++) {
      if (nodes[i].rev && nodes[i].rev.toLowerCase() === needle) return nodes[i].idx;
    }
    for (var j = 0; j < nodes.length; j++) {
      if (nodes[j].change && nodes[j].change.toLowerCase() === needle) return nodes[j].idx;
    }
    return -1;
  }

  function hasRunOption(runFilter, value) {
    if (!runFilter || !value) return false;
    for (var i = 0; i < runFilter.options.length; i++) {
      if (runFilter.options[i].value === value) return true;
    }
    return false;
  }

  function readHashState(nodes, runFilter) {
    var out = { revIdx: -1, cmpIdx: -1, q: '', run: 'all', kind: '', conflicts: false };
    try {
      var raw = (window.location && window.location.hash) ? window.location.hash.replace(/^#/, '') : '';
      if (!raw) return out;
      var params = new URLSearchParams(raw);
      var q = params.get('q');
      if (q) out.q = q.trim();
      var run = params.get('run');
      if (run && hasRunOption(runFilter, run)) out.run = run;
      var kind = params.get('kind');
      if (kind && VALID_KINDS[kind]) out.kind = kind;
      var conflicts = params.get('conflicts');
      if (conflicts === '1' || conflicts === 'true') out.conflicts = true;
      var revIdx = resolveNodeIdx(nodes, params.get('rev'));
      if (revIdx !== -1) out.revIdx = revIdx;
      var cmpIdx = resolveNodeIdx(nodes, params.get('cmp'));
      var effectiveRev = out.revIdx !== -1 ? out.revIdx : (nodes && nodes.length > 0 ? nodes[0].idx : -1);
      if (cmpIdx !== -1 && cmpIdx !== effectiveRev) out.cmpIdx = cmpIdx;
    } catch (_err) {}
    return out;
  }

  function writeHashState(state) {
    try {
      var params = new URLSearchParams();
      if (state.rev && state.selectedIdx > 0) params.set('rev', state.rev);
      if (state.cmp && state.compareIdx !== -1 && state.compareIdx !== state.selectedIdx) params.set('cmp', state.cmp);
      if (state.q) params.set('q', state.q);
      if (state.run && state.run !== 'all') params.set('run', state.run);
      if (state.kind && VALID_KINDS[state.kind]) params.set('kind', state.kind);
      if (state.conflicts) params.set('conflicts', '1');
      var qs = params.toString();
      var nextHash = qs ? '#' + qs : '';
      var curHash = (window.location && window.location.hash) ? window.location.hash : '';
      if (curHash === '#') curHash = '';
      if (curHash === nextHash) return;
      var base = window.location.href.split('#')[0];
      if (window.history && typeof window.history.replaceState === 'function') {
        window.history.replaceState(null, '', base + nextHash);
      }
    } catch (_err) {}
  }

  window.__ordDagHash = {
    readHashState: readHashState,
    writeHashState: writeHashState
  };
})();
"#;

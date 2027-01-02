//! URL hash state serialization and hydration helpers for the offline HTML
//! operation timeline viewer.

pub(super) const JS_HASH: &str = r#"
(function () {
  function resolveOpIdx(ops, token) {
    if (!token || !ops || !ops.length) return -1;
    var needle = String(token).trim().toLowerCase();
    if (!needle) return -1;
    for (var i = 0; i < ops.length; i++) {
      if (ops[i].opPrefix && ops[i].opPrefix.toLowerCase() === needle) return ops[i].idx;
    }
    for (var j = 0; j < ops.length; j++) {
      if (ops[j].opId && ops[j].opId.toLowerCase() === needle) return ops[j].idx;
    }
    if (/^#\d+$/.test(needle)) {
      var posStr = needle.slice(1);
      for (var k = 0; k < ops.length; k++) {
        if (String(ops[k].position) === posStr) return ops[k].idx;
      }
    }
    return -1;
  }

  function hasActorOption(actorPills, value) {
    if (!actorPills || !value) return false;
    for (var i = 0; i < actorPills.length; i++) {
      if (actorPills[i].getAttribute('data-actor') === value) return true;
    }
    return false;
  }

  function hasSelectOption(selectEl, value) {
    if (!selectEl || !value) return false;
    for (var i = 0; i < selectEl.options.length; i++) {
      if (selectEl.options[i].value === value) return true;
    }
    return false;
  }

  function readHashState(ops, controls) {
    var out = { opIdx: -1, cmpIdx: -1, actor: 'all', type: 'all', run: 'all', undone: '', q: '' };
    var ctrl = controls || {};
    try {
      var raw = (window.location && window.location.hash) ? window.location.hash.replace(/^#/, '') : '';
      if (!raw) return out;
      var params = new URLSearchParams(raw);
      var actor = params.get('actor');
      if (actor && hasActorOption(ctrl.actorPills, actor)) out.actor = actor;
      var opType = params.get('type');
      if (opType && hasSelectOption(ctrl.typeFilter, opType)) out.type = opType;
      var run = params.get('run');
      if (run && hasSelectOption(ctrl.runFilter, run)) out.run = run;
      var undone = params.get('undone');
      if (undone === 'hide' && ctrl.hideUndoneBtn) {
        out.undone = 'hide';
      } else if (undone === 'only' && ctrl.undoneChip) {
        out.undone = 'only';
      }
      var q = params.get('q');
      if (q) out.q = q.trim();
      var opIdx = resolveOpIdx(ops, params.get('op'));
      if (opIdx !== -1) out.opIdx = opIdx;
      var cmpIdx = resolveOpIdx(ops, params.get('cmp'));
      var effectiveOp = out.opIdx !== -1 ? out.opIdx : (ops && ops.length > 0 ? ops[0].idx : -1);
      if (cmpIdx !== -1 && cmpIdx !== effectiveOp) out.cmpIdx = cmpIdx;
    } catch (_err) {}
    return out;
  }

  function writeHashState(state) {
    try {
      var params = new URLSearchParams();
      var hasCompare = !!(state.cmp && state.compareIdx !== -1 && state.compareIdx !== state.selectedIdx);
      if (state.op && (state.selectedIdx > 0 || hasCompare)) params.set('op', state.op);
      if (hasCompare) params.set('cmp', state.cmp);
      if (state.actor && state.actor !== 'all') params.set('actor', state.actor);
      if (state.type && state.type !== 'all') params.set('type', state.type);
      if (state.run && state.run !== 'all') params.set('run', state.run);
      if (state.undone === 'hide' || state.undone === 'only') params.set('undone', state.undone);
      if (state.q) params.set('q', state.q);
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

  window.__ordOpHash = {
    readHashState: readHashState,
    writeHashState: writeHashState
  };
})();
"#;

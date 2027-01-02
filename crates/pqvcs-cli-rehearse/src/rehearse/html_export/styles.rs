//! Offline inline CSS stylesheet for the unified HTML rehearsal viewer.
//!
//! Matches the flat 1280px desktop aesthetic of `ord log --format html` and the
//! approved Stitch design (`dd4de601918c4d9281094c330f28d0b5`) with WCAG AA
//! contrast in both light and dark themes and zero external asset references.

pub(super) const CSS: &str = r#"
:root {
  color-scheme: light dark;
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-subtle: #f2f4f6;
  --surface-hover: #e5eeff;
  --border: #758396;
  --control-border: #64748b;
  --control-border-hover: #434655;
  --text: #0f172a;
  --muted: #434655;
  --subtle-text: #595d6e;
  --accent: #2151da;
  --accent-container: #2151da;
  --accent-bg: #dbe1ff;
  --accent-soft: #eff6ff;
  --focus-ring: #1d4ed8;
  --conflict: #ba1a1a;
  --conflict-fg: #93000a;
  --conflict-bg: #ffdad6;
  --conflict-soft: #fef2f2;
  --overlap: #824500;
  --overlap-fg: #6e3900;
  --overlap-bg: #ffdcc3;
  --overlap-soft: #fff7ed;
  --ok: #006c4a;
  --ok-fg: #005137;
  --ok-bg: #d1fae5;
  --order-effect: #6d28d9;
  --order-effect-bg: #ede9fe;
  --dimmed-bg: #f1f5f9;
  --dimmed-border: #64748b;
  --dimmed-text: #475569;
  --dimmed-muted: #526075;
  --dimmed-stroke: #758396;
  --radius-sm: 2px;
  --radius-md: 4px;
  --radius-lg: 4px;
  --target-size-min: 24px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
:root[data-theme="light"] { color-scheme: light; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    color-scheme: dark;
    --bg: #0f172a;
    --surface: #111827;
    --surface-subtle: #1e293b;
    --surface-hover: #273549;
    --border: #71829b;
    --control-border: #94a3b8;
    --control-border-hover: #cbd5e1;
    --text: #f8fafc;
    --muted: #cbd5e1;
    --subtle-text: #94a3b8;
    --accent: #60a5fa;
    --accent-container: #60a5fa;
    --accent-bg: #172554;
    --accent-soft: #172554;
    --focus-ring: #93c5fd;
    --conflict: #f87171;
    --conflict-fg: #fca5a5;
    --conflict-bg: #450a0a;
    --conflict-soft: #450a0a;
    --overlap: #fbbf24;
    --overlap-fg: #fde68a;
    --overlap-bg: #451a03;
    --overlap-soft: #451a03;
    --ok: #34d399;
    --ok-fg: #86efac;
    --ok-bg: #052e16;
    --order-effect: #c4b5fd;
    --order-effect-bg: #2e1065;
    --dimmed-bg: #162032;
    --dimmed-border: #71829b;
    --dimmed-text: #cbd5e1;
    --dimmed-muted: #94a3b8;
    --dimmed-stroke: #71829b;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --bg: #0f172a;
  --surface: #111827;
  --surface-subtle: #1e293b;
  --surface-hover: #273549;
  --border: #71829b;
  --control-border: #94a3b8;
  --control-border-hover: #cbd5e1;
  --text: #f8fafc;
  --muted: #cbd5e1;
  --subtle-text: #94a3b8;
  --accent: #60a5fa;
  --accent-container: #60a5fa;
  --accent-bg: #172554;
  --accent-soft: #172554;
  --focus-ring: #93c5fd;
  --conflict: #f87171;
  --conflict-fg: #fca5a5;
  --conflict-bg: #450a0a;
  --conflict-soft: #450a0a;
  --overlap: #fbbf24;
  --overlap-fg: #fde68a;
  --overlap-bg: #451a03;
  --overlap-soft: #451a03;
  --ok: #34d399;
  --ok-fg: #86efac;
  --ok-bg: #052e16;
  --order-effect: #c4b5fd;
  --order-effect-bg: #2e1065;
  --dimmed-bg: #162032;
  --dimmed-border: #71829b;
  --dimmed-text: #cbd5e1;
  --dimmed-muted: #94a3b8;
  --dimmed-stroke: #71829b;
}
* { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0; height: 100%; width: 100%;
  background: var(--bg); color: var(--text); font-family: var(--sans);
}
body { display: flex; flex-direction: column; }

/* Responsive flat topbar */
.topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 6px;
  min-height: 48px; padding: 6px 10px;
  background: var(--surface); border-bottom: 1px solid var(--border);
  flex-wrap: wrap; flex-shrink: 0;
}
.topbar-left, .topbar-right {
  display: flex; align-items: center; gap: 5px; min-width: 0; flex-wrap: wrap; max-width: 100%;
}
.brand-title {
  margin: 0; font-size: 13.5px; font-weight: 700; letter-spacing: -0.01em;
  color: var(--text); white-space: nowrap;
}
.meta-pill {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 2px 6px; border-radius: var(--radius-sm);
  background: var(--surface-subtle); border: 1px solid var(--border);
  font-family: var(--mono); font-size: 11px; color: var(--muted); white-space: nowrap;
  max-width: 100%;
}
.incomplete-pill {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 2px 7px; border-radius: var(--radius-sm);
  background: var(--overlap-bg); border: 1px solid var(--overlap);
  font-size: 11px; font-weight: 600; color: var(--overlap-fg); white-space: nowrap;
}
.filter-chip {
  display: inline-flex; align-items: center; gap: 4px; flex-shrink: 0;
  min-height: var(--target-size-min); min-width: var(--target-size-min);
  height: 26px; padding: 0 7px;
  border-radius: var(--radius-sm); border: 1px solid var(--border);
  background: var(--surface-subtle); color: var(--text);
  font-size: 11px; font-weight: 600; font-family: var(--sans); cursor: pointer; white-space: nowrap;
}
.filter-chip .dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
.filter-chip.conflict-chip { border-color: var(--conflict); background: var(--conflict-soft); color: var(--conflict-fg); }
.filter-chip.conflict-chip .dot { background: var(--conflict); }
.filter-chip.overlap-chip { border-color: var(--overlap); background: var(--overlap-soft); color: var(--overlap-fg); }
.filter-chip.overlap-chip .dot { background: var(--overlap); }
.filter-chip[aria-pressed="true"] { border-width: 2px; border-color: var(--accent); font-weight: 700; }
.filter-chip.conflict-chip[aria-pressed="true"] { border-color: var(--conflict); background: var(--conflict-bg); }
.filter-chip.overlap-chip[aria-pressed="true"] { border-color: var(--overlap); background: var(--overlap-bg); }
.deferred-pill {
  display: inline-flex; align-items: center; gap: 5px; flex-shrink: 0;
  min-height: var(--target-size-min); padding: 1px 4px 1px 7px;
  border-radius: var(--radius-sm); border: 1px solid var(--accent);
  background: var(--accent-soft); color: var(--text);
  font-size: 11px; font-weight: 600; white-space: nowrap; max-width: 100%;
}
.deferred-pill[hidden] { display: none; }
.deferred-clear-btn {
  display: inline-flex; align-items: center; justify-content: center;
  min-height: var(--target-size-min); min-width: var(--target-size-min);
  padding: 0 6px; border-radius: var(--radius-sm);
  border: 1px solid var(--accent); background: var(--surface); color: var(--accent);
  font-family: var(--sans); font-size: 10.5px; font-weight: 700; cursor: pointer;
}
.deferred-clear-btn:hover { background: var(--accent-bg); color: var(--text); }

/* Mode Switcher */
.mode-nav { display: flex; align-items: center; gap: 2px; flex-wrap: wrap; max-width: 100%; }
.mode-tab {
  display: inline-flex; align-items: center; min-height: var(--target-size-min);
  padding: 5px 8px;
  background: transparent; border: none; border-bottom: 2px solid transparent;
  color: var(--muted); font-family: var(--sans); font-size: 12px; font-weight: 600;
  cursor: pointer; white-space: nowrap;
}
.mode-tab:hover { color: var(--text); background: var(--surface-subtle); }
.mode-tab[aria-selected="true"] { color: var(--accent); border-bottom-color: var(--accent); }
.mode-tab[hidden] { display: none; }

/* Right Controls */
.search-wrap { position: relative; display: flex; align-items: center; max-width: 100%; }
.search-input {
  height: 28px; min-height: var(--target-size-min);
  width: min(140px, 100%); max-width: 100%; padding: 0 7px; border-radius: var(--radius-sm);
  border: 1px solid var(--control-border); background: var(--surface); color: var(--text);
  font-size: 11.5px; font-family: var(--sans);
}
.search-input::placeholder { color: var(--subtle-text); }
.match-count {
  font-family: var(--mono); font-size: 10.5px; color: var(--muted);
  background: var(--surface-subtle); border: 1px solid var(--border);
  padding: 2px 5px; border-radius: var(--radius-sm); white-space: nowrap;
}
.ctrl-btn {
  height: 28px; min-height: var(--target-size-min); min-width: var(--target-size-min);
  padding: 0 6px; border-radius: var(--radius-sm);
  border: 1px solid var(--control-border); background: var(--surface); color: var(--text);
  font-size: 11px; font-weight: 600; font-family: var(--sans); cursor: pointer; white-space: nowrap;
}
.ctrl-btn:hover { background: var(--surface-subtle); border-color: var(--control-border-hover); }
.ctrl-btn:disabled { cursor: default; background: var(--dimmed-bg); border-color: var(--dimmed-border); color: var(--dimmed-text); }
#shortcuts-toggle[aria-pressed="true"] {
  border-color: var(--accent); background: var(--accent-soft); color: var(--accent);
}
.zoom-group { display: inline-flex; align-items: center; max-width: 100%; }
.zoom-group .ctrl-btn { border-radius: 0; padding: 0 5px; font-family: var(--mono); font-size: 11px; }
.zoom-group .ctrl-btn + .ctrl-btn { margin-left: -1px; }
.zoom-group .ctrl-btn:first-child { border-radius: var(--radius-sm) 0 0 var(--radius-sm); }
.zoom-group .ctrl-btn:last-child { border-radius: 0 var(--radius-sm) var(--radius-sm) 0; font-family: var(--sans); }
@media (min-width: 1240px) {
  .topbar { flex-wrap: nowrap; gap: 4px; padding: 6px 6px; }
  .topbar-left, .topbar-right { flex-wrap: nowrap; gap: 3px; flex-shrink: 0; }
  .brand-title { font-size: 12.5px; }
  .meta-pill, .incomplete-pill { font-size: 10.5px; padding: 2px 5px; }
  .filter-chip { font-size: 10.5px; padding: 0 5px; gap: 3px; }
  .deferred-pill { font-size: 10.5px; padding: 1px 3px 1px 5px; gap: 4px; }
  .deferred-clear-btn { padding: 0 5px; }
  .mode-nav { flex-wrap: nowrap; gap: 1px; flex-shrink: 0; }
  .mode-tab { padding: 4px 5px; font-size: 11.5px; }
  .search-wrap { width: 78px; flex: 0 0 78px; }
  .search-input { width: 100%; min-width: 0; padding: 0 5px; }
  .match-count { padding: 2px 4px; }
  .ctrl-btn { padding: 0 4px; font-size: 10.5px; }
}
button:focus-visible, input:focus-visible, select:focus-visible, [tabindex]:focus-visible {
  outline: 2px solid var(--focus-ring); outline-offset: 1px; z-index: 2;
}

/* Desktop Split Workspace (resizable sidebar) */
.workspace {
  --sidebar-width: 340px;
  display: grid; grid-template-columns: minmax(320px, 1fr) 8px var(--sidebar-width);
  flex: 1; min-height: 0; overflow: hidden;
}
.splitter {
  cursor: col-resize; background: var(--surface-subtle);
  border-left: 1px solid var(--border);
  display: flex; align-items: center; justify-content: center;
  user-select: none; touch-action: none;
}
.splitter::after {
  content: ""; width: 2px; height: 32px; border-radius: var(--radius-sm);
  background: var(--control-border);
}
.splitter:hover, .splitter.dragging { background: var(--accent-soft); border-left-color: var(--accent); }
.splitter:hover::after, .splitter.dragging::after { background: var(--accent); }
.splitter:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: -2px; }
.canvas-pane {
  position: relative; display: flex; flex-direction: column; min-width: 0; min-height: 0;
  background: var(--bg); overflow: hidden;
}
.hotspot-strip {
  display: flex; align-items: center; flex-wrap: wrap; gap: 6px;
  padding: 6px 14px; background: var(--surface); border-bottom: 1px solid var(--border);
  flex-shrink: 0; max-width: 100%;
}
.hotspot-strip[hidden] { display: none; }
.hotspot-label {
  font-size: 11px; font-weight: 700; color: var(--muted); text-transform: uppercase;
  letter-spacing: 0.03em; white-space: nowrap;
}
.hotspot-list { display: flex; align-items: center; flex-wrap: wrap; gap: 5px; min-width: 0; max-width: 100%; }
.hotspot-chip {
  display: inline-flex; align-items: center; gap: 5px;
  min-height: var(--target-size-min); max-width: 100%; padding: 2px 7px;
  border-radius: var(--radius-sm); border: 1px solid var(--conflict);
  background: var(--conflict-soft); color: var(--conflict-fg);
  font-family: var(--mono); font-size: 11px; font-weight: 600; cursor: pointer;
}
.hotspot-chip:hover { background: var(--conflict-bg); }
.hotspot-chip[aria-pressed="true"] {
  border-width: 2px; border-color: var(--accent-container);
  background: var(--accent-bg); color: var(--text);
}
.hotspot-path { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 220px; }
.hotspot-count {
  padding: 0 5px; border-radius: var(--radius-sm); background: var(--surface);
  border: 1px solid var(--border); color: var(--text); font-size: 10.5px; font-weight: 700; flex-shrink: 0;
}
.view-panel {
  flex: 1; min-height: 0; overflow: auto; position: relative;
  display: flex; flex-direction: column;
}
.view-panel[hidden] { display: none; }

/* Matrix View */
.matrix-toolbar {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 8px 18px 0 18px; flex-shrink: 0;
}
.matrix-toolbar-group { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--muted); }
.matrix-select {
  height: 26px; padding: 0 8px; border-radius: var(--radius-sm);
  border: 1px solid var(--control-border); background: var(--surface); color: var(--text);
  font-size: 11.5px; font-family: var(--sans);
}
.matrix-stage {
  flex: 1; min-height: 0; overflow: auto; padding: 14px 18px 18px 18px;
  display: flex;
}
.matrix-stage.virtual-mode { padding: 12px 16px; }
.matrix-card {
  margin: auto;
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-md);
  padding: 18px 78px 20px 18px; transform-origin: top left;
}
.matrix-compact-wrap { position: relative; padding-top: 106px; padding-left: 176px; }
.matrix-col-headers {
  position: absolute; top: 0; left: 176px; right: 0; height: 106px;
  display: flex; align-items: flex-end;
}
.matrix-col-hdr {
  width: 38px; height: 106px; position: relative; flex-shrink: 0;
  display: flex; align-items: flex-end; justify-content: center;
}
.angled-label {
  position: absolute; bottom: 6px; left: 14px; transform: rotate(-40deg);
  transform-origin: bottom left; white-space: nowrap; max-width: 132px;
  overflow: hidden; text-overflow: ellipsis;
  font-family: var(--mono); font-size: 11px; color: var(--muted);
  background: transparent; border: none; padding: 0; cursor: pointer;
}
.angled-label.highlighted { color: var(--accent); font-weight: 700; }
.angled-label.dimmed, .angled-label.deferred { color: var(--dimmed-muted); }
.angled-label.deferred { text-decoration: line-through; }
.matrix-rows { display: flex; flex-direction: column; border-top: 1px solid var(--border); border-left: 1px solid var(--border); }
.matrix-row { display: flex; align-items: center; position: relative; }
.matrix-row-label {
  width: 176px; margin-left: -176px; padding-right: 10px; height: 38px; line-height: 38px;
  display: block; text-align: right;
  font-family: var(--mono); font-size: 11px; color: var(--muted);
  background: transparent; border: none; cursor: pointer;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.matrix-row-label.highlighted { color: var(--accent); font-weight: 700; }
.matrix-row-label.dimmed, .matrix-row-label.deferred { color: var(--dimmed-muted); }
.matrix-row-label.deferred { text-decoration: line-through; }
.m-cell {
  width: 38px; height: 38px; flex-shrink: 0; padding: 0;
  border: none; border-right: 1px solid var(--border); border-bottom: 1px solid var(--border);
  background: var(--surface); color: var(--subtle-text);
  display: flex; align-items: center; justify-content: center;
  font-family: var(--mono); font-size: 13px; cursor: pointer; position: relative;
}
.m-cell:hover:not(:disabled) { background: var(--surface-hover); }
.m-cell.crosshair { background: var(--surface-subtle); }
.m-cell.selected { background: var(--accent-soft); outline: 2px solid var(--accent-container); outline-offset: -2px; z-index: 1; }
.m-cell.dimmed, .m-cell.deferred { background: var(--dimmed-bg); color: var(--dimmed-muted); }
.m-cell.deferred span { color: var(--dimmed-muted); }
.m-cell:disabled { cursor: default; color: var(--border); }
.m-cell .g-disjoint { color: var(--subtle-text); }
.m-cell .g-overlap { color: var(--overlap); font-weight: 700; }
.m-cell .g-conflict { color: var(--conflict); font-weight: 700; }
.m-cell .g-error { color: var(--conflict); font-weight: 700; }
.m-cell .g-unattempted { color: var(--muted); }
.m-cell .g-self { color: var(--border); }

/* Virtualized Matrix (>32 candidates) */
.vmatrix-shell {
  position: relative; width: 100%; height: 100%; overflow: auto;
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-md);
}
.vmatrix-spacer { position: relative; }
.vmatrix-layer { position: absolute; top: 0; left: 0; }
.vmatrix-cell {
  position: absolute; border: none; border-right: 1px solid var(--border); border-bottom: 1px solid var(--border);
  background: var(--surface); font-family: var(--mono); font-size: 11px;
  display: flex; align-items: center; justify-content: center; cursor: pointer; padding: 0;
}
.vmatrix-cell.crosshair { background: var(--surface-subtle); }
.vmatrix-cell.selected { background: var(--accent-soft); outline: 2px solid var(--accent-container); outline-offset: -2px; z-index: 1; }
.vmatrix-cell.dimmed, .vmatrix-cell.deferred { background: var(--dimmed-bg); color: var(--dimmed-muted); }
.vmatrix-cell.deferred span { color: var(--dimmed-muted); }
.vmatrix-hdr-row {
  position: absolute; left: 0; background: var(--surface); border-right: 1px solid var(--border);
  border-bottom: 1px solid var(--border); font-family: var(--mono); font-size: 10.5px;
  color: var(--muted); padding: 0 6px; display: flex; align-items: center; justify-content: flex-end;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; cursor: pointer; z-index: 3;
}
.vmatrix-hdr-col {
  position: absolute; top: 0; background: var(--surface); border-right: 1px solid var(--border);
  border-bottom: 1px solid var(--border); font-family: var(--mono); font-size: 10px;
  color: var(--muted); display: flex; align-items: center; justify-content: center;
  overflow: hidden; cursor: pointer; z-index: 3;
}
.vmatrix-hdr-row.highlighted, .vmatrix-hdr-col.highlighted { color: var(--accent); font-weight: 700; background: var(--surface-subtle); }
.vmatrix-hdr-row.dimmed, .vmatrix-hdr-col.dimmed, .vmatrix-hdr-row.deferred, .vmatrix-hdr-col.deferred { background: var(--dimmed-bg); color: var(--dimmed-muted); }
.vmatrix-hdr-row.deferred, .vmatrix-hdr-col.deferred { text-decoration: line-through; }
.vmatrix-corner {
  position: absolute; background: var(--surface-subtle);
  border-right: 1px solid var(--border); border-bottom: 1px solid var(--border);
  z-index: 4; pointer-events: none;
}

/* Graph View (Inline SVG) */
.graph-viewport { flex: 1; position: relative; overflow: hidden; cursor: grab; background: var(--bg); }
.graph-viewport.dragging { cursor: grabbing; user-select: none; }
#rehearsal-svg { display: block; width: 100%; height: 100%; }
.g-edge { fill: none; cursor: pointer; }
.g-edge.kind-pair-conflict { stroke: var(--conflict); stroke-width: 2.2; }
.g-edge.kind-group-conflict { stroke: var(--conflict); stroke-width: 2.2; stroke-dasharray: 6 3; }
.g-edge.kind-order-dependent-conflict { stroke: var(--overlap); stroke-width: 2.2; stroke-dasharray: 5 3; }
.g-edge.kind-order-effect { stroke: var(--order-effect); stroke-width: 2; stroke-dasharray: 2 3; }
.g-edge.kind-clean-overlap { stroke: var(--overlap); stroke-width: 1.5; }
.g-edge.kind-error { stroke: var(--conflict); stroke-width: 2; stroke-dasharray: 2 2; }
.g-edge.selected { stroke-width: 3.6; }
.g-edge.dimmed { stroke: var(--dimmed-stroke); stroke-width: 1.2; }
.g-edge.deferred { stroke: var(--dimmed-stroke); stroke-width: 1.2; stroke-dasharray: 4 4; }
.g-node { cursor: pointer; }
.g-node-circle { stroke-width: 2; fill: var(--surface); stroke: var(--accent); }
.g-node.state-rehearsed .g-node-circle { stroke: var(--ok); }
.g-node.state-conflicts-with-base .g-node-circle { fill: var(--conflict-soft); stroke: var(--conflict); }
.g-node.state-unavailable .g-node-circle { fill: var(--surface-subtle); stroke: var(--subtle-text); stroke-dasharray: 3 2; }
.g-node.selected .g-node-circle { stroke: var(--accent); stroke-width: 3.2; fill: var(--accent-bg); }
.g-node.neighbor .g-node-circle { stroke-width: 2.6; }
.g-node.dimmed .g-node-circle, .g-node.deferred .g-node-circle { fill: var(--dimmed-bg); stroke: var(--dimmed-border); }
.g-node.deferred .g-node-circle { stroke-dasharray: 4 3; }
.g-node.dimmed .g-node-label, .g-node.deferred .g-node-label { fill: var(--dimmed-text); }
.g-node.dimmed .g-node-badge, .g-node.deferred .g-node-badge { fill: var(--dimmed-muted); }
.g-node-label { font-family: var(--mono); font-size: 11px; fill: var(--text); pointer-events: none; }
.g-node-badge { font-family: var(--mono); font-size: 9.5px; fill: var(--muted); pointer-events: none; }

/* Waves View */
.waves-scroll { padding: 16px 20px 60px 20px; display: flex; flex-direction: column; gap: 16px; }
.waves-summary-bar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;
  padding: 12px 14px; border-radius: var(--radius-md);
  background: var(--surface); border: 1px solid var(--border);
}
.waves-metrics { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.metric-chip {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
  border-radius: var(--radius-sm); background: var(--surface-subtle); border: 1px solid var(--border);
  font-size: 12px; color: var(--text);
}
.metric-chip strong { font-family: var(--mono); color: var(--accent); }
.waves-note { font-size: 11.5px; color: var(--muted); margin: 0; }
.waves-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; }
.wave-lane {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-md);
  display: flex; flex-direction: column; overflow: hidden;
}
.wave-lane-hdr {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 10px 12px; background: var(--surface-subtle); border-bottom: 1px solid var(--border);
}
.wave-lane-title { font-size: 13px; font-weight: 700; color: var(--text); margin: 0; }
.wave-members { display: flex; flex-direction: column; gap: 6px; padding: 10px; }
.wave-member-btn {
  text-align: left; padding: 8px 10px; border-radius: var(--radius-sm);
  border: 1px solid var(--border); background: var(--bg); color: var(--text);
  cursor: pointer; display: flex; flex-direction: column; gap: 3px;
}
.wave-member-btn:hover { background: var(--surface-hover); border-color: var(--accent); }
.wave-member-btn.selected { border: 2px solid var(--accent); background: var(--accent-soft); }
.wave-member-btn.dimmed, .wave-member-btn.deferred { background: var(--dimmed-bg); border-color: var(--dimmed-border); color: var(--dimmed-text); }
.wave-member-btn.deferred { border-style: dashed; }
.wave-member-btn.dimmed .wave-member-name, .wave-member-btn.deferred .wave-member-name { color: var(--dimmed-text); }
.wave-member-btn.deferred .wave-member-name { text-decoration: line-through; }
.wave-member-btn.dimmed .wave-member-exp, .wave-member-btn.deferred .wave-member-exp { color: var(--dimmed-muted); }
.wave-member-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
.deferred-badge, .preview-badge { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }
.deferred-metric-chip { border-color: var(--accent); background: var(--accent-soft); }
.wave-member-name { font-family: var(--mono); font-size: 12px; font-weight: 600; color: var(--text); word-break: break-all; }
.wave-member-exp { font-size: 11.5px; color: var(--muted); line-height: 1.35; }
.section-card {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-md);
  padding: 12px 14px; display: flex; flex-direction: column; gap: 10px;
}
.section-card h3 { margin: 0; font-size: 13px; font-weight: 700; color: var(--text); }
.callout-list { display: flex; flex-direction: column; gap: 8px; }
.split-callout {
  padding: 9px 11px; border-radius: var(--radius-sm);
  border: 1px solid var(--overlap); background: var(--overlap-soft);
  font-size: 12px; color: var(--text); display: flex; flex-direction: column; gap: 4px;
  cursor: pointer; text-align: left;
}
.split-callout:hover { border-color: var(--accent); }
.split-callout.dimmed, .split-callout.deferred { background: var(--dimmed-bg); border-color: var(--dimmed-border); color: var(--dimmed-text); }
.split-callout.deferred { border-style: dashed; }
.excluded-item {
  padding: 8px 10px; border-radius: var(--radius-sm);
  border: 1px solid var(--conflict); background: var(--conflict-soft);
  font-size: 12px; color: var(--text); display: flex; align-items: center; justify-content: space-between;
  gap: 8px; cursor: pointer; text-align: left;
}
.excluded-item.dimmed, .excluded-item.deferred { background: var(--dimmed-bg); border-color: var(--dimmed-border); color: var(--dimmed-text); }
.excluded-item.deferred { border-style: dashed; }
.group-card {
  padding: 10px 12px; border-radius: var(--radius-sm);
  border: 1px solid var(--border); background: var(--bg);
  display: flex; flex-direction: column; gap: 6px; cursor: pointer; text-align: left;
}
.group-card:hover { border-color: var(--accent); }
.group-card.selected { border: 2px solid var(--accent); background: var(--accent-soft); }
.group-card.dimmed, .group-card.deferred { background: var(--dimmed-bg); border-color: var(--dimmed-border); color: var(--dimmed-text); }
.group-card.deferred { border-style: dashed; }
.order-row {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  font-family: var(--mono); font-size: 11px; padding: 4px 6px;
  border-radius: var(--radius-sm); background: var(--surface); border: 1px solid var(--border);
}

/* Bottom Legend Bar */
.legend-bar {
  flex-shrink: 0; padding: 7px 16px; border-top: 1px solid var(--border);
  background: var(--surface);
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
}
.legend-pill {
  display: inline-flex; align-items: center; flex-wrap: wrap; gap: 6px;
  font-size: 11.5px; color: var(--muted);
}
.legend-btn {
  display: inline-flex; align-items: center; gap: 5px;
  min-height: 24px; padding: 2px 8px; border-radius: var(--radius-sm);
  border: 1px solid var(--control-border); background: var(--surface); color: var(--text);
  font-family: var(--sans); font-size: 11.5px; font-weight: 500; cursor: pointer;
  white-space: nowrap;
}
.legend-btn:hover { background: var(--surface-subtle); border-color: var(--control-border-hover); }
.legend-btn[aria-pressed="true"] {
  border-color: var(--accent); background: var(--accent-bg); color: var(--text); font-weight: 700;
}
.legend-btn[data-legend-key="conflict"][aria-pressed="true"],
.legend-btn[data-legend-key="error"][aria-pressed="true"],
.legend-btn[data-legend-key="pair-conflict"][aria-pressed="true"],
.legend-btn[data-legend-key="group-conflict"][aria-pressed="true"],
.legend-btn[data-legend-key="excluded"][aria-pressed="true"] {
  border-color: var(--conflict); background: var(--conflict-bg); color: var(--conflict-fg);
}
.legend-btn[data-legend-key="clean-overlap"][aria-pressed="true"],
.legend-btn[data-legend-key="order-overlap"][aria-pressed="true"],
.legend-btn[data-legend-key="split"][aria-pressed="true"] {
  border-color: var(--overlap); background: var(--overlap-bg); color: var(--overlap-fg);
}
.legend-btn[data-legend-key="verified"][aria-pressed="true"] {
  border-color: var(--ok); background: var(--ok-bg); color: var(--ok-fg);
}
.legend-btn[data-legend-key="order-effect"][aria-pressed="true"] {
  border-color: var(--order-effect); background: var(--order-effect-bg); color: var(--order-effect);
}
.legend-hint { font-family: var(--mono); font-size: 11px; color: var(--subtle-text); background: var(--bg); padding: 2px 6px; border-radius: var(--radius-sm); }

/* Right Detail Sidebar (resizable) */
.sidebar {
  width: 100%; min-width: 0; background: var(--surface); border-left: 1px solid var(--border);
  display: flex; flex-direction: column; height: 100%; overflow: hidden;
}
.sidebar-hdr {
  padding: 12px 16px; border-bottom: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-shrink: 0;
}
.sidebar-hdr h2 { margin: 0; font-size: 14px; font-weight: 700; color: var(--text); }
.sidebar-body {
  padding: 14px 16px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 14px;
}
.badge {
  display: inline-flex; align-items: center; padding: 2px 8px; border-radius: var(--radius-sm);
  font-size: 11px; font-weight: 600; font-family: var(--mono); white-space: nowrap;
  border: 1px solid var(--border); background: var(--surface-subtle); color: var(--muted);
}
.badge.conflict, .badge.error, .badge.conflicts-with-base {
  background: var(--conflict-bg); border-color: var(--conflict); color: var(--conflict-fg);
}
.badge.overlap, .badge.clean-overlap, .badge.order-dependent-conflict {
  background: var(--overlap-bg); border-color: var(--overlap); color: var(--overlap-fg);
}
.badge.verified, .badge.clean, .badge.clean-disjoint, .badge.rehearsed {
  background: var(--ok-bg); border-color: var(--ok); color: var(--ok-fg);
}
.badge.divergent-trees, .badge.order-effect {
  background: var(--order-effect-bg); border-color: var(--order-effect); color: var(--order-effect);
}
.detail-title { font-family: var(--mono); font-size: 12.5px; font-weight: 700; color: var(--text); word-break: break-all; }
.defer-actions { display: flex; flex-wrap: wrap; gap: 6px; }
.defer-btn {
  min-height: var(--target-size-min); padding: 4px 9px; border-radius: var(--radius-sm);
  border: 1px solid var(--control-border); background: var(--surface); color: var(--text);
  font-family: var(--sans); font-size: 11.5px; font-weight: 600; cursor: pointer;
  max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.defer-btn:hover { background: var(--surface-subtle); border-color: var(--accent); }
.defer-btn[aria-pressed="true"], .defer-btn.is-deferred {
  border-color: var(--accent-container); background: var(--accent-bg); color: var(--text); font-weight: 700;
}
.detail-kv-list { display: flex; flex-direction: column; gap: 6px; }
.detail-kv-row {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 6px 9px; border-radius: var(--radius-sm);
  background: var(--bg); border: 1px solid var(--border); font-family: var(--mono); font-size: 11px;
}
.detail-kv-row .k { color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.detail-kv-row .v { color: var(--text); flex-shrink: 0; }
.cand-jump-btn {
  width: 100%; min-height: var(--target-size-min); cursor: pointer; text-align: left; color: var(--text);
}
.cand-jump-btn .k { color: var(--accent); font-weight: 600; }
.cand-jump-btn:hover { background: var(--surface-hover); border-color: var(--accent); }
.detail-sec { display: flex; flex-direction: column; gap: 6px; }
.detail-sec-hdr { display: flex; align-items: center; justify-content: space-between; font-size: 12px; font-weight: 600; color: var(--text); }
.detail-sec-count { font-family: var(--mono); font-size: 11px; color: var(--muted); }
.path-list {
  border: 1px solid var(--border); border-radius: var(--radius-sm); overflow: hidden;
  display: flex; flex-direction: column;
}
.path-row {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 6px 9px; font-family: var(--mono); font-size: 11px;
  border-top: 1px solid var(--border); background: var(--bg);
}
.path-row:first-child { border-top: none; }
.path-row.conflict-row { background: var(--conflict-soft); }
.path-btn, .neighbor-btn {
  width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 6px 9px; font-family: var(--mono); font-size: 11px; text-align: left;
  border: none; border-top: 1px solid var(--border); background: var(--bg); color: var(--text);
  cursor: pointer;
}
.path-btn:first-child, .neighbor-btn:first-child { border-top: none; }
.path-btn.conflict-row, .neighbor-btn.conflict-row { background: var(--conflict-soft); }
.path-btn:hover, .neighbor-btn:hover { background: var(--surface-hover); }
.path-btn.conflict-row:hover, .neighbor-btn.conflict-row:hover { background: var(--conflict-bg); }
.path-btn[aria-pressed="true"] {
  background: var(--accent-soft); border-left: 3px solid var(--accent-container); padding-left: 6px;
  font-weight: 600;
}
.path-btn.conflict-row[aria-pressed="true"] {
  background: var(--conflict-bg); border-left: 3px solid var(--accent-container); padding-left: 6px;
}
.neighbor-jump-btn {
  width: 100%; min-height: var(--target-size-min); cursor: pointer; text-align: left; color: var(--text);
  border: 1px solid transparent; border-top: 1px solid var(--border);
}
.neighbor-jump-btn:first-child { border-top-color: transparent; }
.neighbor-jump-btn:hover { background: var(--surface-hover); border-color: var(--accent); }
.path-name { color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.path-kind { flex-shrink: 0; color: var(--conflict-fg); font-weight: 600; }
.path-kind.shared { color: var(--overlap-fg); font-weight: 500; }
.context-box {
  padding: 8px 10px; border-radius: var(--radius-sm);
  background: var(--surface-subtle); border: 1px solid var(--border);
  font-size: 12px; color: var(--muted); line-height: 1.45;
}
.cli-footer {
  padding: 12px 16px; border-top: 1px solid var(--border); background: var(--surface);
  display: flex; flex-direction: column; gap: 6px; flex-shrink: 0;
}
.cli-footer-hdr { display: flex; align-items: center; justify-content: space-between; gap: 6px; flex-wrap: wrap; }
.cli-footer-label { font-size: 12px; font-weight: 600; color: var(--text); }
.cli-preview-note { margin: 0; font-size: 11px; color: var(--muted); line-height: 1.35; }
.cli-preview-note[hidden], .preview-badge[hidden] { display: none; }
.cli-box {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 6px 8px; border-radius: var(--radius-sm);
  background: var(--bg); border: 1px solid var(--border);
}
.cli-code {
  font-family: var(--mono); font-size: 11px; color: var(--text);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1;
}
.copy-btn {
  display: inline-flex; align-items: center; justify-content: center;
  min-height: var(--target-size-min); min-width: var(--target-size-min);
  padding: 3px 8px; border-radius: var(--radius-sm);
  border: 1px solid var(--control-border); background: var(--surface); color: var(--text);
  font-size: 11px; font-weight: 600; cursor: pointer; flex-shrink: 0;
}
.copy-btn:hover { background: var(--surface-subtle); }
.copy-btn.copied, .ctrl-btn.copied { border-color: var(--ok); background: var(--ok-bg); color: var(--ok-fg); }

/* Shortcut Dialog & Empty State */
.shortcut-guide {
  position: absolute; top: 14px; right: 14px; width: min(300px, calc(100% - 28px)); z-index: 20;
  max-height: calc(100% - 28px); overflow-y: auto;
  background: var(--surface); border: 2px solid var(--control-border); border-radius: var(--radius-md);
  padding: 12px 14px;
}
.shortcut-guide-hdr { display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; }
.shortcut-guide-hdr h3 { margin: 0; font-size: 13px; color: var(--text); }
.shortcut-list { margin: 0; display: flex; flex-direction: column; gap: 5px; font-size: 12px; }
.shortcut-list div { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.shortcut-list dt { color: var(--text); }
.shortcut-list dd { margin: 0; color: var(--muted); text-align: right; }
kbd {
  font-family: var(--mono); font-size: 11px; padding: 1px 5px; border-radius: var(--radius-sm);
  background: var(--surface-subtle); border: 1px solid var(--border); color: var(--text);
}
.empty-state {
  flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center;
  padding: 32px; text-align: center; color: var(--muted); gap: 8px;
}
.empty-state h2 { margin: 0; font-size: 16px; color: var(--text); }
.empty-state p { margin: 0; font-size: 13px; max-width: 440px; }
.sr-only {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
@media (max-width: 960px) {
  html, body { height: auto; }
  .workspace { grid-template-columns: minmax(0, 1fr); grid-template-rows: auto auto; overflow: visible; }
  .splitter { display: none; }
  .canvas-pane { overflow: visible; min-height: 360px; min-width: 0; }
  .sidebar { width: 100%; min-width: 0; height: auto; overflow: visible; border-left: none; border-top: 1px solid var(--border); }
  .legend-bar { flex-wrap: wrap; }
  .waves-grid { grid-template-columns: minmax(0, 1fr); }
  .wave-lane-hdr, .excluded-item { flex-wrap: wrap; }
  .waves-scroll { padding: 12px 10px 24px 10px; }
}
@media (max-width: 640px) {
  .brand-title { white-space: normal; }
  .meta-pill, .badge { white-space: normal; overflow-wrap: anywhere; }
  .hotspot-strip { padding: 6px 10px; }
  .hotspot-path { max-width: 170px; }
}
@media print {
  html, body { height: auto; overflow: visible; }
  .workspace { display: block; grid-template-columns: 1fr; height: auto; min-height: 0; overflow: visible; }
  .splitter, .topbar-right, .legend-bar, .shortcut-guide, .cli-footer { display: none; }
  .sidebar { width: 100%; border-left: none; border-top: 1px solid var(--border); overflow: visible; height: auto; }
}
"#;

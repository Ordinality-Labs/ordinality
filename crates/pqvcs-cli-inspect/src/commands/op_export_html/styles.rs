//! Flat Cobalt `#2151DA` offline CSS stylesheet for the operation timeline HTML viewer.

pub(super) const CSS: &str = r#"
:root {
  color-scheme: light dark;
  --bg: #f8fafc; --surface: #ffffff; --surface-subtle: #f2f4f6;
  --border: #758396; --control-border: #64748b; --control-border-hover: #475569;
  --text: #0f172a; --desc-text: #334155; --muted: #475569;
  --cobalt: #2151da; --accent: var(--cobalt); --accent-hover: #1a43b8; --focus-ring: #1d4ed8;
  --card-bg: #ffffff; --card-selected-bg: #eff6ff;
  --compare-accent: #0f766e; --compare-bg: #f0fdfa;
  --actor-human-bg: #f2f4f6; --actor-human-fg: #334155; --actor-human-border: #64748b;
  --actor-agent-bg: #eff6ff; --actor-agent-fg: #2151da; --actor-agent-border: #2151da;
  --actor-bridge-bg: #fff7ed; --actor-bridge-fg: #9a3412; --actor-bridge-border: #9a3412;
  --undone-bg: #fef2f2; --undone-fg: #991b1b; --undone-border: #dc2626;
  --delta-add-bg: #f0fdf4; --delta-add-fg: #166534;
  --delta-move-bg: #eff6ff; --delta-move-fg: #1a43b8;
  --delta-del-bg: #fef2f2; --delta-del-fg: #991b1b;
  --copied-bg: #f0fdf4; --copied-fg: #166534; --copied-border: #15803d;
  --rail-spine: #64748b; --rail-link: #9a3412;
  --run-accent-0: #2151da; --run-accent-1: #0369a1; --run-accent-2: #0f766e;
  --run-accent-3: #9a3412; --run-accent-4: #be185d; --run-accent-5: #166534;
  --radius-sm: 2px; --radius-md: 4px; --target-size-min: 24px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
:root[data-theme="light"] { color-scheme: light; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    color-scheme: dark;
    --bg: #0f172a; --surface: #111827; --surface-subtle: #1e293b;
    --border: #71829b; --control-border: #94a3b8; --control-border-hover: #cbd5e1;
    --text: #f8fafc; --desc-text: #cbd5e1; --muted: #cbd5e1;
    --cobalt: #60a5fa; --accent: var(--cobalt); --accent-hover: #93c5fd; --focus-ring: #93c5fd;
    --card-bg: #1e293b; --card-selected-bg: #172554;
    --compare-accent: #5eead4; --compare-bg: #042f2e;
    --actor-human-bg: #1e293b; --actor-human-fg: #cbd5e1; --actor-human-border: #94a3b8;
    --actor-agent-bg: #172554; --actor-agent-fg: #93c5fd; --actor-agent-border: #60a5fa;
    --actor-bridge-bg: #451a03; --actor-bridge-fg: #fcd34d; --actor-bridge-border: #fbbf24;
    --undone-bg: #450a0a; --undone-fg: #fca5a5; --undone-border: #f87171;
    --delta-add-bg: #052e16; --delta-add-fg: #86efac;
    --delta-move-bg: #172554; --delta-move-fg: #93c5fd;
    --delta-del-bg: #450a0a; --delta-del-fg: #fca5a5;
    --copied-bg: #052e16; --copied-fg: #86efac; --copied-border: #4ade80;
    --rail-spine: #94a3b8; --rail-link: #fbbf24;
    --run-accent-0: #93c5fd; --run-accent-1: #7dd3fc; --run-accent-2: #5eead4;
    --run-accent-3: #fbbf24; --run-accent-4: #f9a8d4; --run-accent-5: #86efac;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --bg: #0f172a; --surface: #111827; --surface-subtle: #1e293b;
  --border: #71829b; --control-border: #94a3b8; --control-border-hover: #cbd5e1;
  --text: #f8fafc; --desc-text: #cbd5e1; --muted: #cbd5e1;
  --cobalt: #60a5fa; --accent: var(--cobalt); --accent-hover: #93c5fd; --focus-ring: #93c5fd;
  --card-bg: #1e293b; --card-selected-bg: #172554;
  --compare-accent: #5eead4; --compare-bg: #042f2e;
  --actor-human-bg: #1e293b; --actor-human-fg: #cbd5e1; --actor-human-border: #94a3b8;
  --actor-agent-bg: #172554; --actor-agent-fg: #93c5fd; --actor-agent-border: #60a5fa;
  --actor-bridge-bg: #451a03; --actor-bridge-fg: #fcd34d; --actor-bridge-border: #fbbf24;
  --undone-bg: #450a0a; --undone-fg: #fca5a5; --undone-border: #f87171;
  --delta-add-bg: #052e16; --delta-add-fg: #86efac;
  --delta-move-bg: #172554; --delta-move-fg: #93c5fd;
  --delta-del-bg: #450a0a; --delta-del-fg: #fca5a5;
  --copied-bg: #052e16; --copied-fg: #86efac; --copied-border: #4ade80;
  --rail-spine: #94a3b8; --rail-link: #fbbf24;
  --run-accent-0: #93c5fd; --run-accent-1: #7dd3fc; --run-accent-2: #5eead4;
  --run-accent-3: #fbbf24; --run-accent-4: #f9a8d4; --run-accent-5: #86efac;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text); font-family: var(--sans); }
body { display: flex; flex-direction: column; }
.topbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; min-height: 52px; padding: 8px 16px; background: var(--surface); border-bottom: 1px solid var(--border); flex-wrap: wrap; flex-shrink: 0; }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; flex-wrap: wrap; min-width: 0; max-width: 100%; }
.brand-title { margin: 0; font-size: inherit; font-weight: inherit; line-height: inherit; }
.stats, .match-count { font-size: 12px; font-weight: 500; color: var(--muted); background: var(--surface-subtle); border: 1px solid var(--border); padding: 3px 9px; border-radius: var(--radius-sm); max-width: 100%; overflow-wrap: anywhere; }
.undone-chip { display: inline-flex; align-items: center; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 2px 10px; border-radius: var(--radius-sm); border: 1px solid var(--undone-border); background: var(--undone-bg); color: var(--undone-fg); font-size: 12px; font-weight: 600; font-family: var(--sans); cursor: pointer; }
.undone-chip[aria-pressed="true"] { border-width: 2px; }
.controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; max-width: 100%; }
.controls select, .controls input, .controls button { height: 30px; min-height: var(--target-size-min); min-width: var(--target-size-min); max-width: 100%; border: 1px solid var(--control-border); border-radius: var(--radius-sm); background: var(--surface); color: var(--text); font-size: 12.5px; padding: 0 9px; font-family: var(--sans); }
.controls input { width: min(230px, 100%); max-width: 100%; }
#search-input::placeholder { color: var(--muted); opacity: 1; }
.controls button { cursor: pointer; font-weight: 600; }
.controls button:hover, .controls select:hover { background: var(--surface-subtle); border-color: var(--control-border-hover); }
.controls button.copied { background: var(--copied-bg); color: var(--copied-fg); border-color: var(--copied-border); }
.filter-pill[aria-pressed="true"], #shortcuts-toggle[aria-pressed="true"] { border-color: var(--accent); background: var(--card-selected-bg); color: var(--text); }
@media (min-width: 1240px) {
  .topbar { flex-wrap: nowrap; gap: 6px; padding: 6px 10px; }
  .brand { flex-wrap: nowrap; flex-shrink: 0; gap: 6px; font-size: 13.5px; }
  .brand-title, .stats, .match-count, .undone-chip { white-space: nowrap; flex-shrink: 0; }
  .stats, .match-count, .undone-chip { font-size: 11px; padding: 2px 6px; }
  .controls { flex-wrap: nowrap; gap: 4px; min-width: 0; flex: 1 1 auto; justify-content: flex-end; }
  .controls select, .controls input, .controls button { height: 28px; font-size: 11.5px; }
  .controls select { flex-shrink: 0; max-width: 118px; padding: 0 4px; }
  .controls button { flex-shrink: 0; padding: 0 6px; white-space: nowrap; }
  #search-input { flex: 1 1 110px; width: 130px; min-width: 84px; max-width: 176px; padding: 0 6px; }
}
.controls select:focus-visible, .controls input:focus-visible, .controls button:focus-visible, .undone-chip:focus-visible, .filter-pill:focus-visible, .op-row:focus-visible, .copy-btn:focus-visible, .cli-copy-btn:focus-visible, .link-btn:focus-visible, .run-chip:focus-visible, .range-swap-btn:focus-visible, .range-clear-btn:focus-visible, .compare-pick-btn:focus-visible, #detail-heading:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; }
.workspace { --sidebar-width: 380px; display: grid; grid-template-columns: minmax(0, 1fr) 6px var(--sidebar-width); flex: 1; min-height: 360px; overflow: hidden; }
.splitter { cursor: col-resize; background: var(--surface-subtle); border-left: 1px solid var(--border); display: flex; align-items: center; justify-content: center; user-select: none; }
.splitter::after { content: ""; width: 2px; height: 32px; border-radius: var(--radius-sm); background: var(--control-border); }
.splitter:hover, .splitter.dragging { background: var(--card-selected-bg); border-left-color: var(--accent); }
.splitter:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: -2px; }
.timeline-pane { position: relative; display: flex; flex-direction: column; min-width: 0; min-height: 0; background: var(--bg); }
.timeline-scroll { flex: 1; overflow-y: auto; padding: 14px 16px; }
.timeline-stage { position: relative; display: grid; grid-template-columns: 72px minmax(0, 1fr); gap: 8px; align-items: start; }
.op-rail-svg { display: block; width: 72px; overflow: visible; }
.rail-spine { stroke: var(--rail-spine); stroke-width: 2; fill: none; }
.rail-spine-range, .rail-range-span { stroke: var(--compare-accent); stroke-width: 3; fill: none; }
.rail-link { stroke: var(--rail-link); stroke-width: 1.8; stroke-dasharray: 4 3; fill: none; cursor: pointer; }
.rail-link:hover { stroke: var(--accent); stroke-width: 3; }
.rail-link:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; stroke: var(--focus-ring); stroke-width: 3; }
.rail-link-arrow { fill: var(--rail-link); pointer-events: none; }
.rail-node { cursor: pointer; }
.rail-node:focus-visible { outline: 2px solid transparent; }
.rail-focus-ring { fill: none; stroke: none; pointer-events: none; }
.rail-node:focus-visible .rail-focus-ring { stroke: var(--focus-ring); stroke-width: 2; }
.rail-node:focus-visible .rail-node-shape { stroke: var(--focus-ring); stroke-width: 3; }
.rail-node:hover .rail-node-shape, .rail-node.hovered .rail-node-shape { stroke: var(--accent); stroke-width: 3; }
.rail-compare-ring { fill: var(--compare-bg); stroke: var(--compare-accent); stroke-width: 1.8; stroke-dasharray: 3 2; pointer-events: none; }
.rail-node-human { fill: var(--card-bg); stroke: var(--actor-human-border); stroke-width: 2; }
.rail-node-agent { fill: var(--actor-agent-bg); stroke: var(--actor-agent-border); stroke-width: 2; }
.rail-node-bridge { fill: var(--actor-bridge-bg); stroke: var(--actor-bridge-border); stroke-width: 2; }
.rail-node-undone { fill: var(--undone-bg); stroke: var(--undone-border); stroke-width: 2; stroke-dasharray: 3 2; }
.rail-node-selected { stroke: var(--accent); stroke-width: 3; }
.rail-node-compare { stroke: var(--compare-accent); stroke-width: 3; }
.op-stream { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.op-row { display: flex; flex-direction: column; gap: 4px; width: 100%; text-align: left; padding: 10px 12px; border: 1px solid var(--control-border); border-radius: var(--radius-md); background: var(--card-bg); color: var(--text); cursor: pointer; font-family: var(--sans); }
.op-row:hover, .op-row.hovered { border-color: var(--accent); }
.op-row.selected { border-color: var(--accent); border-width: 2px; background: var(--card-selected-bg); padding: 9px 11px; }
.op-row.is-undone { border-style: dashed; border-color: var(--undone-border); }
.op-row.in-range { border-left: 3px solid var(--compare-accent); padding-left: 10px; }
.op-row.compare { border: 2px dashed var(--compare-accent); background: var(--compare-bg); padding: 9px 11px; }
.op-row-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.op-row-left { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; min-width: 0; }
.op-pos { font-family: var(--mono); font-size: 11.5px; color: var(--muted); font-weight: 600; }
.op-id-short { font-family: var(--mono); font-size: 12.5px; font-weight: 700; color: var(--text); }
.op-time { font-family: var(--mono); font-size: 11.5px; color: var(--muted); }
.op-summary { font-size: 12.5px; color: var(--desc-text); overflow-wrap: anywhere; }
.op-meta-line { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 11.5px; color: var(--muted); }
.badge { display: inline-flex; align-items: center; padding: 1px 7px; border-radius: var(--radius-sm); font-size: 11px; font-family: var(--mono); font-weight: 600; border: 1px solid transparent; }
.badge-type { background: var(--surface-subtle); color: var(--text); border-color: var(--border); }
.badge-human { background: var(--actor-human-bg); color: var(--actor-human-fg); border-color: var(--actor-human-border); }
.badge-agent { background: var(--actor-agent-bg); color: var(--actor-agent-fg); border-color: var(--actor-agent-border); }
.badge-bridge { background: var(--actor-bridge-bg); color: var(--actor-bridge-fg); border-color: var(--actor-bridge-border); }
.badge-undone { background: var(--undone-bg); color: var(--undone-fg); border-color: var(--undone-border); }
.badge-link { background: var(--actor-bridge-bg); color: var(--actor-bridge-fg); border-color: var(--actor-bridge-border); }
.badge-added { background: var(--delta-add-bg); color: var(--delta-add-fg); }
.badge-moved { background: var(--delta-move-bg); color: var(--delta-move-fg); }
.badge-deleted { background: var(--delta-del-bg); color: var(--delta-del-fg); }
.run-chip { display: inline-flex; align-items: center; min-height: var(--target-size-min); padding: 2px 8px; border-radius: var(--radius-sm); border: 1px solid var(--actor-agent-border); background: var(--actor-agent-bg); color: var(--actor-agent-fg); font-family: var(--mono); font-size: 11.5px; font-weight: 600; cursor: pointer; }
.sidebar { background: var(--surface); border-left: 1px solid var(--border); padding: 16px; overflow-y: auto; display: flex; flex-direction: column; gap: 14px; }
.sidebar h2 { margin: 0; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.range-panel { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.range-panel[hidden] { display: none; }
.detail-empty { color: var(--muted); font-size: 13px; line-height: 1.5; }
#detail-body:not(.detail-empty) { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.kv { display: flex; flex-direction: column; gap: 4px; }
.kv-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
.kv-val { font-family: var(--mono); font-size: 12.5px; color: var(--text); word-break: break-all; }
.kv-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.badges { display: flex; flex-wrap: wrap; gap: 6px; }
.copy-btn, .cli-copy-btn, .link-btn { flex-shrink: 0; min-height: var(--target-size-min); min-width: var(--target-size-min); border: 1px solid var(--control-border); border-radius: var(--radius-sm); background: var(--surface); color: var(--text); font-size: 11.5px; font-weight: 600; padding: 2px 8px; cursor: pointer; font-family: var(--sans); }
.copy-btn:hover, .cli-copy-btn:hover, .link-btn:hover { border-color: var(--accent); background: var(--card-selected-bg); }
.copy-btn.copied, .cli-copy-btn.copied, .controls button.copied { background: var(--copied-bg); color: var(--copied-fg); border-color: var(--copied-border); }
.range-banner { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 10px; border-radius: var(--radius-sm); border: 1px solid var(--compare-accent); background: var(--compare-bg); color: var(--text); font-size: 12px; min-width: 0; }
.range-banner-label { font-family: var(--mono); font-weight: 600; flex: 1 1 140px; min-width: 0; overflow-wrap: anywhere; line-height: 1.35; }
.range-banner-actions { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; flex-shrink: 0; }
.range-swap-btn, .range-clear-btn { flex-shrink: 0; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 2px 8px; border-radius: var(--radius-sm); border: 1px solid var(--control-border); background: var(--surface); color: var(--text); font-size: 11.5px; font-weight: 600; font-family: var(--sans); cursor: pointer; }
.range-swap-btn:hover, .range-clear-btn:hover { border-color: var(--accent); background: var(--card-selected-bg); }
.compare-pick-row { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.compare-pick-btn { align-self: flex-start; min-height: var(--target-size-min); min-width: var(--target-size-min); max-width: 100%; padding: 3px 10px; border-radius: var(--radius-sm); border: 1px solid var(--control-border); background: var(--surface); color: var(--text); font-size: 12px; font-weight: 600; font-family: var(--sans); cursor: pointer; }
.compare-pick-btn:hover { border-color: var(--compare-accent); background: var(--compare-bg); }
.compare-pick-btn[aria-pressed="true"] { border-color: var(--compare-accent); border-width: 2px; background: var(--compare-bg); color: var(--text); }
.compare-pick-hint { font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
.compare-pick-hint[hidden] { display: none; }
.range-summary { display: flex; flex-direction: column; gap: 8px; padding: 10px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: var(--surface-subtle); font-size: 12px; min-width: 0; }
.range-summary-title { margin: 0; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.range-summary-pair { font-family: var(--mono); font-size: 11.5px; color: var(--text); overflow-wrap: anywhere; }
.range-summary-stats { display: flex; flex-direction: column; gap: 4px; border-top: 1px solid var(--border); padding-top: 6px; min-width: 0; }
.range-summary-stat { font-family: var(--mono); font-size: 11.5px; color: var(--text); overflow-wrap: anywhere; }
.range-delta-note { font-size: 11px; color: var(--muted); font-style: italic; overflow-wrap: anywhere; }
.detail-list { display: flex; flex-direction: column; gap: 6px; margin: 0; padding: 0; list-style: none; }
.detail-item { background: var(--surface-subtle); border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 6px 8px; font-size: 12px; display: flex; flex-direction: column; gap: 3px; overflow-wrap: anywhere; }
.detail-mono { font-family: var(--mono); font-size: 11.5px; color: var(--text); }
.cli-actions { border-top: 1px solid var(--border); padding-top: 12px; display: flex; flex-direction: column; gap: 8px; }
.cli-actions-title { margin: 0; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
.cli-action-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; background: var(--surface-subtle); border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 5px 8px; }
.cli-cmd { font-family: var(--mono); font-size: 11.5px; color: var(--text); overflow-x: auto; white-space: nowrap; flex: 1; min-width: 0; }
.shortcut-guide { position: absolute; top: 14px; right: 14px; z-index: 10; width: 320px; max-width: calc(100% - 28px); max-height: calc(100% - 28px); overflow-y: auto; background: var(--surface); border: 1px solid var(--control-border); border-radius: var(--radius-md); padding: 12px 14px; color: var(--text); }
.shortcut-guide[hidden] { display: none; }
.shortcut-guide-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
.shortcut-guide-title { margin: 0; font-size: 12.5px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.shortcut-list { margin: 0; display: flex; flex-direction: column; gap: 6px; font-size: 12px; }
.shortcut-list > div { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.shortcut-list dt, .shortcut-list dd { margin: 0; }
.shortcut-list dd { color: var(--muted); text-align: right; }
.shortcut-list kbd { font-family: var(--mono); font-size: 11px; font-weight: 600; color: var(--text); background: var(--surface-subtle); border: 1px solid var(--control-border); border-radius: var(--radius-sm); padding: 1px 5px; }
.empty-state, .empty-filter-state { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 10px; text-align: center; padding: 32px; color: var(--muted); }
.empty-state h2 { margin: 0; color: var(--text); font-size: 18px; }
.empty-filter-state[hidden] { display: none; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
@media (max-width: 900px) {
  html, body { height: auto; min-height: 100%; }
  .workspace { grid-template-columns: 1fr; height: auto; min-height: 100%; overflow: visible; }
  .splitter { display: none; }
  .timeline-stage { grid-template-columns: 44px minmax(0, 1fr); }
  .op-rail-svg { width: 44px; }
  .sidebar { border-left: none; border-top: 1px solid var(--border); min-height: 220px; }
  .shortcut-guide { position: fixed; top: 12px; right: 12px; left: 12px; width: auto; max-width: none; max-height: calc(100vh - 24px); }
}
@media print {
  html, body { height: auto; overflow: visible; }
  .workspace { display: block; height: auto; overflow: visible; }
  .controls, .splitter, .shortcut-guide, .cli-actions { display: none; }
  .sidebar { border-left: none; border-top: 1px solid var(--border); overflow: visible; }
}
"#;

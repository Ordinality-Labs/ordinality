//! Inline CSS stylesheet and vanilla JavaScript for the offline HTML DAG viewer.

pub(super) const CSS: &str = r#"
:root {
  color-scheme: light dark; --bg: #f8fafc; --surface: #ffffff; --surface-subtle: #f2f4f6;
  --border: #758396; --control-border: #64748b; --control-border-hover: #475569;
  --text: #0f172a; --desc-text: #334155; --desc-empty: #526075; --muted: #475569;
  --cobalt: #2151da; --accent: var(--cobalt); --accent-hover: #1a43b8; --focus-ring: #1d4ed8;
  --run-pill-fg: #ffffff;
  --run-accent-0: #2151da; --run-accent-1: #0369a1; --run-accent-2: #0f766e; --run-accent-3: #9a3412; --run-accent-4: #be185d; --run-accent-5: #166534;
  --run-pill-bg-0: #2151da; --run-pill-bg-1: #0369a1; --run-pill-bg-2: #0f766e; --run-pill-bg-3: #9a3412; --run-pill-bg-4: #be185d; --run-pill-bg-5: #166534;
  --lane-color-0: #0284c7; --lane-color-1: #047857; --lane-color-2: #b45309; --lane-color-3: #6d28d9; --lane-color-4: #be123c; --lane-color-5: #0e7490;
  --compare-accent: #0f766e; --compare-bg: #f0fdfa; --legend-bg: #ffffff;
  --card-bg: #ffffff; --card-selected-bg: #eff6ff; --card-link: #64748b;
  --card-dimmed-bg: #f1f5f9; --card-dimmed-border: #64748b; --card-dimmed-text: #334155; --card-dimmed-muted: #475569;
  --card-border-regular: #64748b; --card-border-wc: #15803d; --card-border-conflict: #dc2626; --card-border-agent: #2151da;
  --ref-conflict: #b91c1c; --ref-default: #1a43b8;
  --glyph-wc-bg: #f0fdf4; --glyph-wc-stroke: #166534; --glyph-wc-text: #166534;
  --glyph-conflict-bg: #fef2f2; --glyph-conflict-stroke: #dc2626; --glyph-conflict-text: #991b1b;
  --glyph-agent-bg: #eff6ff; --glyph-agent-stroke: #2151da; --glyph-regular-stroke: #475569;
  --badge-wc-bg: #f0fdf4; --badge-wc-fg: #166534; --badge-conflict-bg: #fef2f2; --badge-conflict-fg: #991b1b;
  --badge-agent-bg: #eff6ff; --badge-agent-fg: #2151da; --badge-agent-border: #2151da; --badge-regular-bg: #f2f4f6; --badge-regular-fg: #334155;
  --badge-branch-bg: #f0fdf4; --badge-branch-fg: #166534; --badge-tag-bg: #fff7ed; --badge-tag-fg: #802a00; --badge-remote-bg: #eff6ff; --badge-remote-fg: #1a43b8;
  --copied-bg: #f0fdf4; --copied-fg: #166534; --copied-border: #15803d;
  --lineage-ancestor: #0f766e; --lineage-ancestor-bg: #f0fdfa; --lineage-descendant: #9a3412; --lineage-descendant-bg: #fff7ed; --range-path: #0369a1; --range-path-bg: #f0f9ff; --range-lca: #6d28d9; --range-lca-bg: #f5f3ff;
  --diff-add-bg: #f0fdf4; --diff-add-fg: #166534; --diff-del-bg: #fef2f2; --diff-del-fg: #991b1b; --diff-hunk-bg: #eff6ff; --diff-hunk-fg: #1a43b8; --syn-kw: #6d28d9; --syn-str: #166534; --syn-com: #475569; --syn-num: #9a3412; --syn-typ: #0369a1;
  --radius-sm: 2px; --radius-md: 4px; --target-size-min: 24px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
} :root[data-theme="light"] { color-scheme: light; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    color-scheme: dark; --bg: #0f172a; --surface: #111827; --surface-subtle: #1e293b;
    --border: #71829b; --control-border: #94a3b8; --control-border-hover: #cbd5e1;
    --text: #f8fafc; --desc-text: #cbd5e1; --desc-empty: #94a3b8; --muted: #cbd5e1;
    --cobalt: #60a5fa; --accent: var(--cobalt); --accent-hover: #93c5fd; --focus-ring: #93c5fd; --run-pill-fg: #0f172a;
    --run-accent-0: #93c5fd; --run-accent-1: #7dd3fc; --run-accent-2: #5eead4; --run-accent-3: #fbbf24; --run-accent-4: #f9a8d4; --run-accent-5: #86efac;
    --run-pill-bg-0: #93c5fd; --run-pill-bg-1: #7dd3fc; --run-pill-bg-2: #5eead4; --run-pill-bg-3: #fbbf24; --run-pill-bg-4: #f9a8d4; --run-pill-bg-5: #86efac;
    --lane-color-0: #38bdf8; --lane-color-1: #34d399; --lane-color-2: #fbbf24; --lane-color-3: #a78bfa; --lane-color-4: #fb7185; --lane-color-5: #22d3ee;
    --compare-accent: #5eead4; --compare-bg: #042f2e; --legend-bg: #111827;
    --card-bg: #1e293b; --card-selected-bg: #172554; --card-link: #94a3b8;
    --card-dimmed-bg: #162032; --card-dimmed-border: #71829b; --card-dimmed-text: #cbd5e1; --card-dimmed-muted: #94a3b8;
    --card-border-regular: #94a3b8; --card-border-wc: #4ade80; --card-border-conflict: #f87171; --card-border-agent: #60a5fa;
    --ref-conflict: #fca5a5; --ref-default: #7dd3fc;
    --glyph-wc-bg: #052e16; --glyph-wc-stroke: #4ade80; --glyph-wc-text: #86efac;
    --glyph-conflict-bg: #450a0a; --glyph-conflict-stroke: #f87171; --glyph-conflict-text: #fca5a5;
    --glyph-agent-bg: #172554; --glyph-agent-stroke: #60a5fa; --glyph-regular-stroke: #94a3b8;
    --badge-wc-bg: #052e16; --badge-wc-fg: #86efac; --badge-conflict-bg: #450a0a; --badge-conflict-fg: #fca5a5;
    --badge-agent-bg: #172554; --badge-agent-fg: #93c5fd; --badge-agent-border: #60a5fa; --badge-regular-bg: #1e293b; --badge-regular-fg: #cbd5e1;
    --badge-branch-bg: #052e16; --badge-branch-fg: #86efac; --badge-tag-bg: #451a03; --badge-tag-fg: #fcd34d; --badge-remote-bg: #0c4a6e; --badge-remote-fg: #7dd3fc;
    --copied-bg: #052e16; --copied-fg: #86efac; --copied-border: #4ade80;
    --lineage-ancestor: #5eead4; --lineage-ancestor-bg: #042f2e; --lineage-descendant: #fbbf24; --lineage-descendant-bg: #451a03; --range-path: #38bdf8; --range-path-bg: #082f49; --range-lca: #c4b5fd; --range-lca-bg: #2e1065;
    --diff-add-bg: #052e16; --diff-add-fg: #86efac; --diff-del-bg: #450a0a; --diff-del-fg: #fca5a5; --diff-hunk-bg: #172554; --diff-hunk-fg: #93c5fd; --syn-kw: #c4b5fd; --syn-str: #86efac; --syn-com: #cbd5e1; --syn-num: #fcd34d; --syn-typ: #7dd3fc;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark; --bg: #0f172a; --surface: #111827; --surface-subtle: #1e293b;
  --border: #71829b; --control-border: #94a3b8; --control-border-hover: #cbd5e1;
  --text: #f8fafc; --desc-text: #cbd5e1; --desc-empty: #94a3b8; --muted: #cbd5e1;
  --cobalt: #60a5fa; --accent: var(--cobalt); --accent-hover: #93c5fd; --focus-ring: #93c5fd; --run-pill-fg: #0f172a;
  --run-accent-0: #93c5fd; --run-accent-1: #7dd3fc; --run-accent-2: #5eead4; --run-accent-3: #fbbf24; --run-accent-4: #f9a8d4; --run-accent-5: #86efac;
  --run-pill-bg-0: #93c5fd; --run-pill-bg-1: #7dd3fc; --run-pill-bg-2: #5eead4; --run-pill-bg-3: #fbbf24; --run-pill-bg-4: #f9a8d4; --run-pill-bg-5: #86efac;
  --lane-color-0: #38bdf8; --lane-color-1: #34d399; --lane-color-2: #fbbf24; --lane-color-3: #a78bfa; --lane-color-4: #fb7185; --lane-color-5: #22d3ee;
  --compare-accent: #5eead4; --compare-bg: #042f2e; --legend-bg: #111827;
  --card-bg: #1e293b; --card-selected-bg: #172554; --card-link: #94a3b8;
  --card-dimmed-bg: #162032; --card-dimmed-border: #71829b; --card-dimmed-text: #cbd5e1; --card-dimmed-muted: #94a3b8;
  --card-border-regular: #94a3b8; --card-border-wc: #4ade80; --card-border-conflict: #f87171; --card-border-agent: #60a5fa;
  --ref-conflict: #fca5a5; --ref-default: #7dd3fc;
  --glyph-wc-bg: #052e16; --glyph-wc-stroke: #4ade80; --glyph-wc-text: #86efac;
  --glyph-conflict-bg: #450a0a; --glyph-conflict-stroke: #f87171; --glyph-conflict-text: #fca5a5;
  --glyph-agent-bg: #172554; --glyph-agent-stroke: #60a5fa; --glyph-regular-stroke: #94a3b8;
  --badge-wc-bg: #052e16; --badge-wc-fg: #86efac; --badge-conflict-bg: #450a0a; --badge-conflict-fg: #fca5a5;
  --badge-agent-bg: #172554; --badge-agent-fg: #93c5fd; --badge-agent-border: #60a5fa; --badge-regular-bg: #1e293b; --badge-regular-fg: #cbd5e1;
  --badge-branch-bg: #052e16; --badge-branch-fg: #86efac; --badge-tag-bg: #451a03; --badge-tag-fg: #fcd34d; --badge-remote-bg: #0c4a6e; --badge-remote-fg: #7dd3fc;
  --copied-bg: #052e16; --copied-fg: #86efac; --copied-border: #4ade80;
  --lineage-ancestor: #5eead4; --lineage-ancestor-bg: #042f2e; --lineage-descendant: #fbbf24; --lineage-descendant-bg: #451a03; --range-path: #38bdf8; --range-path-bg: #082f49; --range-lca: #c4b5fd; --range-lca-bg: #2e1065;
  --diff-add-bg: #052e16; --diff-add-fg: #86efac; --diff-del-bg: #450a0a; --diff-del-fg: #fca5a5; --diff-hunk-bg: #172554; --diff-hunk-fg: #93c5fd; --syn-kw: #c4b5fd; --syn-str: #86efac; --syn-com: #cbd5e1; --syn-num: #fcd34d; --syn-typ: #7dd3fc;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text); font-family: var(--sans); }
body { display: flex; flex-direction: column; }
.topbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; min-height: 52px; padding: 8px 16px; background: var(--surface); border-bottom: 1px solid var(--border); flex-wrap: wrap; flex-shrink: 0; }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; flex-wrap: wrap; min-width: 0; max-width: 100%; }
.brand-title { margin: 0; font-size: inherit; font-weight: inherit; line-height: inherit; }
.stats, .match-count {
  font-size: 12px; font-weight: 500; color: var(--muted); background: var(--surface-subtle);
  border: 1px solid var(--border); padding: 3px 9px; border-radius: var(--radius-sm);
  max-width: 100%; overflow-wrap: anywhere;
}
.conflict-chip { display: inline-flex; align-items: center; gap: 6px; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 2px 10px; border-radius: var(--radius-sm); border: 1px solid var(--card-border-conflict); background: var(--badge-conflict-bg); color: var(--badge-conflict-fg); font-size: 12px; font-weight: 600; font-family: var(--sans); cursor: pointer; white-space: nowrap; }
.conflict-chip:hover { border-color: var(--text); }
.conflict-chip[aria-pressed="true"] { border-width: 2px; border-color: var(--card-border-conflict); background: var(--badge-conflict-bg); color: var(--badge-conflict-fg); }
.controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; max-width: 100%; }
.controls select, .controls input, .controls button { height: 30px; min-height: var(--target-size-min); min-width: var(--target-size-min); max-width: 100%; border: 1px solid var(--control-border); border-radius: var(--radius-sm); background: var(--surface); color: var(--text); font-size: 12.5px; padding: 0 10px; font-family: var(--sans); }
.controls input { width: min(230px, 100%); max-width: 100%; } #search-input::placeholder { color: var(--muted); opacity: 1; }
.controls button { cursor: pointer; font-weight: 600; }
.controls button:hover, .controls select:hover { background: var(--surface-subtle); border-color: var(--control-border-hover); }
.zoom-group { display: inline-flex; align-items: center; flex-shrink: 0; }
.zoom-group button { border-radius: 0; padding: 0 7px; } .zoom-group button + button { border-left: 0; }
.zoom-group button:first-child { border-radius: var(--radius-sm) 0 0 var(--radius-sm); } .zoom-group button:last-child { border-radius: 0 var(--radius-sm) var(--radius-sm) 0; }
.zoom-group button:focus-visible { position: relative; z-index: 1; }
#shortcuts-toggle[aria-pressed="true"] { border-color: var(--accent); background: var(--card-selected-bg); }
@media (min-width: 1240px) {
  .topbar { flex-wrap: nowrap; gap: 8px; padding: 6px 14px; } .brand { flex-wrap: nowrap; flex-shrink: 0; gap: 8px; }
  .brand-title, .stats, .match-count { white-space: nowrap; } .controls { flex-wrap: nowrap; gap: 6px; min-width: 0; flex: 0 1 auto; }
  .controls select { max-width: 132px; padding: 0 6px; } .controls button { padding: 0 8px; }
  #search-input { flex: 1 1 150px; width: 170px; min-width: 120px; max-width: 210px; }
}
.workspace { --sidebar-width: 360px; display: grid; grid-template-columns: minmax(0, 1fr) 6px var(--sidebar-width); flex: 1; min-height: 360px; overflow: hidden; }
.viewport { position: relative; display: flex; flex-direction: column; overflow: hidden; background: var(--bg); min-width: 0; min-height: 0; }
.viewport.dragging, .viewport.dragging #dag-svg { cursor: grabbing; user-select: none; }
#dag-svg { display: block; width: 100%; height: 100%; }
.viewport > #dag-svg { flex: 1 1 0; min-height: 0; cursor: grab; }
.splitter { cursor: col-resize; background: var(--surface-subtle); border-left: 1px solid var(--border); display: flex; align-items: center; justify-content: center; user-select: none; }
.splitter::after { content: ""; width: 2px; height: 32px; border-radius: var(--radius-sm); background: var(--control-border); }
.splitter:hover, .splitter.dragging { background: var(--card-selected-bg); border-left-color: var(--accent); }
.splitter:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: -2px; }
.card-link { stroke: var(--card-link); }
.glyph-wc { fill: var(--glyph-wc-bg); stroke: var(--glyph-wc-stroke); } .glyph-text-wc { fill: var(--glyph-wc-text); }
.glyph-conflict { fill: var(--glyph-conflict-bg); stroke: var(--glyph-conflict-stroke); } .glyph-text-conflict { fill: var(--glyph-conflict-text); }
.glyph-agent { fill: var(--glyph-agent-bg); } .glyph-regular { fill: var(--card-bg); } .node-focus-ring { fill: none; stroke: none; pointer-events: none; }
.node-card { fill: var(--card-bg); stroke: var(--card-border-regular); } .dag-node.kind-working-copy .node-card { stroke: var(--card-border-wc); }
.dag-node.kind-conflicted .node-card { stroke: var(--card-border-conflict); } .dag-node.kind-agent .node-card { stroke: var(--card-border-agent); } .dag-node.kind-regular .node-card { stroke: var(--card-border-regular); }
.run-cluster-frame.run-accent-0, .dag-edge.run-accent-0, .node-glyph.run-accent-0 { stroke: var(--run-accent-0); } .run-cluster-frame.run-accent-1, .dag-edge.run-accent-1, .node-glyph.run-accent-1 { stroke: var(--run-accent-1); }
.run-cluster-frame.run-accent-2, .dag-edge.run-accent-2, .node-glyph.run-accent-2 { stroke: var(--run-accent-2); } .run-cluster-frame.run-accent-3, .dag-edge.run-accent-3, .node-glyph.run-accent-3 { stroke: var(--run-accent-3); }
.run-cluster-frame.run-accent-4, .dag-edge.run-accent-4, .node-glyph.run-accent-4 { stroke: var(--run-accent-4); } .run-cluster-frame.run-accent-5, .dag-edge.run-accent-5, .node-glyph.run-accent-5 { stroke: var(--run-accent-5); }
.dag-edge.lane-color-0, .node-glyph.lane-color-0 { stroke: var(--lane-color-0); } .dag-edge.lane-color-1, .node-glyph.lane-color-1 { stroke: var(--lane-color-1); }
.dag-edge.lane-color-2, .node-glyph.lane-color-2 { stroke: var(--lane-color-2); } .dag-edge.lane-color-3, .node-glyph.lane-color-3 { stroke: var(--lane-color-3); }
.dag-edge.lane-color-4, .node-glyph.lane-color-4 { stroke: var(--lane-color-4); } .dag-edge.lane-color-5, .node-glyph.lane-color-5 { stroke: var(--lane-color-5); }
.glyph-dot.run-accent-0 { fill: var(--run-accent-0); } .glyph-dot.run-accent-1 { fill: var(--run-accent-1); }
.glyph-dot.run-accent-2 { fill: var(--run-accent-2); } .glyph-dot.run-accent-3 { fill: var(--run-accent-3); }
.glyph-dot.run-accent-4 { fill: var(--run-accent-4); } .glyph-dot.run-accent-5 { fill: var(--run-accent-5); }
.glyph-dot.lane-color-0 { fill: var(--lane-color-0); } .glyph-dot.lane-color-1 { fill: var(--lane-color-1); }
.glyph-dot.lane-color-2 { fill: var(--lane-color-2); } .glyph-dot.lane-color-3 { fill: var(--lane-color-3); }
.glyph-dot.lane-color-4 { fill: var(--lane-color-4); } .glyph-dot.lane-color-5 { fill: var(--lane-color-5); }
.run-cluster-pill { cursor: pointer; user-select: none; }
.run-cluster-pill:focus-visible { outline: 2px solid transparent; }
.run-cluster-pill:focus-visible .run-cluster-pill-bg { stroke: var(--focus-ring); stroke-width: 2; }
.run-cluster-pill[aria-pressed="true"] .run-cluster-pill-bg { stroke: var(--text); stroke-width: 2; }
.run-cluster-pill.run-accent-0 { fill: var(--run-pill-bg-0); } .run-cluster-pill.run-accent-1 { fill: var(--run-pill-bg-1); }
.run-cluster-pill.run-accent-2 { fill: var(--run-pill-bg-2); } .run-cluster-pill.run-accent-3 { fill: var(--run-pill-bg-3); }
.run-cluster-pill.run-accent-4 { fill: var(--run-pill-bg-4); } .run-cluster-pill.run-accent-5 { fill: var(--run-pill-bg-5); }
.run-cluster-pill-text { fill: var(--run-pill-fg); }
.card-change { fill: var(--text); } .card-rev { fill: var(--muted); }
.card-refs-conflict { fill: var(--ref-conflict); } .card-refs-agent { fill: var(--badge-agent-fg); } .card-refs-default { fill: var(--ref-default); }
.card-refs.run-accent-0 { fill: var(--run-accent-0); } .card-refs.run-accent-1 { fill: var(--run-accent-1); }
.card-refs.run-accent-2 { fill: var(--run-accent-2); } .card-refs.run-accent-3 { fill: var(--run-accent-3); }
.card-refs.run-accent-4 { fill: var(--run-accent-4); } .card-refs.run-accent-5 { fill: var(--run-accent-5); }
.card-desc { fill: var(--desc-text); } .card-desc-empty { fill: var(--desc-empty); }
.dag-node { cursor: pointer; user-select: none; }
.dag-node:hover .node-card { stroke: var(--accent); stroke-width: 2; }
.dag-node.selected .node-card { stroke: var(--accent); stroke-width: 2.4; fill: var(--card-selected-bg); }
.dag-node.lineage-ancestor .node-card { stroke: var(--lineage-ancestor); stroke-width: 2; fill: var(--lineage-ancestor-bg); }
.dag-node.lineage-descendant .node-card { stroke: var(--lineage-descendant); stroke-width: 2; fill: var(--lineage-descendant-bg); }
.dag-node.range-path .node-card { stroke: var(--range-path); stroke-width: 2; fill: var(--range-path-bg); } .dag-node.range-lca .node-card { stroke: var(--range-lca); stroke-width: 2.4; fill: var(--range-lca-bg); }
.dag-edge.lineage-ancestor { stroke: var(--lineage-ancestor); stroke-width: 3; } .dag-edge.lineage-descendant { stroke: var(--lineage-descendant); stroke-width: 3; } .dag-edge.range-path { stroke: var(--range-path); stroke-width: 3; }
.dag-edge.lineage-dimmed { opacity: 0.22; }
.dag-node.lineage-dimmed .node-card, .dag-node.dimmed .node-card { fill: var(--card-dimmed-bg); stroke: var(--card-dimmed-border); }
.dag-node.dimmed .node-card { stroke-dasharray: 4 3; }
.dag-node.lineage-dimmed .card-change, .dag-node.dimmed .card-change, .dag-node.lineage-dimmed .glyph-text, .dag-node.dimmed .glyph-text { fill: var(--card-dimmed-text); }
.dag-node.lineage-dimmed .card-rev, .dag-node.dimmed .card-rev, .dag-node.lineage-dimmed .card-desc, .dag-node.dimmed .card-desc, .dag-node.lineage-dimmed .card-desc-empty, .dag-node.dimmed .card-desc-empty, .dag-node.lineage-dimmed .card-refs, .dag-node.dimmed .card-refs { fill: var(--card-dimmed-muted); }
.dag-node.lineage-dimmed .node-glyph, .dag-node.dimmed .node-glyph { fill: var(--card-dimmed-bg); stroke: var(--card-dimmed-border); }
.dag-node.lineage-dimmed .glyph-dot, .dag-node.dimmed .glyph-dot { fill: var(--card-dimmed-border); }
.dag-node.lineage-dimmed:hover .node-card, .dag-node.dimmed:hover .node-card { fill: var(--card-bg); stroke: var(--accent); stroke-width: 2; }
.dag-node.lineage-dimmed:focus-visible .node-card, .dag-node.dimmed:focus-visible .node-card { fill: var(--card-bg); stroke: var(--focus-ring); stroke-width: 2.4; }
.dag-node.lineage-dimmed:hover .card-change, .dag-node.dimmed:hover .card-change, .dag-node.lineage-dimmed:focus-visible .card-change, .dag-node.dimmed:focus-visible .card-change, .dag-node.lineage-dimmed:hover .glyph-text, .dag-node.dimmed:hover .glyph-text, .dag-node.lineage-dimmed:focus-visible .glyph-text, .dag-node.dimmed:focus-visible .glyph-text { fill: var(--text); }
.dag-node.lineage-dimmed:hover .card-rev, .dag-node.dimmed:hover .card-rev, .dag-node.lineage-dimmed:focus-visible .card-rev, .dag-node.dimmed:focus-visible .card-rev, .dag-node.lineage-dimmed:hover .card-refs, .dag-node.dimmed:hover .card-refs, .dag-node.lineage-dimmed:focus-visible .card-refs, .dag-node.dimmed:focus-visible .card-refs { fill: var(--muted); }
.dag-node.lineage-dimmed:hover .card-desc, .dag-node.dimmed:hover .card-desc, .dag-node.lineage-dimmed:focus-visible .card-desc, .dag-node.dimmed:focus-visible .card-desc { fill: var(--desc-text); }
.dag-node.lineage-dimmed:hover .card-desc-empty, .dag-node.dimmed:hover .card-desc-empty, .dag-node.lineage-dimmed:focus-visible .card-desc-empty, .dag-node.dimmed:focus-visible .card-desc-empty { fill: var(--desc-empty); }
.dag-node.compare .node-card { stroke: var(--compare-accent); stroke-width: 2.4; stroke-dasharray: 6 3; fill: var(--compare-bg); }
.dag-node:focus-visible { outline: 2px solid transparent; }
.dag-node:focus-visible .node-card { stroke: var(--focus-ring); stroke-width: 2.4; }
.dag-node:focus-visible .node-focus-ring { stroke: var(--focus-ring); stroke-width: 2; }
.controls select:focus-visible, .controls input:focus-visible, .controls button:focus-visible, .conflict-chip:focus-visible, .legend-btn:focus-visible, .filter-pill:focus-visible, .range-clear-btn:focus-visible, .range-swap-btn:focus-visible, .compare-pick-btn:focus-visible, .copy-btn:focus-visible, .copy-patch-btn:focus-visible, .patch-expand-btn:focus-visible, .parent-btn:focus-visible, .file-btn:focus-visible, .file-patch-toggle:focus-visible, .bulk-diff-btn:focus-visible, .badge.run:focus-visible, .cli-copy-btn:focus-visible, .cli-cmd:focus-visible, .range-delta-list:focus-visible, #detail-heading:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; }
.dag-edge.dimmed, .run-cluster.dimmed { opacity: 0.14; }
.legend { flex-shrink: 0; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; background: var(--legend-bg); border-top: 1px solid var(--border); padding: 6px 14px; font-size: 11.5px; color: var(--text); }
.legend-btn { display: inline-flex; align-items: center; gap: 6px; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 2px 8px; border-radius: var(--radius-sm); border: 1px solid var(--control-border); background: var(--surface); color: var(--text); font-size: 11.5px; font-weight: 500; font-family: var(--sans); cursor: pointer; }
.legend-btn:hover { background: var(--surface-subtle); border-color: var(--control-border-hover); }
.legend-btn[aria-pressed="true"] { border-color: var(--accent); background: var(--card-selected-bg); color: var(--text); font-weight: 600; }
.legend-btn[data-kind="conflicted"][aria-pressed="true"] { border-color: var(--card-border-conflict); background: var(--badge-conflict-bg); color: var(--badge-conflict-fg); }
.dot { width: 10px; height: 10px; border-radius: var(--radius-sm); display: inline-block; } .dot.wc { background: var(--glyph-wc-bg); border: 2px solid var(--glyph-wc-stroke); }
.dot.agent { background: var(--glyph-agent-bg); border: 2px solid var(--glyph-agent-stroke); border-radius: var(--radius-sm); transform: rotate(45deg); }
.dot.conflict { background: var(--glyph-conflict-bg); border: 2px solid var(--glyph-conflict-stroke); } .dot.regular { background: var(--card-bg); border: 2px solid var(--glyph-regular-stroke); }
.sidebar { background: var(--surface); border-left: 1px solid var(--border); padding: 16px; overflow-y: auto; display: flex; flex-direction: column; gap: 14px; }
.sidebar h2 { margin: 0; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); } .detail-empty { color: var(--muted); font-size: 13px; line-height: 1.5; }
.kv { display: flex; flex-direction: column; gap: 4px; } .kv-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; } .kv-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
.kv-val { font-family: var(--mono); font-size: 13px; color: var(--text); word-break: break-all; } .kv-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.copy-btn { flex-shrink: 0; min-height: var(--target-size-min); min-width: var(--target-size-min); border: 1px solid var(--control-border); border-radius: var(--radius-sm); background: var(--surface); color: var(--text); font-size: 11.5px; font-weight: 600; padding: 2px 8px; cursor: pointer; font-family: var(--sans); }
.copy-btn:hover { border-color: var(--accent); background: var(--card-selected-bg); } .copy-btn.copied, .controls button.copied { background: var(--copied-bg); color: var(--copied-fg); border-color: var(--copied-border); }
.badges { display: flex; flex-wrap: wrap; gap: 6px; } .badge { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: var(--radius-sm); font-size: 11.5px; font-family: var(--mono); font-weight: 600; }
.badge.kind-working-copy { background: var(--badge-wc-bg); color: var(--badge-wc-fg); } .badge.kind-conflicted { background: var(--badge-conflict-bg); color: var(--badge-conflict-fg); }
.badge.kind-agent, .badge.op-type { background: var(--badge-agent-bg); color: var(--badge-agent-fg); border: 1px solid var(--badge-agent-border); } .badge.kind-regular { background: var(--badge-regular-bg); color: var(--badge-regular-fg); }
.badge.branch { background: var(--badge-branch-bg); color: var(--badge-branch-fg); } .badge.tag { background: var(--badge-tag-bg); color: var(--badge-tag-fg); }
.badge.op-tag { background: var(--badge-tag-bg); color: var(--badge-tag-fg); border: 1px solid var(--control-border); } .badge.remote { background: var(--badge-remote-bg); color: var(--badge-remote-fg); }
.filter-pill { display: inline-flex; align-items: center; gap: 6px; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 3px 9px; border-radius: var(--radius-sm); border: 1px solid var(--control-border); background: var(--surface); color: var(--text); font-family: var(--mono); font-size: 11.5px; font-weight: 600; cursor: pointer; text-align: left; max-width: 100%; word-break: break-all; }
.filter-pill:hover { border-color: var(--accent); background: var(--card-selected-bg); } .filter-pill[aria-pressed="true"] { border-color: var(--accent); border-width: 2px; }
.badge.branch.filter-pill { background: var(--badge-branch-bg); color: var(--badge-branch-fg); border-color: var(--control-border); } .badge.tag.filter-pill { background: var(--badge-tag-bg); color: var(--badge-tag-fg); border-color: var(--control-border); }
.badge.remote.filter-pill { background: var(--badge-remote-bg); color: var(--badge-remote-fg); border-color: var(--control-border); } .badge.op-type.filter-pill { background: var(--badge-agent-bg); color: var(--badge-agent-fg); border-color: var(--badge-agent-border); }
.badge.op-tag.filter-pill { background: var(--badge-tag-bg); color: var(--badge-tag-fg); border-color: var(--control-border); } .badge.kind-working-copy.filter-pill { background: var(--badge-wc-bg); color: var(--badge-wc-fg); border-color: var(--card-border-wc); }
.badge.kind-conflicted.filter-pill { background: var(--badge-conflict-bg); color: var(--badge-conflict-fg); border-color: var(--card-border-conflict); } .badge.kind-agent.filter-pill { background: var(--badge-agent-bg); color: var(--badge-agent-fg); border-color: var(--badge-agent-border); } .badge.kind-regular.filter-pill { background: var(--badge-regular-bg); color: var(--badge-regular-fg); border-color: var(--control-border); }
.range-banner { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 10px; border-radius: var(--radius-sm); border: 1px solid var(--compare-accent); background: var(--compare-bg); color: var(--text); font-size: 12px; }
.range-banner-label { font-family: var(--mono); font-weight: 600; flex: 1 1 180px; min-width: 0; overflow-wrap: anywhere; line-height: 1.35; } .range-banner-actions { display: inline-flex; align-items: center; gap: 6px; flex-shrink: 0; }
.range-clear-btn, .range-swap-btn { flex-shrink: 0; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 2px 8px; border-radius: var(--radius-sm); border: 1px solid var(--control-border); background: var(--surface); color: var(--text); font-size: 11.5px; font-weight: 600; cursor: pointer; }
.range-clear-btn:hover, .range-swap-btn:hover { border-color: var(--accent); background: var(--card-selected-bg); }
.range-summary { display: flex; flex-direction: column; gap: 6px; padding: 8px 10px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: var(--surface-subtle); font-size: 11.5px; }
.range-summary-title { font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); } .range-summary-vs { color: var(--muted); font-family: var(--sans); font-weight: 600; }
.range-summary-pair { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-family: var(--mono); color: var(--text); word-break: break-all; } .range-summary-counts { font-family: var(--mono); font-size: 11px; color: var(--muted); border-top: 1px solid var(--border); padding-top: 6px; } .range-topology { display: flex; flex-direction: column; gap: 5px; border-top: 1px solid var(--border); padding-top: 6px; } .range-topology-status { font-size: 11.5px; font-weight: 600; color: var(--text); } .range-lca-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; } .range-lca-label { font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.range-delta-note { font-size: 11px; color: var(--muted); font-style: italic; } .range-delta-list { display: flex; flex-direction: column; gap: 4px; max-height: 160px; overflow-y: auto; border-top: 1px solid var(--border); padding-top: 6px; }
.range-delta-row { display: flex; align-items: center; gap: 6px; font-family: var(--mono); font-size: 11px; color: var(--text); overflow-wrap: anywhere; } .range-delta-tag { flex-shrink: 0; padding: 1px 5px; border-radius: var(--radius-sm); font-size: 10px; font-weight: 700; }
.range-delta-shared { background: var(--badge-remote-bg); color: var(--badge-remote-fg); } .range-delta-only-a { background: var(--badge-conflict-bg); color: var(--badge-conflict-fg); } .range-delta-only-b { background: var(--badge-branch-bg); color: var(--badge-branch-fg); }
.compare-pick-row { display: flex; flex-direction: column; gap: 6px; }
.compare-pick-btn { align-self: flex-start; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 3px 10px; border-radius: var(--radius-sm); border: 1px solid var(--control-border); background: var(--surface); color: var(--text); font-size: 12px; font-weight: 600; font-family: var(--sans); cursor: pointer; }
.compare-pick-btn:hover { border-color: var(--compare-accent); background: var(--compare-bg); }
.compare-pick-btn[aria-pressed="true"] { border-color: var(--compare-accent); border-width: 2px; background: var(--compare-bg); color: var(--text); }
.compare-pick-hint { font-size: 12px; color: var(--muted); }
.compare-pick-hint[hidden] { display: none; }
.badge.run { min-height: var(--target-size-min); min-width: var(--target-size-min); background: var(--surface); color: var(--badge-agent-fg); cursor: pointer; border: 1px solid var(--control-border); padding: 4px 9px; }
.badge.run:hover, .badge.run[aria-pressed="true"] { border-color: var(--accent); background: var(--card-selected-bg); }
.badge.run[aria-pressed="true"] { border-width: 2px; }
.desc-box { background: var(--surface-subtle); border: 1px solid var(--border); border-radius: var(--radius-md); padding: 10px; font-size: 13px; line-height: 1.5; white-space: pre-wrap; word-break: break-word; margin: 0; color: var(--text); }
.parent-btn { display: inline-flex; align-items: center; gap: 6px; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 4px 9px; border-radius: var(--radius-sm); border: 1px solid var(--control-border); background: var(--surface); color: var(--text); cursor: pointer; font-family: var(--mono); font-size: 12px; }
.parent-btn:hover { border-color: var(--accent); background: var(--card-selected-bg); }
.changed-files-list { display: flex; flex-direction: column; gap: 6px; }
.file-item { display: flex; flex-direction: column; background: var(--surface-subtle); border: 1px solid var(--border); border-radius: var(--radius-sm); overflow: hidden; }
.file-row { display: flex; align-items: center; gap: 6px; padding: 3px 6px; }
.file-status { min-width: 20px; justify-content: center; padding: 2px 5px; } .file-status-A { background: var(--badge-branch-bg); color: var(--badge-branch-fg); }
.file-status-M { background: var(--badge-remote-bg); color: var(--badge-remote-fg); } .file-status-D { background: var(--badge-conflict-bg); color: var(--badge-conflict-fg); } .file-status-C { background: var(--badge-tag-bg); color: var(--badge-tag-fg); }
.file-btn { flex: 1; min-width: var(--target-size-min); min-height: var(--target-size-min); text-align: left; border: 1px solid transparent; border-radius: var(--radius-sm); background: transparent; color: var(--text); font-family: var(--mono); font-size: 11.5px; padding: 2px 4px; cursor: pointer; overflow-wrap: anywhere; }
.file-btn:hover, .file-btn[aria-pressed="true"] { border-color: var(--accent); background: var(--card-selected-bg); } .file-btn[aria-pressed="true"] { font-weight: 600; } .file-stat { font-family: var(--mono); font-size: 11px; color: var(--muted); white-space: nowrap; }
.file-patch-toggle { flex-shrink: 0; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 2px 7px; border: 1px solid var(--control-border); border-radius: var(--radius-sm); background: var(--surface); color: var(--text); font-size: 11px; font-weight: 600; font-family: var(--sans); cursor: pointer; }
.file-patch-toggle:hover, .file-patch-toggle[aria-expanded="true"] { border-color: var(--accent); background: var(--card-selected-bg); } .bulk-diff-btn { flex-shrink: 0; min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 2px 8px; border: 1px solid var(--control-border); border-radius: var(--radius-sm); background: var(--surface); color: var(--text); font-size: 11px; font-weight: 600; font-family: var(--sans); cursor: pointer; max-width: 100%; } .bulk-diff-btn:hover, .bulk-diff-btn[aria-expanded="true"] { border-color: var(--accent); background: var(--card-selected-bg); }
.file-patch { border-top: 1px solid var(--border); background: var(--surface); font-family: var(--mono); font-size: 11px; line-height: 1.45; max-height: 260px; overflow: auto; } .file-patch.expanded { max-height: 480px; }
.file-patch-bar { display: flex; align-items: center; justify-content: flex-end; gap: 6px; padding: 4px 6px; background: var(--surface-subtle); border-bottom: 1px solid var(--border); position: sticky; top: 0; left: 0; }
.copy-patch-btn, .patch-expand-btn { min-height: var(--target-size-min); min-width: var(--target-size-min); padding: 2px 7px; border: 1px solid var(--control-border); border-radius: var(--radius-sm); background: var(--surface); color: var(--text); font-size: 11px; font-weight: 600; font-family: var(--sans); cursor: pointer; }
.copy-patch-btn:hover, .patch-expand-btn:hover, .patch-expand-btn[aria-pressed="true"] { border-color: var(--accent); background: var(--card-selected-bg); } .copy-patch-btn.copied { background: var(--copied-bg); color: var(--copied-fg); border-color: var(--copied-border); }
.file-patch[hidden] { display: none; } .diff-line { padding: 1px 8px; white-space: pre; }
.diff-add { background: var(--diff-add-bg); color: var(--diff-add-fg); } .diff-del { background: var(--diff-del-bg); color: var(--diff-del-fg); }
.diff-hunk { background: var(--diff-hunk-bg); color: var(--diff-hunk-fg); font-weight: 600; } .diff-meta { color: var(--muted); } .diff-ctx { color: var(--text); } .syn-kw { color: var(--syn-kw); font-weight: 600; } .syn-str { color: var(--syn-str); } .syn-com { color: var(--syn-com); font-style: italic; } .syn-num { color: var(--syn-num); } .syn-typ { color: var(--syn-typ); }
.shortcut-guide { position: absolute; top: 14px; right: 14px; z-index: 10; width: 320px; max-width: calc(100% - 28px); max-height: calc(100% - 28px); overflow-y: auto; background: var(--surface); border: 1px solid var(--control-border); border-radius: var(--radius-md); padding: 12px 14px; color: var(--text); }
.shortcut-guide[hidden] { display: none; }
.shortcut-guide-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
.shortcut-guide-title { margin: 0; font-size: 12.5px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.shortcut-list { margin: 0; display: flex; flex-direction: column; gap: 6px; font-size: 12px; }
.shortcut-list > div { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.shortcut-list dt, .shortcut-list dd { margin: 0; }
.shortcut-list dd { color: var(--muted); text-align: right; }
.shortcut-list kbd { font-family: var(--mono); font-size: 11px; font-weight: 600; color: var(--text); background: var(--surface-subtle); border: 1px solid var(--control-border); border-radius: var(--radius-sm); padding: 1px 5px; }
.cli-actions { border-top: 1px solid var(--border); padding-top: 14px; margin-top: 4px; display: flex; flex-direction: column; gap: 8px; }
.cli-actions-title { margin: 0; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
.cli-action-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; background: var(--surface-subtle); border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 5px 8px; }
.cli-cmd { font-family: var(--mono); font-size: 11.5px; color: var(--text); overflow-x: auto; white-space: nowrap; flex: 1; min-width: 0; }
.empty-state { display: flex; flex-direction: column; align-items: center; justify-content: center; flex: 1; text-align: center; padding: 32px; color: var(--muted); }
.empty-state h2 { margin: 0 0 8px; color: var(--text); font-size: 18px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
@media (max-width: 900px) {
  html, body { height: auto; min-height: 100%; }
  .workspace { grid-template-columns: 1fr; grid-template-rows: minmax(280px, auto) auto; height: auto; min-height: 100%; overflow: visible; }
  .viewport { min-height: 280px; } .splitter { display: none; }
  .sidebar { border-left: none; border-top: 1px solid var(--border); min-height: 220px; }
  .shortcut-guide { position: fixed; top: 12px; right: 12px; left: 12px; width: auto; max-width: none; max-height: calc(100vh - 24px); }
}
@media print {
  html, body { height: auto; overflow: visible; }
  .workspace { display: block; grid-template-columns: 1fr; height: auto; min-height: 0; overflow: visible; }
  .viewport, #dag-svg { height: auto; overflow: visible; }
  .sidebar { border-left: none; border-top: 1px solid var(--border); overflow: visible; } .splitter { display: none; }
  .controls, .legend, .shortcut-guide, .cli-actions, .conflict-chip { display: none; }
}
"#;

pub(super) const JS: &str = r#"
(function () {
  var dataEl = document.getElementById('ord-dag-data');
  if (!dataEl) return;
  var data = JSON.parse(dataEl.textContent || '{"mode":"log","nodes":[],"runs":[]}');
  var nodes = data.nodes || [], isEvolog = data.mode === 'evolog', $ = function (id) { return document.getElementById(id); };
  var svg = $('dag-svg'), canvas = $('dag-canvas'), viewport = $('dag-viewport'), runFilter = $('run-filter');
  var workspace = document.querySelector('.workspace'), splitter = $('sidebar-splitter');
  var searchInput = $('search-input'), matchCountEl = $('match-count'), conflictBtn = $('conflict-filter');
  var legendBtns = document.querySelectorAll('.legend-btn'), zoomLabel = $('zoom-label'), btnReset = $('zoom-reset');
  var shortcutsToggle = $('shortcuts-toggle'), exportSvgBtn = $('export-svg'), copyLinkBtn = $('copy-link'), themeToggle = $('theme-toggle'), helpToggle = $('help-toggle');
  var helpClose = $('help-close'), shortcutGuide = $('shortcut-guide'), detailPanel = $('detail-panel');
  var detailHeading = $('detail-heading'), detailBody = $('detail-body'), statusEl = $('dag-status'), statusTimer = null;
  if (!svg || !canvas || !viewport) return;

  var vb = svg.viewBox && svg.viewBox.baseVal;
  var naturalW = (vb && vb.width) ? vb.width : (Number(svg.getAttribute('width')) || 800);
  var naturalH = (vb && vb.height) ? vb.height : (Number(svg.getAttribute('height')) || 600);
  svg.removeAttribute('viewBox');

  var VIEW_PAD = 16, MAX_SCALE = 3, BASE_MIN_SCALE = 0.2, ABS_MIN_SCALE = 0.01;
  var scale = 1, tx = 0, ty = 0, selectedIdx = nodes.length > 0 ? 0 : -1, compareIdx = -1, comparePicking = false;
  var activeKind = '', conflictOnly = false, matchedMap = {}, isHydratingHash = false;
  var THEME_STORAGE_KEY = 'ord-dag-theme', themeModes = ['auto', 'light', 'dark'], themeIdx = 0;
  var themeLabels = { auto: 'Theme: Auto', light: 'Theme: Light', dark: 'Theme: Dark' };
  try { var savedThemeIdx = themeModes.indexOf(window.localStorage && window.localStorage.getItem(THEME_STORAGE_KEY)); if (savedThemeIdx !== -1) themeIdx = savedThemeIdx; } catch (_err) {}
  function applyTheme(mode) {
    document.documentElement.setAttribute('data-theme', mode);
    if (themeToggle) { var label = themeLabels[mode] || 'Theme: Auto'; themeToggle.textContent = 'Theme'; themeToggle.setAttribute('aria-label', label); themeToggle.title = label + ' (click to cycle)'; }
  }
  applyTheme(themeModes[themeIdx]);
  if (themeToggle) themeToggle.addEventListener('click', function () {
    themeIdx = (themeIdx + 1) % themeModes.length; applyTheme(themeModes[themeIdx]);
    try { if (window.localStorage) window.localStorage.setItem(THEME_STORAGE_KEY, themeModes[themeIdx]); } catch (_err) {}
  });
  var SHORTCUTS_STORAGE_KEY = 'ord-dag-shortcuts-enabled', shortcutsEnabled = true;
  try { if (window.localStorage && window.localStorage.getItem(SHORTCUTS_STORAGE_KEY) === 'false') shortcutsEnabled = false; } catch (_err) {}
  function applyShortcutsState() {
    if (shortcutsToggle) { shortcutsToggle.setAttribute('aria-pressed', shortcutsEnabled ? 'true' : 'false'); shortcutsToggle.textContent = 'Keys'; shortcutsToggle.setAttribute('aria-label', shortcutsEnabled ? 'Keys: single-key shortcuts on' : 'Keys: single-key shortcuts off'); }
  }
  applyShortcutsState();
  if (shortcutsToggle) shortcutsToggle.addEventListener('click', function () {
    shortcutsEnabled = !shortcutsEnabled; applyShortcutsState();
    try { if (window.localStorage) window.localStorage.setItem(SHORTCUTS_STORAGE_KEY, shortcutsEnabled ? 'true' : 'false'); } catch (_err) {}
  });
  function applyTransform() {
    canvas.setAttribute('transform', 'translate(' + tx + ' ' + ty + ') scale(' + scale + ')');
    var pct = Math.round(scale * 100) + '%'; if (zoomLabel) zoomLabel.textContent = pct; if (btnReset) btnReset.setAttribute('aria-label', 'Reset zoom, ' + pct);
  }
  function computeFitScale(rect) {
    if (!rect || !rect.width || !rect.height) return 1;
    var availW = Math.max(1, rect.width - VIEW_PAD * 2), availH = Math.max(1, rect.height - VIEW_PAD * 2);
    return Math.min(1, Math.max(ABS_MIN_SCALE, Math.min(availW / naturalW, availH / naturalH)));
  }
  function minScale(rect) { return Math.min(BASE_MIN_SCALE, computeFitScale(rect || svg.getBoundingClientRect())); }
  function fitView() {
    var rect = svg.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    scale = computeFitScale(rect); tx = Math.max(VIEW_PAD, (rect.width - naturalW * scale) / 2); ty = Math.max(VIEW_PAD, (rect.height - naturalH * scale) / 2); applyTransform();
  }
  function zoomAt(factor, anchorX, anchorY) {
    var rect = svg.getBoundingClientRect(), floor = minScale(rect), nextScale = Math.min(MAX_SCALE, Math.max(floor, scale * factor));
    if (rect.width && rect.height) {
      var ax = typeof anchorX === 'number' ? anchorX : rect.width / 2, ay = typeof anchorY === 'number' ? anchorY : rect.height / 2, ratio = nextScale / scale;
      tx = ax - (ax - tx) * ratio; ty = ay - (ay - ty) * ratio;
    }
    scale = nextScale; applyTransform();
  }
  function zoomBy(factor) { zoomAt(factor); }
  function resetView() {
    var rect = svg.getBoundingClientRect(); scale = 1;
    tx = rect.width ? Math.max(VIEW_PAD, (rect.width - naturalW) / 2) : 0; ty = VIEW_PAD; applyTransform();
  }
  function buildStandaloneSvgCss(tok) {
    var rules = [
      '.card-link{stroke:' + tok('--card-link') + '}.glyph-wc{fill:' + tok('--glyph-wc-bg') + ';stroke:' + tok('--glyph-wc-stroke') + '}.glyph-text-wc{fill:' + tok('--glyph-wc-text') + '}',
      '.glyph-conflict{fill:' + tok('--glyph-conflict-bg') + ';stroke:' + tok('--glyph-conflict-stroke') + '}.glyph-text-conflict{fill:' + tok('--glyph-conflict-text') + '}',
      '.glyph-agent{fill:' + tok('--glyph-agent-bg') + '}.glyph-regular{fill:' + tok('--card-bg') + '}.node-focus-ring{fill:none;stroke:none}',
      '.node-card{fill:' + tok('--card-bg') + ';stroke:' + tok('--card-border-regular') + '}.dag-node.kind-working-copy .node-card{stroke:' + tok('--card-border-wc') + '}',
      '.dag-node.kind-conflicted .node-card{stroke:' + tok('--card-border-conflict') + '}.dag-node.kind-agent .node-card{stroke:' + tok('--card-border-agent') + '}.dag-node.kind-regular .node-card{stroke:' + tok('--card-border-regular') + '}',
      '.run-cluster-pill-text{fill:' + tok('--run-pill-fg') + '}.run-cluster-pill[aria-pressed="true"] .run-cluster-pill-bg{stroke:' + tok('--text') + ';stroke-width:2}',
      '.card-change{fill:' + tok('--text') + '}.card-rev{fill:' + tok('--muted') + '}.card-desc{fill:' + tok('--desc-text') + '}.card-desc-empty{fill:' + tok('--desc-empty') + '}',
      '.card-refs-conflict{fill:' + tok('--ref-conflict') + '}.card-refs-agent{fill:' + tok('--badge-agent-fg') + '}.card-refs-default{fill:' + tok('--ref-default') + '}'
    ];
    for (var i = 0; i < 6; i++) {
      var ra = tok('--run-accent-' + i), lc = tok('--lane-color-' + i), rp = tok('--run-pill-bg-' + i);
      rules.push('.run-cluster-frame.run-accent-' + i + ',.dag-edge.run-accent-' + i + ',.node-glyph.run-accent-' + i + '{stroke:' + ra + '}.dag-edge.lane-color-' + i + ',.node-glyph.lane-color-' + i + '{stroke:' + lc + '}');
      rules.push('.glyph-dot.run-accent-' + i + ',.card-refs.run-accent-' + i + '{fill:' + ra + '}.glyph-dot.lane-color-' + i + '{fill:' + lc + '}.run-cluster-pill.run-accent-' + i + '{fill:' + rp + '}');
    }
    rules.push(
      '.dag-node.selected .node-card{stroke:' + (tok('--accent') || tok('--cobalt')) + ';stroke-width:2.4;fill:' + tok('--card-selected-bg') + '}',
      '.dag-node.compare .node-card{stroke:' + tok('--compare-accent') + ';stroke-width:2.4;stroke-dasharray:6 3;fill:' + tok('--compare-bg') + '}',
      '.dag-node.lineage-ancestor .node-card{stroke:' + tok('--lineage-ancestor') + ';stroke-width:2;fill:' + tok('--lineage-ancestor-bg') + '}.dag-node.lineage-descendant .node-card{stroke:' + tok('--lineage-descendant') + ';stroke-width:2;fill:' + tok('--lineage-descendant-bg') + '}',
      '.dag-node.range-path .node-card{stroke:' + tok('--range-path') + ';stroke-width:2;fill:' + tok('--range-path-bg') + '}.dag-node.range-lca .node-card{stroke:' + tok('--range-lca') + ';stroke-width:2.4;fill:' + tok('--range-lca-bg') + '}',
      '.dag-edge.lineage-ancestor{stroke:' + tok('--lineage-ancestor') + ';stroke-width:3}.dag-edge.lineage-descendant{stroke:' + tok('--lineage-descendant') + ';stroke-width:3}.dag-edge.range-path{stroke:' + tok('--range-path') + ';stroke-width:3}',
      '.dag-edge.lineage-dimmed{opacity:0.22}.dag-edge.dimmed,.run-cluster.dimmed{opacity:0.14}.dag-node.dimmed .node-card{stroke-dasharray:4 3}',
      '.dag-node.lineage-dimmed .node-card,.dag-node.dimmed .node-card,.dag-node.lineage-dimmed .node-glyph,.dag-node.dimmed .node-glyph{fill:' + tok('--card-dimmed-bg') + ';stroke:' + tok('--card-dimmed-border') + '}',
      '.dag-node.lineage-dimmed .card-change,.dag-node.dimmed .card-change,.dag-node.lineage-dimmed .glyph-text,.dag-node.dimmed .glyph-text{fill:' + tok('--card-dimmed-text') + '}',
      '.dag-node.lineage-dimmed .card-rev,.dag-node.dimmed .card-rev,.dag-node.lineage-dimmed .card-desc,.dag-node.dimmed .card-desc,.dag-node.lineage-dimmed .card-desc-empty,.dag-node.dimmed .card-desc-empty,.dag-node.lineage-dimmed .card-refs,.dag-node.dimmed .card-refs{fill:' + tok('--card-dimmed-muted') + '}',
      '.dag-node.lineage-dimmed .glyph-dot,.dag-node.dimmed .glyph-dot{fill:' + tok('--card-dimmed-border') + '}'
    );
    return rules.join('\n');
  }
  function exportStandaloneSvg() {
    var svgNs = 'http://www.w3.org/2000/svg', clone = svg.cloneNode(true);
    clone.setAttribute('xmlns', svgNs); clone.setAttribute('viewBox', '0 0 ' + naturalW + ' ' + naturalH);
    clone.setAttribute('width', String(naturalW)); clone.setAttribute('height', String(naturalH));
    var clonedCanvas = clone.querySelector('#dag-canvas');
    if (clonedCanvas) clonedCanvas.removeAttribute('transform');
    var cs = window.getComputedStyle(document.documentElement), tok = function (n) { return (cs.getPropertyValue(n) || '').trim(); };
    var styleEl = document.createElementNS(svgNs, 'style'), bgRect = document.createElementNS(svgNs, 'rect');
    styleEl.textContent = buildStandaloneSvgCss(tok);
    bgRect.setAttribute('x', '0'); bgRect.setAttribute('y', '0'); bgRect.setAttribute('width', String(naturalW)); bgRect.setAttribute('height', String(naturalH)); bgRect.setAttribute('fill', tok('--bg'));
    var first = clone.firstChild; clone.insertBefore(styleEl, first); clone.insertBefore(bgRect, first);
    var xml = new XMLSerializer().serializeToString(clone), blob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
    var url = URL.createObjectURL(blob), filename = isEvolog ? 'ordinality-evolog-dag.svg' : 'ordinality-dag.svg';
    var a = document.createElement('a'); a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 0);
    announceStatus('Downloaded ' + filename);
  }
  if (exportSvgBtn) exportSvgBtn.addEventListener('click', exportStandaloneSvg);
  function centerNode(idx) {
    var node = nodes[idx]; if (!node) return;
    var rect = svg.getBoundingClientRect();
    var viewW = rect.width || naturalW; var viewH = rect.height || naturalH;
    var nx = typeof node.x === 'number' ? node.x : naturalW / 2, ny = typeof node.y === 'number' ? node.y : naturalH / 2;
    tx = viewW / 2 - nx * scale; ty = viewH / 2 - ny * scale; applyTransform();
  }

  var SIDEBAR_MIN = 320, SIDEBAR_MAX = 640, sidebarWidth = 360, savedSidebarWidth = 360, patchExpanded = false;
  function maxSidebarWidth() { var winW = window.innerWidth || 1280; return Math.min(SIDEBAR_MAX, Math.max(SIDEBAR_MIN, Math.floor(winW * 0.6))); }
  function setSidebarWidth(px) {
    var maxW = maxSidebarWidth(), w = Math.max(SIDEBAR_MIN, Math.min(maxW, Math.round(px)));
    sidebarWidth = w;
    if (workspace) workspace.style.setProperty('--sidebar-width', w + 'px');
    if (splitter) { splitter.setAttribute('aria-valuenow', String(w)); splitter.setAttribute('aria-valuemax', String(maxW)); }
  }
  var splitting = false;
  if (splitter && workspace) {
    setSidebarWidth(sidebarWidth);
    splitter.addEventListener('mousedown', function (e) { if (e.button !== 0) return; e.preventDefault(); splitting = true; splitter.classList.add('dragging'); });
    window.addEventListener('mousemove', function (e) { if (!splitting) return; var wr = workspace.getBoundingClientRect(); setSidebarWidth(wr.right - e.clientX); savedSidebarWidth = sidebarWidth; });
    window.addEventListener('mouseup', function () { if (!splitting) return; splitting = false; splitter.classList.remove('dragging'); });
    splitter.addEventListener('keydown', function (e) {
      var step = e.shiftKey ? 48 : 24;
      if (e.key === 'ArrowLeft') { e.preventDefault(); setSidebarWidth(sidebarWidth + step); savedSidebarWidth = sidebarWidth; }
      else if (e.key === 'ArrowRight') { e.preventDefault(); setSidebarWidth(sidebarWidth - step); savedSidebarWidth = sidebarWidth; }
      else if (e.key === 'Home') { e.preventDefault(); setSidebarWidth(SIDEBAR_MIN); savedSidebarWidth = sidebarWidth; }
      else if (e.key === 'End') { e.preventDefault(); setSidebarWidth(SIDEBAR_MAX); savedSidebarWidth = sidebarWidth; }
    });
    window.addEventListener('resize', function () { setSidebarWidth(sidebarWidth); });
  }

  var btnIn = document.getElementById('zoom-in'), btnOut = document.getElementById('zoom-out'), btnFit = document.getElementById('zoom-fit'), btnJumpWc = document.getElementById('jump-wc');
  if (btnIn) btnIn.addEventListener('click', function () { zoomBy(1.2); });
  if (btnOut) btnOut.addEventListener('click', function () { zoomBy(1 / 1.2); });
  if (btnReset) btnReset.addEventListener('click', resetView);
  if (btnFit) btnFit.addEventListener('click', fitView);
  if (btnJumpWc) btnJumpWc.addEventListener('click', jumpToWorkingCopy);
  viewport.addEventListener('wheel', function (e) {
    if (e.target.closest('.legend, .shortcut-guide')) return;
    e.preventDefault();
    var rect = svg.getBoundingClientRect();
    zoomAt(e.deltaY < 0 ? 1.1 : 1 / 1.1, e.clientX - rect.left, e.clientY - rect.top);
  }, { passive: false });
  var dragging = false, startX = 0, startY = 0, startTx = 0, startTy = 0, lastPointerDown = 0;
  viewport.addEventListener('mousedown', function (e) {
    lastPointerDown = Date.now(); if (e.button !== 0 || e.target.closest('.dag-node, .run-cluster-pill, .legend, .shortcut-guide')) return;
    dragging = true; startX = e.clientX; startY = e.clientY; startTx = tx; startTy = ty; viewport.classList.add('dragging');
  });
  window.addEventListener('mousemove', function (e) {
    if (!dragging) return;
    tx = startTx + (e.clientX - startX); ty = startTy + (e.clientY - startY); applyTransform();
  });
  window.addEventListener('mouseup', function () { dragging = false; viewport.classList.remove('dragging'); });

  function clearEl(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  function addKv(parent, label, valueNode, actionNode) {
    var wrap = document.createElement('div'); wrap.className = 'kv'; var l = document.createElement('div'); l.className = 'kv-label'; l.textContent = label;
    if (actionNode) { var hdr = document.createElement('div'); hdr.className = 'kv-header'; hdr.appendChild(l); hdr.appendChild(actionNode); wrap.appendChild(hdr); } else wrap.appendChild(l);
    wrap.appendChild(valueNode); parent.appendChild(wrap);
  }
  function announceStatus(msg) {
    if (!statusEl) return; if (statusTimer) clearTimeout(statusTimer); statusEl.textContent = '';
    statusTimer = setTimeout(function () { statusEl.textContent = msg; statusTimer = null; }, 20);
  }
  var FILE_STATUS_LABELS = { A: 'Added', M: 'Modified', D: 'Deleted', C: 'Conflicted' };
  function makeFileStatusBadge(status) {
    var word = FILE_STATUS_LABELS[status] || status, badge = document.createElement('span');
    badge.className = 'badge file-status file-status-' + status; badge.title = word;
    var vis = document.createElement('span'); vis.setAttribute('aria-hidden', 'true'); vis.textContent = status;
    var sr = document.createElement('span'); sr.className = 'sr-only'; sr.textContent = word;
    badge.appendChild(vis); badge.appendChild(sr); return badge;
  }
  function showCopied(btn) {
    if (!btn) return; if (!btn._origLabel) btn._origLabel = btn.textContent || 'Copy'; if (btn._copyTimer) clearTimeout(btn._copyTimer);
    btn.textContent = 'Copied'; btn.classList.add('copied');
    var lbl = btn.getAttribute('aria-label'); announceStatus(lbl ? lbl.replace(/^Copy\s+/i, '') + ' copied to clipboard' : 'Copied to clipboard');
    btn._copyTimer = setTimeout(function () { btn.textContent = btn._origLabel || 'Copy'; btn.classList.remove('copied'); btn._copyTimer = null; }, 1500);
  }
  function fallbackCopy(text) {
    var ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0'; document.body.appendChild(ta); ta.focus(); ta.select();
    try { document.execCommand('copy'); } catch (_err) {} document.body.removeChild(ta);
  }
  function copyText(text, btn) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(function () { showCopied(btn); }).catch(function () { fallbackCopy(text); showCopied(btn); });
    } else { fallbackCopy(text); showCopied(btn); }
  }
  function shellSafeArg(val) { var s = String(val == null ? '' : val); return /^[A-Za-z0-9._:@\/-]+$/.test(s) ? s : "'" + s.replace(/'/g, "'\\''") + "'"; }
  function makeCliActionRow(cmd, ariaLabel) {
    var row = document.createElement('div'); row.className = 'cli-action-row';
    var code = document.createElement('code'); code.className = 'cli-cmd'; code.setAttribute('tabindex', '0'); code.setAttribute('role', 'region'); code.setAttribute('aria-label', ariaLabel ? ariaLabel.replace(/^Copy\s+/i, 'CLI ') : 'CLI command'); code.textContent = cmd;
    var btn = document.createElement('button'); btn.type = 'button'; btn.className = 'copy-btn cli-copy-btn';
    btn.setAttribute('aria-label', ariaLabel); btn.textContent = 'Copy'; btn.addEventListener('click', function () { copyText(cmd, btn); });
    row.appendChild(code); row.appendChild(btn); return row;
  }
  function makeCopyableKvValue(value, ariaLabel) {
    var row = document.createElement('div'); row.className = 'kv-row';
    var val = document.createElement('div'); val.className = 'kv-val'; val.textContent = value;
    var btn = document.createElement('button'); btn.type = 'button'; btn.className = 'copy-btn';
    btn.setAttribute('aria-label', ariaLabel); btn.textContent = 'Copy'; btn.addEventListener('click', function () { copyText(value, btn); });
    row.appendChild(val); row.appendChild(btn); return row;
  }
  function setGuideOpen(open) {
    if (!shortcutGuide) return; shortcutGuide.hidden = !open;
    if (helpToggle) helpToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open && helpClose) helpClose.focus(); else if (!open && helpToggle) helpToggle.focus();
  }
  if (helpToggle) helpToggle.addEventListener('click', function () { setGuideOpen(shortcutGuide && shortcutGuide.hidden); });
  if (helpClose) helpClose.addEventListener('click', function () { setGuideOpen(false); });
  function collectLineage(startIdx, field) {
    var seen = {}, queue = [startIdx];
    while (queue.length) {
      var cur = nodes[queue.shift()], list = (cur && cur[field]) || [];
      for (var i = 0; i < list.length; i++) { var nextIdx = list[i].idx; if (!seen[nextIdx]) { seen[nextIdx] = true; queue.push(nextIdx); } }
    }
    return seen;
  }
  function computeRangeTopology(idxA, idxB) {
    function bfsDist(startIdx) { var d = {}, q = [startIdx]; d[startIdx] = 0; while (q.length) { var cur = q.shift(), ps = (nodes[cur] && nodes[cur].parents) || []; for (var i = 0; i < ps.length; i++) { var ni = ps[i].idx; if (d[ni] === undefined) { d[ni] = d[cur] + 1; q.push(ni); } } } return d; }
    var distA = bfsDist(idxA), distB = bfsDist(idxB), lcaSet = {}, pathNodes = {}, lcas = [], hasOwn = Object.prototype.hasOwnProperty;
    if (idxA === idxB) { lcaSet[idxA] = true; pathNodes[idxA] = true; return { relation: 'same', directHops: 0, lcas: [idxA], lcaSet: lcaSet, pathNodes: pathNodes, distA: distA, distB: distB }; }
    if (distB[idxA] !== undefined || distA[idxB] !== undefined) { var aAnc = distB[idxA] !== undefined, anc = aAnc ? idxA : idxB, distDesc = aAnc ? distB : distA, descOfAnc = collectLineage(anc, 'children'); lcaSet[anc] = true; lcas.push(anc); for (var k in distDesc) { if (hasOwn.call(distDesc, k)) { var ki = Number(k); if (ki === anc || descOfAnc[ki]) pathNodes[ki] = true; } } return { relation: aAnc ? 'a-ancestor' : 'b-ancestor', directHops: distDesc[anc], lcas: lcas, lcaSet: lcaSet, pathNodes: pathNodes, distA: distA, distB: distB }; }
    var common = [], nonMax = {}, nq = []; for (var ka in distA) { if (hasOwn.call(distA, ka) && distB[ka] !== undefined) common.push(Number(ka)); }
    if (!common.length) return { relation: 'disconnected', directHops: null, lcas: [], lcaSet: lcaSet, pathNodes: pathNodes, distA: distA, distB: distB };
    for (var ci = 0; ci < common.length; ci++) { var cps = (nodes[common[ci]] && nodes[common[ci]].parents) || []; for (var pi = 0; pi < cps.length; pi++) { var pIdx = cps[pi].idx; if (!nonMax[pIdx]) { nonMax[pIdx] = true; nq.push(pIdx); } } } while (nq.length) { var ncur = nq.shift(), nps = (nodes[ncur] && nodes[ncur].parents) || []; for (var np = 0; np < nps.length; np++) { var npIdx = nps[np].idx; if (!nonMax[npIdx]) { nonMax[npIdx] = true; nq.push(npIdx); } } }
    for (var li = 0; li < common.length; li++) { if (!nonMax[common[li]]) lcas.push(common[li]); } lcas.sort(function (x, y) { return ((distA[x] + distB[x]) - (distA[y] + distB[y])) || (x - y); });
    var descLca = {}, dq = []; for (var si = 0; si < lcas.length; si++) { lcaSet[lcas[si]] = true; descLca[lcas[si]] = true; dq.push(lcas[si]); } while (dq.length) { var dcur = dq.shift(), chs = (nodes[dcur] && nodes[dcur].children) || []; for (var ch = 0; ch < chs.length; ch++) { var cIdx = chs[ch].idx; if (!descLca[cIdx]) { descLca[cIdx] = true; dq.push(cIdx); } } }
    for (var pa in distA) { if (hasOwn.call(distA, pa) && descLca[pa]) pathNodes[Number(pa)] = true; } for (var pb in distB) { if (hasOwn.call(distB, pb) && descLca[pb]) pathNodes[Number(pb)] = true; } return { relation: 'diverged', directHops: null, lcas: lcas, lcaSet: lcaSet, pathNodes: pathNodes, distA: distA, distB: distB };
  }
  function makeLinkButtons(items, emptyText) {
    var wrap = document.createElement('div'); wrap.className = 'badges';
    if (!items || !items.length) { var none = document.createElement('span'); none.className = 'detail-empty'; none.textContent = emptyText; wrap.appendChild(none); }
    else items.forEach(function (item) {
      var btn = document.createElement('button'); btn.type = 'button'; btn.className = 'parent-btn'; btn.textContent = item.change + ' ' + item.rev;
      btn.addEventListener('click', function () { selectNode(item.idx, false); centerNode(item.idx); }); wrap.appendChild(btn);
    });
    return wrap;
  }

  function syncFilterPillStates() {
    if (!detailBody) return;
    var currentQ = searchInput ? searchInput.value.trim().toLowerCase() : '', pills = detailBody.querySelectorAll('.filter-pill[data-filter-value], .file-btn');
    for (var i = 0; i < pills.length; i++) {
      var fv = (pills[i].getAttribute('data-filter-value') || '').trim().toLowerCase();
      pills[i].setAttribute('aria-pressed', currentQ && fv === currentQ ? 'true' : 'false');
    }
    var runMode = runFilter ? runFilter.value : 'all', runBtns = detailBody.querySelectorAll('.badge.run[data-run]');
    for (var r = 0; r < runBtns.length; r++) runBtns[r].setAttribute('aria-pressed', runMode === 'run:' + (runBtns[r].getAttribute('data-run') || '') ? 'true' : 'false');
    var kindPills = detailBody.querySelectorAll('.kind-filter-pill[data-kind-filter]');
    for (var k = 0; k < kindPills.length; k++) {
      var kf = kindPills[k].getAttribute('data-kind-filter');
      kindPills[k].setAttribute('aria-pressed', (activeKind === kf || (kf === 'conflicted' && (conflictOnly || runMode === 'conflicts'))) ? 'true' : 'false');
    }
    var conflictPills = detailBody.querySelectorAll('.conflict-filter-pill');
    for (var c = 0; c < conflictPills.length; c++) conflictPills[c].setAttribute('aria-pressed', (conflictOnly || runMode === 'conflicts') ? 'true' : 'false');
  }
  function toggleRunFilter(runId) { if (!runFilter || !runId) return; var tv = 'run:' + runId; runFilter.value = (runFilter.value === tv) ? 'all' : tv; applyFilters(); }
  function toggleKindFilter(kind) {
    if (!kind) return;
    if (kind === 'conflicted' && (conflictOnly || (runFilter && runFilter.value === 'conflicts'))) {
      conflictOnly = false; if (runFilter && runFilter.value === 'conflicts') runFilter.value = 'all'; activeKind = '';
    } else activeKind = (activeKind === kind) ? '' : kind;
    applyFilters();
  }
  function toggleConflictFilter() {
    if (runFilter && runFilter.value === 'conflicts' && !conflictOnly) runFilter.value = 'all';
    else conflictOnly = !conflictOnly;
    applyFilters();
  }
  function compareLabel(a, b) { var u = isEvolog || a.change === b.change; return { a: u ? a.rev : a.change, b: u ? b.rev : b.change }; } function syncBulkDiffBtn() { var b = $('toggle-all-diffs-btn'); if (!b || !detailBody) return; var ps = detailBody.querySelectorAll('.file-patch'), allOpen = ps.length > 0; for (var i = 0; i < ps.length; i++) if (ps[i].hidden) { allOpen = false; break; } b.textContent = allOpen ? 'Collapse all diffs' : 'Expand all diffs'; b.setAttribute('aria-expanded', allOpen ? 'true' : 'false'); } function toggleAllDiffs() { if (!detailBody) return; var ps = detailBody.querySelectorAll('.file-patch'), bs = detailBody.querySelectorAll('.file-patch-toggle'); if (!ps.length) return; var open = false; for (var i = 0; i < ps.length; i++) if (ps[i].hidden) { open = true; break; } for (var j = 0; j < ps.length; j++) ps[j].hidden = !open; for (var k = 0; k < bs.length; k++) bs[k].setAttribute('aria-expanded', open ? 'true' : 'false'); syncBulkDiffBtn(); announceStatus((open ? 'Expanded' : 'Collapsed') + ' all ' + ps.length + (ps.length === 1 ? ' diff' : ' diffs')); }
  function buildPatchView(patchText, filePath, patchTokens) {
    var box = document.createElement('div'); box.className = 'file-patch'; box.hidden = true;
    var bar = document.createElement('div'); bar.className = 'file-patch-bar';
    var copyBtn = document.createElement('button'); copyBtn.type = 'button'; copyBtn.className = 'copy-patch-btn'; copyBtn.textContent = 'Copy Patch';
    copyBtn.setAttribute('aria-label', 'Copy patch for ' + (filePath || 'file'));
    copyBtn.addEventListener('click', function () { copyText(String(patchText || ''), copyBtn); });
    var targetPath = filePath || 'file', expBtn = document.createElement('button'); expBtn.type = 'button'; expBtn.className = 'patch-expand-btn'; expBtn.setAttribute('data-patch-path', targetPath);
    expBtn.textContent = patchExpanded ? 'Collapse' : 'Expand'; expBtn.setAttribute('aria-pressed', patchExpanded ? 'true' : 'false'); expBtn.setAttribute('aria-label', (patchExpanded ? 'Collapse' : 'Expand') + ' patch width for ' + targetPath);
    if (patchExpanded) box.classList.add('expanded');
    expBtn.addEventListener('click', function () {
      patchExpanded = !patchExpanded;
      if (patchExpanded) { savedSidebarWidth = sidebarWidth; setSidebarWidth(SIDEBAR_MAX); } else setSidebarWidth(savedSidebarWidth);
      var allPatches = detailBody ? detailBody.querySelectorAll('.file-patch') : [], allExp = detailBody ? detailBody.querySelectorAll('.patch-expand-btn') : [];
      for (var p = 0; p < allPatches.length; p++) allPatches[p].classList.toggle('expanded', patchExpanded);
      for (var b = 0; b < allExp.length; b++) { var bPath = allExp[b].getAttribute('data-patch-path') || 'file', bAction = patchExpanded ? 'Collapse' : 'Expand'; allExp[b].textContent = bAction; allExp[b].setAttribute('aria-pressed', patchExpanded ? 'true' : 'false'); allExp[b].setAttribute('aria-label', bAction + ' patch width for ' + bPath); }
    });
    bar.appendChild(copyBtn); bar.appendChild(expBtn); box.appendChild(bar);
    var lines = String(patchText || '').replace(/\r\n/g, '\n').split('\n');
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i], row = document.createElement('div'), cls = 'diff-ctx';
      if (line.indexOf('+++') === 0 || line.indexOf('---') === 0 || line.indexOf('diff ') === 0) cls = 'diff-meta';
      else if (line.indexOf('@@') === 0) cls = 'diff-hunk';
      else if (line.indexOf('+') === 0) cls = 'diff-add';
      else if (line.indexOf('-') === 0) cls = 'diff-del';
      row.className = 'diff-line ' + cls; var toks = patchTokens && Array.isArray(patchTokens[i]) ? patchTokens[i] : null; if (toks && toks.length && line.length) { row.appendChild(document.createTextNode(line.charAt(0))); for (var t = 0; t < toks.length; t++) { var tk = toks[t][0], tv = toks[t][1]; if (tk) { var sp = document.createElement('span'); sp.className = 'syn-' + tk; sp.textContent = tv; row.appendChild(sp); } else row.appendChild(document.createTextNode(tv)); } } else row.textContent = line; box.appendChild(row);
    }
    return box;
  }
  function buildRangeSummary(nodeA, nodeB) {
    var card = document.createElement('div'); card.id = 'range-summary-card'; card.className = 'range-summary';
    var title = document.createElement('div'); title.className = 'range-summary-title'; title.textContent = 'RANGE SUMMARY (A VS B)'; card.appendChild(title);
    var pair = document.createElement('div'); pair.className = 'range-summary-pair'; var aSpan = document.createElement('span'); aSpan.textContent = 'A: ' + nodeA.change + ' · ' + nodeA.rev; var vsSpan = document.createElement('span'); vsSpan.className = 'range-summary-vs'; vsSpan.textContent = 'vs'; var bSpan = document.createElement('span'); bSpan.textContent = 'B: ' + nodeB.change + ' · ' + nodeB.rev; pair.appendChild(aSpan); pair.appendChild(vsSpan); pair.appendChild(bSpan); card.appendChild(pair);
    var topo = computeRangeTopology(nodeA.idx, nodeB.idx), topoBox = document.createElement('div'), topoStatus = document.createElement('div'); topoBox.className = 'range-topology'; topoStatus.className = 'range-topology-status';
    if (topo.relation === 'a-ancestor' || topo.relation === 'b-ancestor') { topoStatus.textContent = 'Direct ancestry: ' + (topo.relation === 'a-ancestor' ? 'A is ancestor of B' : 'B is ancestor of A') + ' (' + topo.directHops + ' ' + (topo.directHops === 1 ? 'hop' : 'hops') + ')'; }
    else if (topo.relation === 'diverged') { var fLca = topo.lcas[0], hA = topo.distA[fLca], hB = topo.distB[fLca]; topoStatus.textContent = topo.lcas.length === 1 ? ('Diverged branches (' + hA + ' ' + (hA === 1 ? 'hop' : 'hops') + ' from A · ' + hB + ' ' + (hB === 1 ? 'hop' : 'hops') + ' from B to LCA)') : ('Diverged branches (' + topo.lcas.length + ' LCAs)'); }
    else { topoStatus.textContent = 'No common ancestor in exported graph'; }
    topoBox.appendChild(topoStatus);
    if (topo.lcas.length) { var lcaRow = document.createElement('div'), lcaLbl = document.createElement('span'); lcaRow.className = 'range-lca-row'; lcaLbl.className = 'range-lca-label'; lcaLbl.textContent = topo.lcas.length > 1 ? 'LCAs' : 'LCA'; lcaRow.appendChild(lcaLbl); topo.lcas.forEach(function (lcaIdx) { var ln = nodes[lcaIdx]; if (!ln) return; var lBtn = document.createElement('button'); lBtn.type = 'button'; lBtn.className = 'parent-btn range-lca-btn'; lBtn.textContent = ln.change + ' ' + ln.rev + (topo.lcas.length > 1 ? ' (' + topo.distA[lcaIdx] + '+' + topo.distB[lcaIdx] + 'h)' : ''); lBtn.title = 'Jump to LCA ' + ln.change + ' ' + ln.rev; lBtn.addEventListener('click', function () { selectNode(lcaIdx, false); centerNode(lcaIdx); }); lcaRow.appendChild(lBtn); }); topoBox.appendChild(lcaRow); }
    card.appendChild(topoBox);
    var mapA = {}, mapB = {}, filesA = nodeA.files || [], filesB = nodeB.files || [], shared = [], onlyA = [], onlyB = [];
    for (var i = 0; i < filesA.length; i++) mapA[filesA[i].path] = filesA[i]; for (var j = 0; j < filesB.length; j++) mapB[filesB[j].path] = filesB[j];
    for (var a = 0; a < filesA.length; a++) { var pa = filesA[a].path; if (mapB[pa]) shared.push(pa); else onlyA.push(pa); } for (var b = 0; b < filesB.length; b++) { var pb = filesB[b].path; if (!mapA[pb]) onlyB.push(pb); }
    var counts = document.createElement('div'); counts.className = 'range-summary-counts'; counts.textContent = shared.length + ' shared · ' + onlyA.length + ' only in A · ' + onlyB.length + ' only in B'; card.appendChild(counts);
    if ((nodeA.filesOverflow || 0) > 0 || (nodeB.filesOverflow || 0) > 0) { var note = document.createElement('div'); note.className = 'range-delta-note'; note.textContent = 'Partial file delta (some files omitted from export)'; card.appendChild(note); }
    if (shared.length || onlyA.length || onlyB.length) {
      var list = document.createElement('div'); list.className = 'range-delta-list'; list.setAttribute('tabindex', '0'); list.setAttribute('role', 'region'); list.setAttribute('aria-label', 'Range file delta list');
      function addDelta(paths, tagText, tagCls) { for (var idx = 0; idx < paths.length; idx++) { var row = document.createElement('div'); row.className = 'range-delta-row'; var tag = document.createElement('span'); tag.className = 'range-delta-tag ' + tagCls; tag.textContent = tagText; var pathEl = document.createElement('span'); pathEl.textContent = paths[idx]; row.appendChild(tag); row.appendChild(pathEl); list.appendChild(row); } }
      addDelta(onlyB, '+B', 'range-delta-only-b'); addDelta(onlyA, '-A', 'range-delta-only-a'); addDelta(shared, 'A&B', 'range-delta-shared'); card.appendChild(list);
    }
    return card;
  }

  function makeFilterPill(text, cls, filterVal, ariaLabel) {
    var btn = document.createElement('button'); btn.type = 'button'; btn.className = cls ? cls + ' filter-pill' : 'filter-pill';
    btn.textContent = text; btn.setAttribute('data-filter-value', filterVal); btn.setAttribute('aria-label', ariaLabel);
    var curQ = searchInput ? searchInput.value.trim().toLowerCase() : '';
    btn.setAttribute('aria-pressed', curQ && curQ === filterVal.trim().toLowerCase() ? 'true' : 'false');
    btn.addEventListener('click', function () {
      if (!searchInput) return;
      searchInput.value = (searchInput.value.trim().toLowerCase() === filterVal.trim().toLowerCase()) ? '' : filterVal;
      applyFilters(); syncFilterPillStates();
    });
    return btn;
  }

  function setComparePicking(active) {
    var next = !!active && nodes.length > 1;
    if (comparePicking === next) return;
    comparePicking = next;
    var pickBtn = document.getElementById('compare-pick-btn'), pickHint = document.getElementById('compare-pick-hint');
    if (pickBtn) { pickBtn.setAttribute('aria-pressed', comparePicking ? 'true' : 'false'); pickBtn.textContent = comparePicking ? 'Cancel compare' : 'Compare with...'; }
    if (pickHint) pickHint.hidden = !comparePicking;
    announceStatus(comparePicking ? 'Compare mode active: select another revision node to compare' : 'Compare mode cancelled');
  }
  function clearCompare() {
    if (compareIdx === -1) return;
    compareIdx = -1; comparePicking = false;
    if (selectedIdx !== -1) selectNode(selectedIdx, false); else writeHashState();
    announceStatus('Range comparison cleared');
  }
  function swapCompare() {
    if (compareIdx === -1 || selectedIdx === -1 || compareIdx === selectedIdx) return;
    var prevSel = selectedIdx; selectedIdx = compareIdx; compareIdx = prevSel;
    selectNode(selectedIdx, true); writeHashState();
    var cmpLbl = compareLabel(nodes[selectedIdx], nodes[compareIdx]);
    announceStatus('Swapped range compare to ' + cmpLbl.a + ' .. ' + cmpLbl.b);
  }

  function selectNode(idx, keepCompare) {
    selectedIdx = idx; if (!keepCompare || compareIdx === idx) { compareIdx = -1; comparePicking = false; }
    var rangeMode = compareIdx !== -1 && compareIdx !== idx, rangeTopo = rangeMode ? computeRangeTopology(idx, compareIdx) : null;
    var ancestors = rangeMode ? {} : collectLineage(idx, 'parents'), descendants = rangeMode ? {} : collectLineage(idx, 'children');
    var allNodes = svg.querySelectorAll('.dag-node');
    for (var i = 0; i < allNodes.length; i++) {
      var nIdx = Number(allNodes[i].getAttribute('data-idx')), isSelected = nIdx === idx, isCompare = rangeMode && nIdx === compareIdx, isLca = rangeMode && !isSelected && !isCompare && !!rangeTopo.lcaSet[nIdx], isRPath = rangeMode && !isSelected && !isCompare && !isLca && !!rangeTopo.pathNodes[nIdx], isAnc = !rangeMode && !!ancestors[nIdx], isDesc = !rangeMode && !!descendants[nIdx];
      allNodes[i].classList.toggle('selected', isSelected); allNodes[i].classList.toggle('compare', isCompare); allNodes[i].setAttribute('aria-pressed', isSelected ? 'true' : 'false');
      allNodes[i].classList.toggle('lineage-ancestor', isAnc); allNodes[i].classList.toggle('lineage-descendant', isDesc); allNodes[i].classList.toggle('range-path', isRPath); allNodes[i].classList.toggle('range-lca', isLca); allNodes[i].classList.toggle('lineage-dimmed', !(isSelected || isCompare || isAnc || isDesc || isRPath || isLca));
    }
    var allEdges = svg.querySelectorAll('.dag-edge');
    for (var e = 0; e < allEdges.length; e++) {
      var from = Number(allEdges[e].getAttribute('data-from')), to = Number(allEdges[e].getAttribute('data-to')), isAncEdge = !rangeMode && (from === idx || !!ancestors[from]) && !!ancestors[to], isDescEdge = !rangeMode && !!descendants[from] && (to === idx || !!descendants[to]), isRangeEdge = rangeMode && !!(rangeTopo.pathNodes[from] && rangeTopo.pathNodes[to]);
      allEdges[e].classList.toggle('lineage-ancestor', isAncEdge); allEdges[e].classList.toggle('lineage-descendant', isDescEdge); allEdges[e].classList.toggle('range-path', isRangeEdge); allEdges[e].classList.toggle('lineage-dimmed', !(isAncEdge || isDescEdge || isRangeEdge));
    }
    var node = nodes[idx];
    if (!node || !detailBody) return;
    var restoreDetailFocus = !!(document.activeElement && detailBody.contains(document.activeElement));
    clearEl(detailBody);

    var compareNode = (compareIdx !== -1 && compareIdx !== idx) ? nodes[compareIdx] : null;
    if (compareNode) {
      var cmpLbl = compareLabel(node, compareNode);
      var banner = document.createElement('div'); banner.id = 'range-compare-banner'; banner.className = 'range-banner';
      var lbl = document.createElement('span'); lbl.className = 'range-banner-label'; lbl.textContent = 'Range Compare: ' + cmpLbl.a + ' .. ' + cmpLbl.b;
      var actions = document.createElement('div'); actions.className = 'range-banner-actions';
      var swapBtn = document.createElement('button'); swapBtn.id = 'swap-compare-btn'; swapBtn.type = 'button'; swapBtn.className = 'range-swap-btn';
      swapBtn.textContent = 'Swap'; swapBtn.setAttribute('aria-label', 'Swap compared revisions A and B'); swapBtn.addEventListener('click', swapCompare);
      var clr = document.createElement('button'); clr.id = 'clear-compare-btn'; clr.type = 'button'; clr.className = 'range-clear-btn';
      clr.textContent = 'Clear'; clr.setAttribute('aria-label', 'Clear range comparison'); clr.addEventListener('click', clearCompare);
      actions.appendChild(swapBtn); actions.appendChild(clr); banner.appendChild(lbl); banner.appendChild(actions); detailBody.appendChild(banner);
    }
    if (nodes.length > 1) {
      var pickRow = document.createElement('div'); pickRow.className = 'compare-pick-row';
      var pickBtn = document.createElement('button'); pickBtn.id = 'compare-pick-btn'; pickBtn.type = 'button'; pickBtn.className = 'compare-pick-btn';
      pickBtn.setAttribute('aria-pressed', comparePicking ? 'true' : 'false'); pickBtn.textContent = comparePicking ? 'Cancel compare' : 'Compare with...';
      pickBtn.addEventListener('click', function () { setComparePicking(!comparePicking); });
      var pickHint = document.createElement('div'); pickHint.id = 'compare-pick-hint'; pickHint.className = 'compare-pick-hint';
      pickHint.textContent = 'Select another revision node in the graph to compare (Esc to cancel).'; pickHint.hidden = !comparePicking;
      pickRow.appendChild(pickBtn); pickRow.appendChild(pickHint); detailBody.appendChild(pickRow);
    }
    if (compareNode) detailBody.appendChild(buildRangeSummary(node, compareNode));

    var badges = document.createElement('div'); badges.className = 'badges';
    var kindKey = node.kind.indexOf('Working copy') === 0 ? 'working-copy' : node.kindClass;
    var kindPill = document.createElement('button'); kindPill.type = 'button';
    kindPill.className = 'badge kind-' + node.kindClass + ' filter-pill kind-filter-pill';
    kindPill.textContent = node.kind; kindPill.setAttribute('data-kind-filter', kindKey);
    kindPill.setAttribute('aria-label', 'Filter by kind ' + node.kind);
    kindPill.addEventListener('click', function () { toggleKindFilter(kindKey); });
    badges.appendChild(kindPill);
    if (node.hasConflict) {
      var confPill = document.createElement('button'); confPill.type = 'button';
      confPill.className = 'badge kind-conflicted filter-pill conflict-filter-pill';
      confPill.textContent = 'conflict'; confPill.setAttribute('aria-label', 'Conflict, filter conflicted revisions');
      confPill.addEventListener('click', toggleConflictFilter);
      badges.appendChild(confPill);
    }
    if (node.opType) badges.appendChild(makeFilterPill(node.opType, 'badge op-type', node.opType, 'Filter by operation ' + node.opType));
    if (node.opTag && (!node.opType || node.opTag.trim().toLowerCase() !== node.opType.trim().toLowerCase())) {
      badges.appendChild(makeFilterPill(node.opTag, 'badge op-tag', node.opTag, 'Filter by operation tag ' + node.opTag));
    }
    detailBody.appendChild(badges);

    addKv(detailBody, 'Change ID', makeCopyableKvValue(node.change, 'Copy Change ID'));
    addKv(detailBody, 'Revision', makeCopyableKvValue(node.rev, 'Copy Revision'));

    if (node.signer) {
      var signerWrap = document.createElement('div'); signerWrap.className = 'badges';
      signerWrap.appendChild(makeFilterPill(node.signer, '', node.signer, 'Filter by signer ' + node.signer));
      addKv(detailBody, 'Signer', signerWrap);
    } else {
      var signerVal = document.createElement('div'); signerVal.className = 'kv-val';
      signerVal.textContent = 'unknown signer'; addKv(detailBody, 'Signer', signerVal);
    }

    var timeVal = document.createElement('div'); timeVal.className = 'kv-val';
    timeVal.textContent = node.timestamp || '(unknown)'; addKv(detailBody, 'Timestamp', timeVal);

    if (node.runId) {
      var runWrap = document.createElement('div'); runWrap.className = 'badges';
      var runBtn = document.createElement('button'); runBtn.type = 'button'; runBtn.className = 'badge run';
      runBtn.setAttribute('data-run', node.runId); runBtn.setAttribute('aria-pressed', (runFilter && runFilter.value === 'run:' + node.runId) ? 'true' : 'false');
      runBtn.textContent = 'Agent run ' + node.runId + ' (filter)'; runBtn.addEventListener('click', function () { toggleRunFilter(node.runId); });
      runWrap.appendChild(runBtn); addKv(detailBody, 'Agent Run', runWrap);
    }
    if (node.branches.length || node.tags.length || node.remotes.length) {
      var refWrap = document.createElement('div'); refWrap.className = 'badges';
      node.branches.forEach(function (b) { refWrap.appendChild(makeFilterPill(b, 'badge branch', b, 'Filter by branch ' + b)); });
      node.tags.forEach(function (t) { refWrap.appendChild(makeFilterPill('tag:' + t, 'badge tag', t, 'Filter by tag ' + t)); });
      node.remotes.forEach(function (r) { refWrap.appendChild(makeFilterPill(r, 'badge remote', r, 'Filter by remote ' + r)); });
      addKv(detailBody, 'Refs', refWrap);
    }
    var desc = document.createElement('pre'); desc.className = 'desc-box';
    desc.textContent = node.description || '(no description)'; addKv(detailBody, 'Description', desc);
    if (isEvolog) {
      addKv(detailBody, 'Predecessors', makeLinkButtons(node.parents, 'Initial revision (no displayed predecessors)'));
      addKv(detailBody, 'Successors', makeLinkButtons(node.children, 'Latest revision (no displayed successors)'));
    } else {
      addKv(detailBody, 'Parents', makeLinkButtons(node.parents, 'Root revision (no displayed parents)'));
      addKv(detailBody, 'Children', makeLinkButtons(node.children, 'Leaf revision (no displayed children)'));
    }
    var filesWrap = document.createElement('div'); filesWrap.className = 'changed-files-list';
    var nodeFiles = node.files || [], patchCount = 0;
    if (!nodeFiles.length) {
      var noFiles = document.createElement('span'); noFiles.className = 'detail-empty';
      noFiles.textContent = 'No changed files recorded'; filesWrap.appendChild(noFiles);
    } else {
      nodeFiles.forEach(function (f) {
        var item = document.createElement('div'); item.className = 'file-item';
        var row = document.createElement('div'); row.className = 'file-row'; row.appendChild(makeFileStatusBadge(f.status));
        var pathBtn = document.createElement('button'); pathBtn.type = 'button'; pathBtn.className = 'file-btn';
        pathBtn.textContent = f.path; pathBtn.title = 'Filter revisions touching ' + f.path; pathBtn.setAttribute('data-filter-value', f.path);
        var curQ = searchInput ? searchInput.value.trim().toLowerCase() : '';
        pathBtn.setAttribute('aria-pressed', curQ && curQ === f.path.trim().toLowerCase() ? 'true' : 'false');
        pathBtn.addEventListener('click', function () {
          if (!searchInput) return;
          searchInput.value = (searchInput.value.trim().toLowerCase() === f.path.trim().toLowerCase()) ? '' : f.path;
          applyFilters();
        });
        row.appendChild(pathBtn);
        if (f.stat) { var statEl = document.createElement('span'); statEl.className = 'file-stat'; statEl.textContent = f.stat; row.appendChild(statEl); }
        var patchEl = null;
        if (f.patch) {
          patchEl = buildPatchView(f.patch, f.path, f.patchTokens); patchCount++;
          var patchBtn = document.createElement('button'); patchBtn.type = 'button'; patchBtn.className = 'file-patch-toggle';
          patchBtn.setAttribute('aria-expanded', 'false'); patchBtn.setAttribute('aria-label', 'Diff for ' + f.path); patchBtn.textContent = 'Diff';
          patchBtn.addEventListener('click', function () { var open = patchEl.hidden; patchEl.hidden = !open; patchBtn.setAttribute('aria-expanded', open ? 'true' : 'false'); syncBulkDiffBtn(); });
          row.appendChild(patchBtn);
        }
        item.appendChild(row); if (patchEl) item.appendChild(patchEl); filesWrap.appendChild(item);
      });
      if (node.filesOverflow > 0) {
        var more = document.createElement('span'); more.className = 'detail-empty';
        more.textContent = '+' + node.filesOverflow + ' more ' + (node.filesOverflow === 1 ? 'file' : 'files') + ' omitted';
        filesWrap.appendChild(more);
      }
    }
    var bulkDiffBtn = null; if (patchCount > 0) { bulkDiffBtn = document.createElement('button'); bulkDiffBtn.id = 'toggle-all-diffs-btn'; bulkDiffBtn.type = 'button'; bulkDiffBtn.className = 'bulk-diff-btn'; bulkDiffBtn.setAttribute('aria-expanded', 'false'); bulkDiffBtn.textContent = 'Expand all diffs'; bulkDiffBtn.addEventListener('click', toggleAllDiffs); } addKv(detailBody, 'Changed Files', filesWrap, bulkDiffBtn);

    var cliSection = document.createElement('div'); cliSection.className = 'cli-actions';
    var cliHeading = document.createElement('h3'); cliHeading.className = 'cli-actions-title';
    cliHeading.textContent = compareNode ? 'CLI Actions (Range Compare)' : 'CLI Actions';
    cliSection.appendChild(cliHeading);

    var safeRev = shellSafeArg(node.rev), safeChange = shellSafeArg(node.change), cliCommands = [];
    if (node.hasConflict) cliCommands.push({ cmd: 'ord resolve --show ' + safeRev, label: 'Copy resolve command' });
    if (compareNode) {
      var safeRevB = shellSafeArg(compareNode.rev), safeChangeB = shellSafeArg(compareNode.change);
      var rangeSpec = safeRev + '..' + safeRevB;
      cliCommands.push({ cmd: 'ord diff --from ' + safeRev + ' --to ' + safeRevB, label: 'Copy range diff command' });
      cliCommands.push({ cmd: 'ord range-diff ' + rangeSpec, label: 'Copy range-diff command' });
      if (node.change !== compareNode.change) {
        cliCommands.push({ cmd: 'ord rebase -s ' + safeChange + ' -d ' + safeChangeB, label: 'Copy targeted rebase command' });
      }
    } else {
      cliCommands.push({ cmd: 'ord diff -r ' + safeRev, label: 'Copy diff command' });
      cliCommands.push({ cmd: 'ord evolog -r ' + safeRev, label: 'Copy evolog command' });
      cliCommands.push({ cmd: 'ord rebase -s ' + safeChange + ' -d main', label: 'Copy rebase command' });
      cliCommands.push({ cmd: 'ord proof show ' + safeRev, label: 'Copy proof command' });
      if (node.runId) cliCommands.push({ cmd: 'ord undo --run ' + shellSafeArg(node.runId), label: 'Copy undo run command' });
    }
    cliCommands.forEach(function (item) { cliSection.appendChild(makeCliActionRow(item.cmd, item.label)); });
    detailBody.appendChild(cliSection);
    syncFilterPillStates(); writeHashState();
    if (restoreDetailFocus && detailHeading) detailHeading.focus();
  }

  function applyFilters() {
    var mode = runFilter ? runFilter.value : 'all', q = searchInput ? searchInput.value.trim().toLowerCase() : '', matched = {}, matchedCount = 0;
    if (conflictBtn) conflictBtn.setAttribute('aria-pressed', (conflictOnly || mode === 'conflicts') ? 'true' : 'false');
    for (var l = 0; l < legendBtns.length; l++) {
      var lKind = legendBtns[l].getAttribute('data-kind');
      legendBtns[l].setAttribute('aria-pressed', (activeKind === lKind || (lKind === 'conflicted' && (conflictOnly || mode === 'conflicts'))) ? 'true' : 'false');
    }
    nodes.forEach(function (n) {
      var okRun = mode === 'agents' ? !!n.runId : mode === 'human' ? !n.runId : mode === 'conflicts' ? !!n.hasConflict : mode.indexOf('run:') === 0 ? n.runId === mode.slice(4) : true;
      var okConflict = !conflictOnly || !!n.hasConflict;
      var okKind = !activeKind ? true : activeKind === 'conflicted' ? !!n.hasConflict : activeKind === 'working-copy' ? (n.kindClass === 'working-copy' || n.kind.indexOf('Working copy') === 0) : n.kindClass === activeKind;
      var okSearch = true;
      if (q) {
        var filePaths = (n.files || []).map(function (f) { return f.path; });
        okSearch = [n.change, n.rev, n.description, n.runId || '', n.signer || '', n.timestamp || '', n.opType || '', n.opTag || ''].concat(n.branches, n.tags, n.remotes, filePaths).join(' ').toLowerCase().indexOf(q) !== -1;
      }
      var isMatch = okRun && okConflict && okKind && okSearch; matched[n.idx] = isMatch; if (isMatch) matchedCount++;
    });
    matchedMap = matched; if (matchCountEl) matchCountEl.textContent = matchedCount + ' / ' + nodes.length + ' shown';
    var nodeEls = svg.querySelectorAll('.dag-node'), edgeEls = svg.querySelectorAll('.dag-edge');
    for (var i = 0; i < nodeEls.length; i++) nodeEls[i].classList.toggle('dimmed', !matched[Number(nodeEls[i].getAttribute('data-idx'))]);
    for (var j = 0; j < edgeEls.length; j++) edgeEls[j].classList.toggle('dimmed', !(matched[Number(edgeEls[j].getAttribute('data-from'))] || matched[Number(edgeEls[j].getAttribute('data-to'))]));
    var clusterEls = svg.querySelectorAll('.run-cluster'), runPills = svg.querySelectorAll('.run-cluster-pill');
    for (var k = 0; k < clusterEls.length; k++) {
      var runId = clusterEls[k].getAttribute('data-run');
      clusterEls[k].classList.toggle('dimmed', !nodes.some(function (n) { return n.runId === runId && matched[n.idx]; }));
    }
    for (var p = 0; p < runPills.length; p++) runPills[p].setAttribute('aria-pressed', mode === 'run:' + (runPills[p].getAttribute('data-run') || '') ? 'true' : 'false');
    syncFilterPillStates(); writeHashState();
  }

  function focusNodeEl(idx) {
    var targetEl = svg.querySelector('.dag-node[data-idx="' + idx + '"]');
    if (!targetEl || typeof targetEl.focus !== 'function') return;
    try { targetEl.focus({ preventScroll: true }); } catch (_err) { targetEl.focus(); }
  }
  function stepSelection(delta, skipFocus) {
    if (!nodes.length) return;
    var visible = [];
    for (var i = 0; i < nodes.length; i++) { if (matchedMap[nodes[i].idx] !== false) visible.push(nodes[i].idx); }
    if (!visible.length) { for (var j = 0; j < nodes.length; j++) visible.push(nodes[j].idx); }
    var pos = visible.indexOf(selectedIdx);
    var nextPos = pos === -1 ? (delta > 0 ? 0 : visible.length - 1) : Math.min(visible.length - 1, Math.max(0, pos + delta));
    var targetIdx = visible[nextPos];
    selectNode(targetIdx, false); centerNode(targetIdx); if (!skipFocus) focusNodeEl(targetIdx);
  }
  function jumpToWorkingCopy() {
    for (var i = 0; i < nodes.length; i++) {
      if (nodes[i].kindClass === 'working-copy' || nodes[i].kind.indexOf('Working copy') === 0) {
        selectNode(nodes[i].idx, false); centerNode(nodes[i].idx); focusNodeEl(nodes[i].idx);
        announceStatus('Jumped to working copy ' + nodes[i].change); return;
      }
    }
  }

  document.addEventListener('keydown', function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var target = e.target, tag = target && target.tagName ? target.tagName.toLowerCase() : '';
    var inInput = tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable); if (e.key === 'Tab' && shortcutGuide && !shortcutGuide.hidden) { var focusables = Array.prototype.slice.call(shortcutGuide.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')).filter(function (el) { return !el.disabled && !el.hidden; }); if (focusables.length) { var first = focusables[0], last = focusables[focusables.length - 1], active = document.activeElement; if (e.shiftKey) { if (!shortcutGuide.contains(active) || active === first) { e.preventDefault(); last.focus(); } } else if (!shortcutGuide.contains(active) || active === last) { e.preventDefault(); first.focus(); } } else e.preventDefault(); return; }
    if (e.key === 'Escape') {
      if (shortcutGuide && !shortcutGuide.hidden) { e.preventDefault(); setGuideOpen(false); return; }
      if (comparePicking) { e.preventDefault(); setComparePicking(false); return; }
      if (compareIdx !== -1) { clearCompare(); return; }
      if (target === searchInput) {
        e.preventDefault(); searchInput.blur();
      } else if (inInput && target && typeof target.blur === 'function') target.blur();
      else if (searchInput && searchInput.value) { searchInput.value = ''; applyFilters(); }
      else if (activeKind || conflictOnly) { activeKind = ''; conflictOnly = false; applyFilters(); }
      return;
    }
    if (target === searchInput) {
      if (e.key === 'Enter') { e.preventDefault(); stepSelection(e.shiftKey ? -1 : 1, true); return; }
      if (e.key === 'ArrowDown') { e.preventDefault(); stepSelection(1, true); return; }
      if (e.key === 'ArrowUp') { e.preventDefault(); stepSelection(-1, true); return; }
      return;
    }
    if (inInput) return;
    var inDetailOrGuide = !!(target && ((detailPanel && detailPanel.contains(target)) || (shortcutGuide && shortcutGuide.contains(target))));
    if (e.key === 'ArrowDown') { if (inDetailOrGuide) return; e.preventDefault(); stepSelection(1); return; }
    if (e.key === 'ArrowUp') { if (inDetailOrGuide) return; e.preventDefault(); stepSelection(-1); return; }
    if (!shortcutsEnabled) return;
    if (e.key === '/') { e.preventDefault(); if (searchInput) { searchInput.focus(); searchInput.select(); } }
    else if (e.key === 'j') { e.preventDefault(); stepSelection(1); }
    else if (e.key === 'k') { e.preventDefault(); stepSelection(-1); }
    else if (e.key === '@') { e.preventDefault(); jumpToWorkingCopy(); }
    else if (e.key === '+' || e.key === '=') { e.preventDefault(); zoomBy(1.2); }
    else if (e.key === '-' || e.key === '_') { e.preventDefault(); zoomBy(1 / 1.2); }
    else if (e.key === '0') { e.preventDefault(); resetView(); }
    else if (e.key === 'f' || e.key === 'F') { e.preventDefault(); fitView(); } else if (e.key === 'd' || e.key === 'D') { e.preventDefault(); toggleAllDiffs(); }
    else if (e.key === '?') { e.preventDefault(); setGuideOpen(shortcutGuide && shortcutGuide.hidden); }
  });

  function handleNodeActivate(idx, shiftKey) {
    if ((shiftKey || comparePicking) && selectedIdx !== -1 && idx !== selectedIdx) {
      var clearing = !comparePicking && compareIdx === idx;
      comparePicking = false;
      compareIdx = clearing ? -1 : idx;
      selectNode(selectedIdx, true);
      var cmpAnn = compareLabel(nodes[selectedIdx], nodes[idx]);
      announceStatus(clearing ? 'Range comparison cleared' : 'Range compare set: ' + cmpAnn.a + ' to ' + cmpAnn.b);
    } else { comparePicking = false; selectNode(idx, false); }
  }
  var nodeEls = svg.querySelectorAll('.dag-node');
  for (var i = 0; i < nodeEls.length; i++) {
    (function (el) {
      var idx = Number(el.getAttribute('data-idx'));
      el.addEventListener('click', function (e) { handleNodeActivate(idx, e.shiftKey); });
      el.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); handleNodeActivate(idx, e.shiftKey); }
      });
      el.addEventListener('focus', function () {
        if (Date.now() - lastPointerDown < 200) return; var vRect = svg.getBoundingClientRect(), nRect = el.getBoundingClientRect();
        if (vRect.width && vRect.height && (nRect.left < vRect.left || nRect.right > vRect.right || nRect.top < vRect.top || nRect.bottom > vRect.bottom)) centerNode(idx);
      });
    })(nodeEls[i]);
  }

  var runPillEls = svg.querySelectorAll('.run-cluster-pill');
  for (var rp = 0; rp < runPillEls.length; rp++) (function (el) {
    var rid = el.getAttribute('data-run') || '';
    el.addEventListener('click', function () { toggleRunFilter(rid); });
    el.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleRunFilter(rid); } });
  })(runPillEls[rp]);
  if (conflictBtn) conflictBtn.addEventListener('click', toggleConflictFilter);
  for (var lb = 0; lb < legendBtns.length; lb++) (function (btn) {
    btn.addEventListener('click', function () { toggleKindFilter(btn.getAttribute('data-kind') || ''); });
  })(legendBtns[lb]);

  function readHashState() { return window.__ordDagHash ? window.__ordDagHash.readHashState(nodes, runFilter) : { revIdx: -1, cmpIdx: -1, q: '', run: 'all', kind: '', conflicts: false }; }
  function writeHashState() { if (isHydratingHash || !window.__ordDagHash) return; var sel = nodes[selectedIdx], cmp = compareIdx !== -1 ? nodes[compareIdx] : null; window.__ordDagHash.writeHashState({ selectedIdx: selectedIdx, compareIdx: compareIdx, rev: sel ? sel.rev : '', cmp: cmp ? cmp.rev : '', q: searchInput ? searchInput.value.trim() : '', run: runFilter ? runFilter.value : 'all', kind: activeKind, conflicts: conflictOnly }); }
  function hydrateFromHash(isBoot) { isHydratingHash = true; try { var h = readHashState(); if (runFilter) runFilter.value = h.run; if (searchInput) searchInput.value = h.q; activeKind = h.kind; conflictOnly = h.conflicts; applyFilters(); if (nodes.length > 0) { var targetIdx = h.revIdx !== -1 ? h.revIdx : 0; compareIdx = h.cmpIdx; selectNode(targetIdx, compareIdx !== -1); if (!isBoot && h.revIdx !== -1) centerNode(targetIdx); } return h.revIdx; } finally { isHydratingHash = false; } }
  if (copyLinkBtn) copyLinkBtn.addEventListener('click', function () { writeHashState(); copyText(window.location.href, copyLinkBtn); }); if (runFilter) runFilter.addEventListener('change', applyFilters); if (searchInput) searchInput.addEventListener('input', applyFilters); window.addEventListener('hashchange', function () { hydrateFromHash(false); });
  if (hydrateFromHash(true) !== -1) { resetView(); centerNode(selectedIdx); } else resetView();
})();
"#;

//! Shared flat Cobalt `#2151DA` light/dark offline CSS stylesheet for proof
//! and provenance HTML viewers.

/// Base offline CSS stylesheet with WCAG 2.2 AA contrast tokens, explicit
/// `:focus-visible` outlines, two-pane desktop layout, and 320px narrow reflow.
pub const BASE_CSS: &str = r#"
:root {
  color-scheme: light dark;
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-subtle: #f2f4f6;
  --border: #758396;
  --control-border: #64748b;
  --control-border-hover: #475569;
  --text: #0f172a;
  --desc-text: #334155;
  --muted: #475569;
  --cobalt: #2151da;
  --accent: var(--cobalt);
  --accent-hover: #1a43b8;
  --accent-fg: #ffffff;
  --focus-ring: #1d4ed8;
  --card-bg: #ffffff;
  --card-selected-bg: #eff6ff;
  --ok-bg: #dcfce7;
  --ok-fg: #14532d;
  --ok-border: #15803d;
  --warn-bg: #fef3c7;
  --warn-fg: #78350f;
  --warn-border: #b45309;
  --err-bg: #fee2e2;
  --err-fg: #7f1d1d;
  --err-border: #b91c1c;
  --neutral-bg: #f2f4f6;
  --neutral-fg: #334155;
  --neutral-border: #64748b;
  --copied-bg: #dcfce7;
  --copied-fg: #14532d;
  --copied-border: #15803d;
  --radius-sm: 2px;
  --radius-md: 4px;
  --target-size-min: 24px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
:root[data-theme="light"] {
  color-scheme: light;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    color-scheme: dark;
    --bg: #0f172a;
    --surface: #111827;
    --surface-subtle: #1e293b;
    --border: #71829b;
    --control-border: #94a3b8;
    --control-border-hover: #cbd5e1;
    --text: #f8fafc;
    --desc-text: #cbd5e1;
    --muted: #cbd5e1;
    --cobalt: #60a5fa;
    --accent: var(--cobalt);
    --accent-hover: #93c5fd;
    --accent-fg: #0f172a;
    --focus-ring: #93c5fd;
    --card-bg: #1e293b;
    --card-selected-bg: #172554;
    --ok-bg: #052e16;
    --ok-fg: #86efac;
    --ok-border: #4ade80;
    --warn-bg: #451a03;
    --warn-fg: #fcd34d;
    --warn-border: #fbbf24;
    --err-bg: #450a0a;
    --err-fg: #fca5a5;
    --err-border: #f87171;
    --neutral-bg: #1e293b;
    --neutral-fg: #cbd5e1;
    --neutral-border: #94a3b8;
    --copied-bg: #052e16;
    --copied-fg: #86efac;
    --copied-border: #4ade80;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --bg: #0f172a;
  --surface: #111827;
  --surface-subtle: #1e293b;
  --border: #71829b;
  --control-border: #94a3b8;
  --control-border-hover: #cbd5e1;
  --text: #f8fafc;
  --desc-text: #cbd5e1;
  --muted: #cbd5e1;
  --cobalt: #60a5fa;
  --accent: var(--cobalt);
  --accent-hover: #93c5fd;
  --accent-fg: #0f172a;
  --focus-ring: #93c5fd;
  --card-bg: #1e293b;
  --card-selected-bg: #172554;
  --ok-bg: #052e16;
  --ok-fg: #86efac;
  --ok-border: #4ade80;
  --warn-bg: #451a03;
  --warn-fg: #fcd34d;
  --warn-border: #fbbf24;
  --err-bg: #450a0a;
  --err-fg: #fca5a5;
  --err-border: #f87171;
  --neutral-bg: #1e293b;
  --neutral-fg: #cbd5e1;
  --neutral-border: #94a3b8;
  --copied-bg: #052e16;
  --copied-fg: #86efac;
  --copied-border: #4ade80;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.45;
}
body { display: flex; flex-direction: column; }
.tabular-nums { font-variant-numeric: tabular-nums; }
.topbar {
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  width: 100%;
  flex-shrink: 0;
}
.topbar-inner {
  max-width: 1280px;
  margin: 0 auto;
  padding: 10px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  min-width: 0;
  max-width: 100%;
}
.brand-pill {
  font-size: 11px;
  font-weight: 600;
  color: var(--muted);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  padding: 2px 8px;
}
.brand-title {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  color: var(--text);
}
.subject-pill {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--text);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  padding: 2px 8px;
  max-width: 100%;
  overflow-wrap: anywhere;
}
.controls {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  max-width: 100%;
}
.cli-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  background: var(--surface-subtle);
  border: 1px solid var(--control-border);
  border-radius: var(--radius-md);
  padding: 3px 4px 3px 10px;
  max-width: 100%;
}
.cli-cmd {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--text);
  white-space: nowrap;
  overflow-x: auto;
  max-width: 420px;
}
.cli-copy-btn, .copy-btn, .theme-btn, .filter-tab, .filter-pill {
  min-height: var(--target-size-min);
  min-width: var(--target-size-min);
  font-family: var(--sans);
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  border-radius: var(--radius-md);
}
.cli-copy-btn {
  background: var(--accent);
  color: var(--accent-fg);
  border: 1px solid var(--accent);
  padding: 4px 12px;
  flex-shrink: 0;
}
.cli-copy-btn:hover {
  background: var(--accent-hover);
  border-color: var(--accent-hover);
}
.copy-btn, .theme-btn {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--control-border);
  padding: 4px 10px;
}
.copy-btn:hover, .theme-btn:hover {
  background: var(--surface-subtle);
  border-color: var(--control-border-hover);
}
.cli-copy-btn.copied, .copy-btn.copied {
  background: var(--copied-bg);
  color: var(--copied-fg);
  border-color: var(--copied-border);
}
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: var(--radius-md);
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.02em;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-border); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-border); }
.badge-err { background: var(--err-bg); color: var(--err-fg); border-color: var(--err-border); }
.badge-neutral { background: var(--neutral-bg); color: var(--neutral-fg); border-color: var(--neutral-border); }
.banner {
  border-bottom: 1px solid var(--border);
  width: 100%;
}
.banner-ok { background: var(--ok-bg); color: var(--ok-fg); }
.banner-warn { background: var(--warn-bg); color: var(--warn-fg); }
.banner-err { background: var(--err-bg); color: var(--err-fg); }
.banner-neutral { background: var(--surface-subtle); color: var(--text); }
.banner-inner {
  max-width: 1280px;
  margin: 0 auto;
  padding: 10px 20px;
  display: flex;
  align-items: baseline;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 13px;
}
.banner-label {
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  flex-shrink: 0;
}
.page {
  flex: 1;
  width: 100%;
  max-width: 1280px;
  margin: 0 auto;
  padding: 20px;
}
.workspace {
  display: grid;
  grid-template-columns: minmax(0, 42%) minmax(0, 58%);
  gap: 16px;
  align-items: start;
}
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  min-width: 0;
}
.panel-header {
  padding: 16px 20px 12px;
  border-bottom: 1px solid var(--border);
}
.panel-header-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.panel-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--text);
}
.panel-meta {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--muted);
}
.filter-row {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-top: 12px;
}
.filter-tab {
  background: transparent;
  color: var(--muted);
  border: none;
  border-bottom: 2px solid transparent;
  border-radius: 0;
  padding: 4px 2px 6px;
}
.filter-tab:hover { color: var(--text); }
.filter-tab[aria-pressed="true"] {
  color: var(--accent);
  border-bottom-color: var(--accent);
}
.filter-pill {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--control-border);
  padding: 3px 10px;
}
.filter-pill[aria-pressed="true"] {
  background: var(--card-selected-bg);
  border-color: var(--accent);
  color: var(--accent);
}
.list-items {
  display: flex;
  flex-direction: column;
}
.list-row {
  width: 100%;
  text-align: left;
  background: var(--card-bg);
  color: var(--text);
  border: none;
  border-bottom: 1px solid var(--border);
  border-left: 4px solid transparent;
  padding: 12px 18px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  cursor: pointer;
  font-family: var(--sans);
}
.list-row:last-child { border-bottom: none; }
.list-row:hover { background: var(--surface-subtle); }
.list-row.selected {
  background: var(--card-selected-bg);
  border-left-color: var(--accent);
}
.list-row[hidden] { display: none; }
.row-main { min-width: 0; flex: 1; }
.row-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--text);
  overflow-wrap: anywhere;
}
.row-sub {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--muted);
  margin-top: 2px;
  overflow-wrap: anywhere;
}
.panel-footer {
  padding: 14px 20px;
  background: var(--surface-subtle);
  border-top: 1px solid var(--border);
  border-bottom-left-radius: var(--radius-md);
  border-bottom-right-radius: var(--radius-md);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.footer-heading {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.summary-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 12.5px;
}
.summary-key { font-weight: 600; color: var(--text); }
.summary-val { font-family: var(--mono); font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
.inspector {
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.inspector-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--border);
  padding-bottom: 14px;
}
.inspector-kicker {
  font-size: 11px;
  font-weight: 600;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
  margin-bottom: 4px;
}
.inspector-title {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
  color: var(--text);
}
.kv-table-wrap {
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  overflow-x: auto;
}
.kv-table {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
}
.kv-table th, .kv-table td {
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
.kv-table tr:last-child th, .kv-table tr:last-child td { border-bottom: none; }
.kv-table th {
  width: 180px;
  background: var(--surface-subtle);
  color: var(--muted);
  font-size: 12.5px;
  font-weight: 600;
}
.kv-table td {
  font-family: var(--mono);
  font-size: 12.5px;
  color: var(--text);
  overflow-wrap: anywhere;
}
.stack-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}
.section-heading {
  margin: 0 0 10px;
  font-size: 14px;
  font-weight: 700;
  color: var(--text);
}
.projection-card {
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
}
.projection-list {
  padding: 10px 14px;
}
.projection-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}
.projection-row:last-child { border-bottom: none; }
.projection-key { font-size: 12.5px; font-weight: 600; color: var(--muted); }
.projection-val { font-family: var(--mono); font-size: 12px; color: var(--text); overflow-wrap: anywhere; }
.offline-note {
  padding: 10px 14px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  font-size: 12px;
  color: var(--muted);
}
.cli-action-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  padding: 6px 8px;
}
.empty-msg {
  padding: 20px;
  font-size: 13px;
  color: var(--muted);
}
.controls button:focus-visible,
.controls input:focus-visible,
.cli-copy-btn:focus-visible,
.copy-btn:focus-visible,
.theme-btn:focus-visible,
.filter-tab:focus-visible,
.filter-pill:focus-visible,
.list-row:focus-visible,
#detail-heading:focus-visible {
  outline: 2px solid var(--focus-ring);
  outline-offset: 2px;
}
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
@media (max-width: 900px) {
  .topbar-inner { padding: 10px 12px; }
  .page { padding: 12px; }
  .workspace { grid-template-columns: 1fr; overflow: visible; }
  .cli-cmd { max-width: min(220px, 100%); }
  .kv-table th { width: 120px; }
}
@media print {
  .controls, .filter-row { display: none; }
  .workspace { display: block; overflow: visible; }
  .panel { margin-bottom: 16px; }
}
"#;

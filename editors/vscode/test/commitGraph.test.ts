import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import test from "node:test";
import * as vm from "node:vm";
import type * as vscode from "vscode";
import { buildCommitGraphHtml } from "../src/commitGraphHtml";
import type * as CommitGraphProviderModule from "../src/commitGraphProvider";
import {
  computeGraphLayout,
  type GraphRow,
} from "../src/graphLayout";
import type { OrdClient } from "../src/ordClient";
import type { LogData, LogRevision, ShowData } from "../src/types";
import {
  createMockUriApi,
  MockThemeIcon,
  MockTreeItem,
  TreeItemCollapsibleState,
  withMockedVscode,
} from "./vscodeTestHelpers";

function makeRev(overrides: Partial<LogRevision> = {}): LogRevision {
  return {
    change_id: "chg:1111222233334444",
    revision: "rev1",
    parents: [],
    effective_parents: [],
    time: 1735600000000,
    timestamp: "2026-12-30T12:00:00Z",
    signer: "alice@ordinality.dev",
    agent_run: null,
    description: "Commit message",
    working_copy: false,
    has_conflict: false,
    branches: [],
    remotes: [],
    tags: [],
    ...overrides,
  };
}

test("computeGraphLayout handles linear chains, merges, forks, multiple roots, effective_parents, and conflicts", () => {
  assert.deepEqual(computeGraphLayout([]), { rows: [], maxLanes: 1 });

  // Merge DAG:
  //   revMerge (parents: [revA, revB], working_copy: true, has_conflict: true)
  //   revA     (parents: [revBase])
  //   revB     (parents: [revBase])
  //   revBase  (parents: []) -- root 1
  //   revOrph  (parents: []) -- root 2
  const revisions: LogRevision[] = [
    makeRev({
      revision: "revMerge",
      parents: ["revA", "revB"],
      working_copy: true,
      has_conflict: true,
      branches: ["main"],
    }),
    makeRev({ revision: "revA", parents: ["revBase"] }),
    makeRev({ revision: "revB", parents: ["revBase"] }),
    makeRev({ revision: "revBase", parents: [] }),
    makeRev({ revision: "revOrph", parents: [] }),
  ];

  const layout = computeGraphLayout(revisions);
  assert.equal(layout.rows.length, 5);
  assert.ok(layout.maxLanes >= 2, `expected >= 2 lanes for merge, got ${layout.maxLanes}`);

  const mergeRow = layout.rows[0];
  assert.equal(mergeRow.lane, 0);
  assert.equal(mergeRow.isMerge, true);
  assert.equal(mergeRow.isRoot, false);
  assert.ok(mergeRow.edges.some((e) => e.isMerge && e.toLane !== e.fromLane));

  const rowA = layout.rows[1];
  const rowB = layout.rows[2];
  assert.notEqual(rowA.lane, rowB.lane, "parallel branches should occupy distinct lanes");

  const root1 = layout.rows[3];
  const root2 = layout.rows[4];
  assert.equal(root1.isRoot, true);
  assert.equal(root2.isRoot, true);
  assert.equal(root2.edges.length, 0);

  // effective_parents fallback when direct parent is outside loaded window:
  const filteredLayout = computeGraphLayout([
    makeRev({
      revision: "revTop",
      parents: ["revHidden"],
      effective_parents: ["revBottom"],
    }),
    makeRev({ revision: "revBottom", parents: [] }),
  ]);
  assert.ok(
    filteredLayout.rows[0].edges.some((e) => e.isEffective),
    "expected effective edge when direct parent is not in window"
  );
});

test("buildCommitGraphHtml enforces strict CSP with no remote requests or inline scripts", () => {
  const html = buildCommitGraphHtml({
    cspSource: "vscode-webview://test-id",
    scriptUri: "vscode-webview://test-id/media/commitGraph.js",
    styleUri: "vscode-webview://test-id/media/commitGraph.css",
  });
  assert.match(
    html,
    /Content-Security-Policy" content="default-src 'none'; style-src vscode-webview:\/\/test-id; script-src vscode-webview:\/\/test-id; img-src vscode-webview:\/\/test-id data:"/
  );
  assert.doesNotMatch(html, /unsafe-inline|unsafe-eval|https?:\/\//i);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i);
  assert.match(html, /<script src="vscode-webview:\/\/test-id\/media\/commitGraph\.js"><\/script>/);
  assert.match(html, /id="btn-jump-wc"/);
  for (const id of [
    "filter-revset",
    "filter-revset-preset",
    "btn-revset-clear",
    "compare-banner",
    "btn-compare-pin",
    "btn-compare-wc",
    "btn-compare-swap",
    "btn-compare-exit",
  ]) {
    assert.match(html, new RegExp(`id="${id}"`), `expected element #${id}`);
  }
  for (const action of [
    "describe",
    "switch",
    "squash",
    "rebase",
    "split",
    "revert",
    "abandon",
    "evolog",
    "copyChangeId",
    "copyRevisionId",
  ]) {
    assert.match(
      html,
      new RegExp(`data-action="${action}"`),
      `expected detail action button for ${action}`
    );
  }
});

test("CommitGraphViewProvider respects Workspace Trust, renders graph data, handles filter, loadMore, inspectFiles, and all 10 actions", async () => {
  const posted: unknown[] = [];
  const executedCommands: Array<{ cmd: string; args: unknown[] }> = [];
  let messageListener: ((msg: unknown) => void) | undefined;
  let trusted = false;
  const logCalls: unknown[] = [];

  const vscodeStub = {
    Uri: createMockUriApi(),
    ThemeIcon: MockThemeIcon,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    workspace: {
      get isTrusted() {
        return trusted;
      },
    },
    commands: {
      executeCommand: async (cmd: string, ...args: unknown[]) => {
        executedCommands.push({ cmd, args });
      },
    },
    env: {
      clipboard: {
        writeText: async () => {},
      },
    },
  } as unknown as typeof vscode;

  const fakeClient = {
    log: async (opts: unknown): Promise<LogData> => {
      logCalls.push(opts);
      return {
        schema: "pqvcs/log/v1",
        mode: "revisions",
        revisions: [
          makeRev({
            revision: "rev3",
            change_id: "chg:3333",
            parents: ["rev2"],
            branches: ["main"],
            working_copy: true,
            description: "Main top",
          }),
          makeRev({
            revision: "rev2",
            change_id: "chg:2222",
            parents: ["rev1"],
            branches: ["feature"],
            has_conflict: true,
            description: "Middle conflicted commit",
          }),
          makeRev({
            revision: "rev1",
            change_id: "chg:1111",
            parents: [],
            description: "Main root commit",
          }),
        ],
      };
    },
    show: async (): Promise<ShowData> =>
      ({
        from: "rev2",
        to: "rev3",
        files: [{ path: "src/index.ts", change: "modified", binary: false, insertions: 3, deletions: 1 }],
      }) as unknown as ShowData,
  } as unknown as OrdClient;

  await withMockedVscode(vscodeStub, async () => {
    const { CommitGraphViewProvider } =
      require("../src/commitGraphProvider") as typeof CommitGraphProviderModule;
    const provider = new CommitGraphViewProvider(
      vscodeStub,
      vscodeStub.Uri.file("/ext"),
      () => (trusted ? fakeClient : undefined),
      () => "/repoA"
    );

    const mockWebviewView = {
      webview: {
        cspSource: "vscode-webview://unit",
        options: {},
        html: "",
        asWebviewUri: (uri: vscode.Uri) => uri.fsPath,
        postMessage: async (msg: unknown) => {
          posted.push(msg);
          return true;
        },
        onDidReceiveMessage: (cb: (msg: unknown) => void) => {
          messageListener = cb;
          return { dispose: () => {} };
        },
      },
      onDidDispose: () => ({ dispose: () => {} }),
    } as unknown as vscode.WebviewView;

    // Resolve in untrusted mode: never invokes ord, posts status="untrusted".
    provider.resolveWebviewView(mockWebviewView);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(logCalls.length, 0);
    assert.equal((posted[posted.length - 1] as { status: string }).status, "untrusted");

    // Grant trust and refresh -> invokes client.log and posts graphData with relativeTime and refs.
    trusted = true;
    await provider.refresh();
    assert.equal(logCalls.length, 1);
    const readyMsg = posted[posted.length - 1] as {
      type: string;
      status: string;
      repoName: string;
      rows: Array<GraphRow & { relativeTime?: string }>;
      refs: string[];
      totalCount: number;
    };
    assert.equal(readyMsg.type, "graphData");
    assert.equal(readyMsg.status, "ready");
    assert.equal(readyMsg.repoName, "repoA");
    assert.equal(readyMsg.rows.length, 3);
    assert.equal(readyMsg.totalCount, 3);
    assert.deepEqual(readyMsg.refs, ["feature", "main"]);
    assert.ok(
      typeof readyMsg.rows[0].relativeTime === "string" &&
        readyMsg.rows[0].relativeTime.length > 0,
      "expected relativeTime on graph rows"
    );

    // Filter by ref "main" -> traverses ancestry in memory without calling client.log again.
    await provider.handleMessage({
      type: "filter",
      selectedRef: "main",
      searchText: "",
      conflictsOnly: false,
    });
    assert.equal(logCalls.length, 1, "filtering must not re-run ord log");
    const mainAncestryMsg = posted[posted.length - 1] as {
      rows: Array<GraphRow & { relativeTime?: string }>;
      maxLanes: number;
      refs: string[];
      totalCount: number;
    };
    assert.deepEqual(
      mainAncestryMsg.rows.map((r) => r.revision.revision),
      ["rev3", "rev2", "rev1"]
    );
    assert.equal(mainAncestryMsg.maxLanes, 1);

    // Combine ref "main" with searchText "main" -> skips rev2 and bridges rev3 -> rev1 with an effective edge.
    await provider.handleMessage({
      type: "filter",
      selectedRef: "main",
      searchText: "main",
      conflictsOnly: false,
    });
    assert.equal(logCalls.length, 1, "filtering must not re-run ord log");
    const filteredMsg = posted[posted.length - 1] as {
      rows: Array<GraphRow & { relativeTime?: string }>;
      maxLanes: number;
      refs: string[];
      totalCount: number;
    };
    assert.deepEqual(
      filteredMsg.rows.map((r) => r.revision.revision),
      ["rev3", "rev1"]
    );
    assert.equal(filteredMsg.maxLanes, 1);
    assert.equal(filteredMsg.rows[0].edges[0].isEffective, true);
    assert.equal(filteredMsg.rows[1].edges.length, 0);
    assert.deepEqual(filteredMsg.refs, ["feature", "main"]);
    assert.equal(filteredMsg.totalCount, 3);

    // Clear filter before loadMore.
    await provider.handleMessage({
      type: "filter",
      selectedRef: "",
      searchText: "",
      conflictsOnly: false,
    });
    assert.equal(logCalls.length, 1);

    // Trigger loadMore -> increases limit from 50 to 100 (asks for limit+1 = 101).
    assert.ok(messageListener);
    await provider.handleMessage({ type: "loadMore" });
    assert.equal((logCalls[1] as { limit: number }).limit, 101);

    // Trigger inspectFiles -> posts revisionFiles.
    await provider.handleMessage({ type: "inspectFiles", revision: "rev3" });
    const filesMsg = posted[posted.length - 1] as {
      type: string;
      revision: string;
      files: Array<{ path: string }>;
    };
    assert.equal(filesMsg.type, "revisionFiles");
    assert.equal(filesMsg.revision, "rev3");
    assert.equal(filesMsg.files[0].path, "src/index.ts");

    // Trigger openFileDiff & all 10 revision actions.
    await provider.handleMessage({
      type: "openFileDiff",
      fromRev: "rev2",
      toRev: "rev3",
      path: "src/index.ts",
      change: "modified",
    });
    const actionToCommand: Array<[string, string]> = [
      ["evolog", "ordinality.inspectRevision"],
      ["switch", "ordinality.switch"],
      ["squash", "ordinality.squash"],
      ["rebase", "ordinality.rebase"],
      ["describe", "ordinality.describe"],
      ["abandon", "ordinality.abandon"],
      ["revert", "ordinality.revert"],
      ["split", "ordinality.split"],
      ["copyChangeId", "ordinality.copyChangeId"],
      ["copyRevisionId", "ordinality.copyRevisionId"],
    ];
    for (const [action] of actionToCommand) {
      await provider.handleMessage({
        type: "action",
        action,
        revision: "rev3",
        changeId: "chg:3333",
      });
    }
    assert.equal(executedCommands[0].cmd, "ordinality.openRevisionFileDiff");
    for (let i = 0; i < actionToCommand.length; i++) {
      const [action, expectedCmd] = actionToCommand[i];
      assert.equal(
        executedCommands[i + 1].cmd,
        expectedCmd,
        `expected action ${action} to dispatch ${expectedCmd}`
      );
    }

    provider.dispose();
  });
});

test("commitGraph.css and commitGraph.js use --vscode-* theme tokens instead of bare hex colors", () => {
  const mediaDir = path.resolve(__dirname, "../../media");
  const css = fs.readFileSync(path.join(mediaDir, "commitGraph.css"), "utf8");
  const js = fs.readFileSync(path.join(mediaDir, "commitGraph.js"), "utf8");

  // Every hex literal in commitGraph.css must appear inside a var(--vscode-..., ...) fallback.
  const cssLines = css.split(/\r?\n/);
  for (let i = 0; i < cssLines.length; i++) {
    const line = cssLines[i];
    if (/#[0-9a-fA-F]{3,8}\b/.test(line)) {
      assert.match(
        line,
        /var\(--vscode-/,
        `commitGraph.css:${i + 1} uses bare hex color without --vscode-* token: ${line.trim()}`
      );
    }
  }

  // Every hex literal in commitGraph.js must appear inside a var(--vscode-..., ...) fallback.
  const jsLines = js.split(/\r?\n/);
  for (let i = 0; i < jsLines.length; i++) {
    const line = jsLines[i];
    if (/#[0-9a-fA-F]{3,8}\b/.test(line)) {
      assert.match(
        line,
        /var\(--vscode-/,
        `commitGraph.js:${i + 1} uses bare hex color without --vscode-* token: ${line.trim()}`
      );
    }
  }
});

test("buildCommitGraphHtml provides WCAG 2.2 landmarks, h1, listbox, and live status regions", () => {
  const html = buildCommitGraphHtml({
    cspSource: "vscode-webview://test-id",
    scriptUri: "vscode-webview://test-id/media/commitGraph.js",
    styleUri: "vscode-webview://test-id/media/commitGraph.css",
  });

  // <header> contains the visually hidden <h1> and #repo-banner so all content sits in landmarks.
  const headerMatch = html.match(/<header>([\s\S]*?)<\/header>/);
  assert.ok(headerMatch, "expected <header> landmark");
  assert.match(headerMatch[1], /<h1 class="sr-only">Ordinality Commit Graph<\/h1>/);
  assert.match(headerMatch[1], /id="repo-banner"/);

  // <main> preserves native main landmark (must not override with role="region").
  const mainTag = html.match(/<main\b[^>]*>/);
  assert.ok(mainTag, "expected <main> landmark");
  assert.doesNotMatch(mainTag[0], /\brole="region"/);

  // #graph-rows uses role="listbox" with aria-label="Revisions".
  assert.match(html, /id="graph-rows"[^>]*role="listbox"[^>]*aria-label="Revisions"/);

  // Live status regions on #filter-status, #empty-state, and #detail-files-status (before #detail-files).
  assert.match(
    html,
    /id="filter-status"[^>]*class="sr-only"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/
  );
  assert.match(
    html,
    /id="empty-state"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/
  );
  const statusIdx = html.indexOf('id="detail-files-status"');
  const filesIdx = html.indexOf('id="detail-files"');
  assert.ok(statusIdx > 0 && filesIdx > statusIdx, "expected #detail-files-status before #detail-files");
  assert.match(
    html,
    /id="detail-files-status"[^>]*role="status"[^>]*aria-live="polite"/
  );
});

test("commitGraph.css enforces 24px minimum target sizes and theme-aware lane and file-kind colors", () => {
  const mediaDir = path.resolve(__dirname, "../../media");
  const css = fs.readFileSync(path.join(mediaDir, "commitGraph.css"), "utf8");

  assert.match(css, /\.sr-only\s*\{/);
  assert.match(css, /\.toolbar-input,\s*\.toolbar-select\s*\{[^}]*min-height:\s*24px;/s);
  assert.match(css, /\.toolbar-toggle\s*\{[^}]*min-height:\s*24px;/s);
  assert.match(css, /\.badge-clickable\s*\{[^}]*min-height:\s*24px;/s);
  assert.match(css, /\.toolbar-btn,\s*\.load-more-btn,\s*\.action-btn\s*\{[^}]*min-height:\s*24px;/s);
  assert.match(css, /\.icon-btn\s*\{[^}]*min-width:\s*24px;[^}]*min-height:\s*24px;/s);
  assert.match(
    css,
    /\.file-item\s*\{[^}]*width:\s*100%;[^}]*min-height:\s*24px;[^}]*background:\s*transparent;[^}]*color:\s*inherit;[^}]*text-align:\s*left;/s
  );
  // Explicit :focus-visible outlines on toolbar and detail controls using --vscode-focusBorder.
  for (const sel of [
    ".toolbar-input:focus-visible",
    ".toolbar-select:focus-visible",
    ".toolbar-toggle input:focus-visible",
    ".toolbar-btn:focus-visible",
    ".load-more-btn:focus-visible",
    ".action-btn:focus-visible",
    ".icon-btn:focus-visible",
  ]) {
    assert.ok(css.includes(sel), `expected ${sel} rule in commitGraph.css`);
  }
  assert.match(css, /\.icon-btn:focus-visible\s*\{[^}]*outline:[^;]*var\(--vscode-focusBorder/s);
  // Contrast fixes: no opacity: 0.9 or 16% color-mix on badges; theme-aware badge/error tokens.
  assert.doesNotMatch(css, /opacity:\s*0\.9\b/);
  assert.doesNotMatch(css, /color-mix\([^)]*16%/);
  for (const prop of [
    "--ord-badge-surface:",
    "--ord-badge-branch-fg:",
    "--ord-badge-remote-fg:",
    "--ord-badge-tag-fg:",
    "--ord-badge-conflict-fg:",
    "--ord-error-bg:",
    "--ord-error-fg:",
  ]) {
    assert.ok(css.includes(prop), `expected custom property ${prop} in commitGraph.css`);
  }
  // Narrow-viewport reflow rules at <= 480px.
  const narrowBlock = css.match(/@media\s*\(max-width:\s*480px\)\s*\{([\s\S]*)\}\s*$/);
  assert.ok(narrowBlock, "expected @media (max-width: 480px) reflow block");
  assert.match(narrowBlock[1], /\.graph-row\s*\{[^}]*height:\s*auto;[^}]*min-height:\s*var\(--ord-row-height\);[^}]*flex-wrap:\s*wrap;/s);
  assert.match(narrowBlock[1], /\.row-badges\s*\{[^}]*flex-wrap:\s*wrap;/s);
  assert.match(narrowBlock[1], /\.row-subject\s*\{[^}]*white-space:\s*normal;[^}]*overflow-wrap:\s*anywhere;/s);

  // Dark and light lane custom properties.
  for (let i = 0; i < 8; i++) {
    assert.match(css, new RegExp(`--ord-lane-${i}:`));
  }
  const lightBlock = css.match(
    /body\.vscode-light,\s*body\.vscode-high-contrast-light\s*\{([\s\S]*?)\}/
  );
  assert.ok(lightBlock, "expected light-theme override block");
  for (const hex of [
    "#0969da",
    "#1a7f37",
    "#8250df",
    "#bc4c00",
    "#cf222e",
    "#0550ae",
    "#116329",
    "#9a6700",
  ]) {
    assert.ok(
      lightBlock[1].includes(hex),
      `expected light-theme contrast fallback ${hex} in body.vscode-light block`
    );
  }
  for (const token of [
    "--vscode-gitDecoration-addedResourceForeground",
    "--vscode-gitDecoration-deletedResourceForeground",
    "--vscode-gitDecoration-modifiedResourceForeground",
    "--vscode-gitDecoration-renamedResourceForeground",
  ]) {
    assert.ok(css.includes(token), `expected ${token} in commitGraph.css`);
  }
});

test("commitGraph.js maintains roving tabIndex, restores focus across renders and close, renders native file buttons, and updates live regions", () => {
  const mediaDir = path.resolve(__dirname, "../../media");
  const js = fs.readFileSync(path.join(mediaDir, "commitGraph.js"), "utf8");

  class StubEl {
    tagName: string;
    id = "";
    type = "";
    value = "";
    checked = false;
    hidden = false;
    title = "";
    tabIndex = -1;
    dataset: Record<string, string> = {};
    attrs: Record<string, string> = {};
    childNodes: StubEl[] = [];
    parentNode: StubEl | null = null;
    private classes = new Set<string>();
    private _text = "";
    private listeners = new Map<string, Array<(ev: unknown) => void>>();
    classList = {
      contains: (c: string) => this.classes.has(c),
      toggle: (c: string, f?: boolean) => {
        const next = f === undefined ? !this.classes.has(c) : f;
        if (next) this.classes.add(c);
        else this.classes.delete(c);
        return next;
      },
    };
    constructor(tag: string, private doc: { activeElement: StubEl | null }) {
      this.tagName = tag.toUpperCase();
    }
    get className() {
      return Array.from(this.classes).join(" ");
    }
    set className(v: string) {
      this.classes = new Set(v.split(/\s+/).filter(Boolean));
    }
    get textContent() {
      return this._text;
    }
    set textContent(v: string) {
      this._text = String(v);
      for (const c of this.childNodes) c.parentNode = null;
      this.childNodes = [];
    }
    setAttribute(k: string, v: string) {
      this.attrs[k] = String(v);
    }
    getAttribute(k: string) {
      return this.attrs[k] ?? null;
    }
    appendChild(child: StubEl) {
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    contains(t: StubEl | null): boolean {
      for (let cur = t; cur; cur = cur.parentNode) if (cur === this) return true;
      return false;
    }
    closest(sel: string): StubEl | null {
      const cls = sel.startsWith(".") ? sel.slice(1) : "";
      for (let cur: StubEl | null = this; cur; cur = cur.parentNode) {
        if (cls && cur.classList.contains(cls)) return cur;
      }
      return null;
    }
    querySelectorAll(sel: string): StubEl[] {
      const cls = sel.startsWith(".") ? sel.slice(1) : "";
      const out: StubEl[] = [];
      const walk = (n: StubEl) => {
        for (const c of n.childNodes) {
          if (cls && c.classList.contains(cls)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel: string) {
      return this.querySelectorAll(sel)[0] || null;
    }
    addEventListener(type: string, cb: (ev: unknown) => void) {
      this.listeners.set(type, [...(this.listeners.get(type) || []), cb]);
    }
    dispatchEvent(type: string, ev: Record<string, unknown> = {}) {
      const payload = { target: this, preventDefault() {}, stopPropagation() {}, ...ev };
      for (const cb of this.listeners.get(type) || []) cb(payload);
    }
    focus() {
      this.doc.activeElement = this;
    }
    blur() {
      if (this.doc.activeElement === this) this.doc.activeElement = null;
    }
    select() {}
    scrollIntoView() {}
  }

  const docState: { activeElement: StubEl | null } = { activeElement: null };
  const body = new StubEl("body", docState);
  docState.activeElement = body;
  const byId = new Map<string, StubEl>();
  const mk = (id: string, tag = "div", parent: StubEl = body) => {
    const el = new StubEl(tag, docState);
    el.id = id;
    byId.set(id, el);
    parent.appendChild(el);
    return el;
  };

  const elSearch = mk("filter-search", "input");
  elSearch.type = "search";
  mk("filter-ref", "select");
  mk("filter-conflicts", "input").type = "checkbox";
  mk("btn-jump-wc", "button");
  mk("btn-refresh", "button");
  mk("repo-banner");
  const elFilterStatus = mk("filter-status");
  const elEmptyState = mk("empty-state");
  const elGraphRows = mk("graph-rows");
  mk("footer-bar");
  mk("btn-load-more", "button");
  const elDetailPanel = mk("detail-panel", "section");
  mk("detail-change-id", "span", elDetailPanel);
  mk("detail-rev-id", "span", elDetailPanel);
  mk("detail-description", "div", elDetailPanel);
  mk("detail-meta", "div", elDetailPanel);
  const elDetailRefs = mk("detail-refs", "div", elDetailPanel);
  const elDetailFilesStatus = mk("detail-files-status", "div", elDetailPanel);
  const elDetailFiles = mk("detail-files", "div", elDetailPanel);
  const elCloseDetail = mk("btn-close-detail", "button", elDetailPanel);

  const posted: Array<Record<string, unknown>> = [];
  const docListeners = new Map<string, Array<(ev: unknown) => void>>();
  const winListeners = new Map<string, Array<(ev: unknown) => void>>();
  vm.runInNewContext(js, {
    acquireVsCodeApi: () => ({ postMessage: (m: Record<string, unknown>) => posted.push(m) }),
    document: {
      get activeElement() {
        return docState.activeElement;
      },
      body,
      getElementById: (id: string) => byId.get(id) || null,
      createElement: (tag: string) => new StubEl(tag, docState),
      createElementNS: (_ns: string, tag: string) => new StubEl(tag, docState),
      createTextNode: (text: string) => Object.assign(new StubEl("#text", docState), { textContent: text }),
      querySelectorAll: () => [],
      addEventListener: (t: string, cb: (ev: unknown) => void) =>
        docListeners.set(t, [...(docListeners.get(t) || []), cb]),
    },
    window: {
      addEventListener: (t: string, cb: (ev: unknown) => void) =>
        winListeners.set(t, [...(winListeners.get(t) || []), cb]),
    },
  });
  const sendMsg = (data: unknown) => {
    for (const cb of winListeners.get("message") || []) cb({ data });
  };
  const sendDocKey = (ev: Record<string, unknown>) => {
    for (const cb of docListeners.get("keydown") || []) cb({ preventDefault() {}, target: body, ...ev });
  };

  const sampleRows = computeGraphLayout([
    makeRev({ revision: "rev3", change_id: "chg:3333", parents: ["rev2"], branches: ["main"], remotes: ["origin/main"], tags: ["v1.0"], description: "Top" }),
    makeRev({ revision: "rev2", change_id: "chg:2222", parents: ["rev1"], description: "Mid" }),
    makeRev({ revision: "rev1", change_id: "chg:1111", parents: [], description: "Root" }),
  ]).rows;

  // Roving tabIndex and ArrowDown navigation.
  sendMsg({ type: "graphData", status: "ready", repoName: "repo", rows: sampleRows, totalCount: 3, maxLanes: 1 });
  let rowEls = elGraphRows.querySelectorAll(".graph-row");
  assert.deepEqual(rowEls.map((r) => r.tabIndex), [0, -1, -1]);
  rowEls[0].focus();
  rowEls[0].dispatchEvent("keydown", { key: "ArrowDown" });
  assert.equal(docState.activeElement, rowEls[1]);
  assert.deepEqual(rowEls.map((r) => r.tabIndex), [-1, 0, -1]);

  // Focus restoration on re-render: exact match -> nearest remaining row -> #filter-search.
  sendMsg({ type: "graphData", status: "ready", repoName: "repo", rows: sampleRows, totalCount: 3, maxLanes: 1 });
  assert.equal(docState.activeElement?.dataset.revision, "rev2");
  sendMsg({ type: "graphData", status: "ready", repoName: "repo", rows: [sampleRows[0], sampleRows[2]], totalCount: 3, maxLanes: 1 });
  assert.equal(docState.activeElement?.dataset.revision, "rev1");
  sendMsg({ type: "graphData", status: "ready", repoName: "repo", rows: [], totalCount: 3, maxLanes: 1 });
  assert.equal(docState.activeElement, elSearch);

  // Typing in #filter-search must not lose focus when rows update.
  elSearch.focus();
  sendMsg({ type: "graphData", status: "ready", repoName: "repo", rows: sampleRows, totalCount: 3, maxLanes: 1 });
  assert.equal(docState.activeElement, elSearch);

  // #detail-files-status live messages, native <button> file items, and close focus restoration.
  rowEls = elGraphRows.querySelectorAll(".graph-row");
  rowEls[0].dispatchEvent("click");
  assert.equal(elDetailFilesStatus.textContent, "Loading changed files...");
  assert.equal(elDetailFilesStatus.hidden, false);
  sendMsg({ type: "revisionFiles", revision: "rev3", files: [] });
  assert.equal(elDetailFilesStatus.textContent, "(no file changes)");
  sendMsg({
    type: "revisionFiles",
    revision: "rev3",
    files: [{ path: "src/app.ts", change: "modified", insertions: 2, deletions: 1 }],
  });
  assert.equal(elDetailFilesStatus.hidden, true);
  assert.equal(elDetailFiles.childNodes[0].tagName, "BUTTON");
  assert.equal(elDetailFiles.childNodes[0].type, "button");
  assert.equal(elDetailFiles.childNodes[0].getAttribute("role"), null);

  elCloseDetail.focus();
  elCloseDetail.dispatchEvent("click");
  assert.equal(elDetailPanel.hidden, true);
  assert.equal(docState.activeElement?.dataset.revision, "rev3");

  // Error status switches #empty-state to role="alert" / aria-live="assertive".
  sendMsg({ type: "graphData", status: "error", message: "CLI failed", rows: [] });
  assert.equal(elEmptyState.getAttribute("role"), "alert");
  assert.equal(elEmptyState.getAttribute("aria-live"), "assertive");
  assert.equal(elFilterStatus.textContent, "");
  sendMsg({ type: "graphData", status: "loading", message: "Loading...", rows: [] });
  assert.equal(elEmptyState.getAttribute("role"), "status");
  assert.equal(elEmptyState.getAttribute("aria-live"), "polite");

  // Static row ref badges (no <button> inside role="option"), clickable detail ref badges, #filter-status counts, and Ctrl/Cmd+K shortcut.
  sendMsg({
    type: "graphData",
    status: "ready",
    repoName: "repo",
    filter: { searchText: "", selectedRef: "main", conflictsOnly: false },
    rows: [sampleRows[0], sampleRows[1]],
    totalCount: 3,
    maxLanes: 1,
  });
  assert.equal(elFilterStatus.textContent, "Showing 2 matching revisions.");
  rowEls = elGraphRows.querySelectorAll(".graph-row");
  const rowBadges = rowEls[0].querySelectorAll(".badge");
  assert.equal(rowBadges.length, 3);
  assert.ok(rowBadges.every((b) => b.tagName === "SPAN"), "row ref badges must be non-interactive spans");
  assert.ok(rowBadges[0].classList.contains("badge-active"), "active selectedRef row badge should carry badge-active");
  rowEls[0].dispatchEvent("click");
  const detailRefBtns = elDetailRefs.querySelectorAll(".badge-clickable");
  assert.equal(detailRefBtns.length, 3);
  assert.ok(detailRefBtns.every((b) => b.tagName === "BUTTON" && b.type === "button"));
  assert.equal(detailRefBtns[0].getAttribute("aria-pressed"), "true");
  detailRefBtns[0].dispatchEvent("click");
  assert.equal(posted[posted.length - 1].type, "filter");
  assert.equal(posted[posted.length - 1].selectedRef, "");

  // Bare '/' must not hijack focus; Ctrl+K and Cmd+K must focus #filter-search.
  rowEls[0].focus();
  sendDocKey({ key: "/" });
  assert.equal(docState.activeElement, rowEls[0], "bare '/' must not move focus to search");
  sendDocKey({ key: "k", ctrlKey: true });
  assert.equal(docState.activeElement, elSearch, "Ctrl+K must focus search");
  rowEls[0].focus();
  sendDocKey({ key: "K", metaKey: true });
  assert.equal(docState.activeElement, elSearch, "Cmd+K must focus search");

  // Single match uses singular phrasing; unfiltered render clears #filter-status.
  sendMsg({ type: "graphData", status: "ready", repoName: "repo", filter: { searchText: "Top", selectedRef: "", conflictsOnly: false }, rows: [sampleRows[0]], totalCount: 3, maxLanes: 1 });
  assert.equal(elFilterStatus.textContent, "Showing 1 matching revision.");
  sendMsg({ type: "graphData", status: "ready", repoName: "repo", filter: { searchText: "", selectedRef: "", conflictsOnly: false }, rows: sampleRows, totalCount: 3, maxLanes: 1 });
  assert.equal(elFilterStatus.textContent, "");
});

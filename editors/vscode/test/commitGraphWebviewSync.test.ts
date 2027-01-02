import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import test from "node:test";
import * as vm from "node:vm";
import type { LogRevision } from "../src/types";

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

test("commitGraph.js syncs restored filters, clears on Escape, resets on repo switch, and renders file errors with Retry", () => {
  type Listener = (ev: Record<string, unknown>) => void;

  class FakeElement {
    public tagName: string;
    public id = "";
    public className = "";
    public type = "";
    public value = "";
    public checked = false;
    public hidden = false;
    public tabIndex = 0;
    public title = "";
    public dataset: Record<string, string> = {};
    public attributes: Record<string, string> = {};
    public children: FakeElement[] = [];
    public parentNode: FakeElement | null = null;
    private _textContent = "";
    private listeners = new Map<string, Listener[]>();

    constructor(tagName: string, id = "") {
      this.tagName = tagName.toUpperCase();
      this.id = id;
    }

    get childNodes() {
      return this.children;
    }

    get textContent(): string {
      if (this.children.length === 0) return this._textContent;
      return this.children.map((c) => c.textContent).join("");
    }

    set textContent(val: string) {
      this._textContent = val;
      this.children = [];
    }

    public classList = {
      toggle: (cls: string, force?: boolean) => {
        const parts = new Set(this.className.split(/\s+/).filter(Boolean));
        if (force === undefined) {
          if (parts.has(cls)) parts.delete(cls);
          else parts.add(cls);
        } else if (force) {
          parts.add(cls);
        } else {
          parts.delete(cls);
        }
        this.className = Array.from(parts).join(" ");
      },
      contains: (cls: string) => this.className.split(/\s+/).includes(cls),
    };

    appendChild(child: FakeElement) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    }

    setAttribute(k: string, v: string) {
      this.attributes[k] = String(v);
    }

    getAttribute(k: string) {
      return this.attributes[k] ?? null;
    }

    addEventListener(type: string, cb: Listener) {
      const list = this.listeners.get(type) ?? [];
      list.push(cb);
      this.listeners.set(type, list);
    }

    dispatchEvent(type: string, ev: Record<string, unknown> = {}) {
      for (const cb of this.listeners.get(type) ?? []) {
        cb({
          target: this,
          preventDefault: () => {},
          stopPropagation: () => {},
          ...ev,
        });
      }
    }

    contains(other: unknown): boolean {
      if (other === this) return true;
      return this.children.some((c) => c.contains(other));
    }

    querySelectorAll(selector: string): FakeElement[] {
      const cls = selector.startsWith(".") ? selector.slice(1) : null;
      const results: FakeElement[] = [];
      const walk = (node: FakeElement) => {
        for (const child of node.children) {
          if (cls && child.classList.contains(cls)) {
            results.push(child);
          }
          walk(child);
        }
      };
      walk(this);
      return results;
    }

    querySelector(selector: string): FakeElement | null {
      return this.querySelectorAll(selector)[0] ?? null;
    }

    focus() {}
    blur() {}
    select() {}
  }

  const elementsById = new Map<string, FakeElement>();
  const register = (tag: string, id: string) => {
    const el = new FakeElement(tag, id);
    elementsById.set(id, el);
    return el;
  };

  const elSearch = register("input", "filter-search");
  const elRef = register("select", "filter-ref");
  const elConflicts = register("input", "filter-conflicts");
  elConflicts.type = "checkbox";
  register("button", "btn-jump-wc");
  register("button", "btn-refresh");
  register("div", "repo-banner");
  register("div", "empty-state");
  const elGraphRows = register("div", "graph-rows");
  register("div", "footer-bar");
  register("button", "btn-load-more");
  const elDetailPanel = register("section", "detail-panel");
  elDetailPanel.hidden = true;
  register("span", "detail-change-id");
  register("span", "detail-rev-id");
  register("div", "detail-description");
  register("div", "detail-meta");
  register("div", "detail-refs");
  const elDetailFiles = register("div", "detail-files");
  register("button", "btn-close-detail");

  const postedMessages: Array<Record<string, unknown>> = [];
  const docListeners = new Map<string, Listener[]>();
  const winListeners = new Map<string, Listener[]>();

  const documentStub = {
    activeElement: null as FakeElement | null,
    getElementById: (id: string) => elementsById.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
    createElementNS: (_ns: string, tag: string) => new FakeElement(tag),
    createTextNode: (text: string) => {
      const node = new FakeElement("#text");
      node.textContent = text;
      return node;
    },
    querySelectorAll: () => [],
    addEventListener: (type: string, cb: Listener) => {
      const list = docListeners.get(type) ?? [];
      list.push(cb);
      docListeners.set(type, list);
    },
  };

  const windowStub = {
    addEventListener: (type: string, cb: Listener) => {
      const list = winListeners.get(type) ?? [];
      list.push(cb);
      winListeners.set(type, list);
    },
  };

  const mediaDir = path.resolve(__dirname, "../../media");
  const scriptSrc = fs.readFileSync(path.join(mediaDir, "commitGraph.js"), "utf8");
  vm.runInNewContext(scriptSrc, {
    document: documentStub,
    window: windowStub,
    acquireVsCodeApi: () => ({
      postMessage: (msg: Record<string, unknown>) =>
        postedMessages.push(JSON.parse(JSON.stringify(msg)) as Record<string, unknown>),
    }),
  });

  const dispatchMessage = (data: Record<string, unknown>) => {
    for (const cb of winListeners.get("message") ?? []) {
      cb({ data });
    }
  };
  const dispatchKeydown = (key: string) => {
    for (const cb of docListeners.get("keydown") ?? []) {
      cb({ key, preventDefault: () => {}, target: null });
    }
  };

  assert.deepEqual(postedMessages[0], { type: "ready" });

  // 1. Host echoes restored filter on graphData -> toolbar controls match.
  const revA = makeRev({
    revision: "revA1",
    change_id: "chg:aaaa1111",
    branches: ["main"],
    has_conflict: true,
    description: "Fix bug in parser",
  });
  dispatchMessage({
    type: "graphData",
    status: "ready",
    repoKey: "repo-1",
    repoName: "repoA",
    filter: { searchText: "bug", selectedRef: "main", conflictsOnly: true },
    rows: [
      {
        revision: revA,
        index: 0,
        lane: 0,
        colorIndex: 0,
        incomingLanes: [],
        edges: [],
        isRoot: true,
        isMerge: false,
        relativeTime: "2m ago",
      },
    ],
    maxLanes: 1,
    hasMore: false,
    refs: ["main", "feature"],
    totalCount: 1,
  });

  assert.equal(elSearch.value, "bug");
  assert.equal(elRef.value, "main");
  assert.equal(elConflicts.checked, true);

  // Pressing Escape clears restored filter (search, ref, and conflicts).
  dispatchKeydown("Escape");
  assert.equal(elSearch.value, "");
  assert.equal(elRef.value, "");
  assert.equal(elConflicts.checked, false);
  assert.deepEqual(postedMessages[postedMessages.length - 1], {
    type: "filter",
    searchText: "",
    selectedRef: "",
    conflictsOnly: false,
  });

  // 2. Click row -> inspectFiles fails -> error message + Retry button rendered (not "(no file changes)").
  const rowEl = elGraphRows.querySelector(".graph-row");
  assert.ok(rowEl);
  rowEl.dispatchEvent("click");
  assert.equal(elDetailPanel.hidden, false);
  assert.deepEqual(postedMessages[postedMessages.length - 1], {
    type: "inspectFiles",
    revision: "revA1",
  });

  dispatchMessage({
    type: "revisionFiles",
    status: "error",
    revision: "revA1",
    errorMessage: "ord show [lock_timeout]: repo locked",
  });
  assert.doesNotMatch(elDetailFiles.textContent, /\(no file changes\)/);
  assert.match(elDetailFiles.textContent, /ord show \[lock_timeout\]: repo locked/);
  const retryBtn = elDetailFiles.querySelector(".detail-files-retry-btn");
  assert.ok(retryBtn, "expected Retry button in detail-files error box");

  retryBtn.dispatchEvent("click");
  assert.deepEqual(postedMessages[postedMessages.length - 1], {
    type: "inspectFiles",
    revision: "revA1",
  });
  assert.match(elDetailFiles.textContent, /Loading changed files/);

  // 3. Re-select ref "main" on repoA, then switch to repoB (which also has "main").
  dispatchMessage({
    type: "graphData",
    status: "ready",
    repoKey: "repo-1",
    repoName: "repoA",
    filter: { searchText: "parser", selectedRef: "main", conflictsOnly: true },
    rows: [
      {
        revision: revA,
        index: 0,
        lane: 0,
        colorIndex: 0,
        incomingLanes: [],
        edges: [],
        isRoot: true,
        isMerge: false,
        relativeTime: "2m ago",
      },
    ],
    maxLanes: 1,
    hasMore: false,
    refs: ["main"],
    totalCount: 1,
  });
  assert.equal(elRef.value, "main");
  assert.equal(elDetailPanel.hidden, false);

  const revB = makeRev({
    revision: "revB1",
    change_id: "chg:bbbb2222",
    branches: ["main"],
    description: "Repo B initial",
  });
  dispatchMessage({
    type: "graphData",
    status: "ready",
    repoKey: "repo-2",
    repoName: "repoB",
    filter: { searchText: "", selectedRef: "", conflictsOnly: false },
    rows: [
      {
        revision: revB,
        index: 0,
        lane: 0,
        colorIndex: 0,
        incomingLanes: [],
        edges: [],
        isRoot: true,
        isMerge: false,
        relativeTime: "1m ago",
      },
    ],
    maxLanes: 1,
    hasMore: false,
    refs: ["main"],
    totalCount: 1,
  });
  assert.equal(elSearch.value, "");
  assert.equal(elRef.value, "", "repo switch must reset selectedRef even when both repos share 'main'");
  assert.equal(elConflicts.checked, false);
  assert.equal(elDetailPanel.hidden, true, "repo switch must close stale detail panel");
});

test("commitGraph.js wires revset bar, presets, error recovery, compare mode (m/Compare.../Compare with @/Swap/Exit/Escape), and openFileDiff", () => {
  type Listener = (ev: Record<string, unknown>) => void;

  class FakeElement {
    public tagName: string;
    public id = "";
    public className = "";
    public type = "";
    public value = "";
    public checked = false;
    public hidden = false;
    public tabIndex = 0;
    public title = "";
    public dataset: Record<string, string> = {};
    public attributes: Record<string, string> = {};
    public children: FakeElement[] = [];
    public parentNode: FakeElement | null = null;
    private _textContent = "";
    private listeners = new Map<string, Listener[]>();

    constructor(tagName: string, id = "") {
      this.tagName = tagName.toUpperCase();
      this.id = id;
    }
    get childNodes() {
      return this.children;
    }
    get textContent(): string {
      return this.children.length === 0 ? this._textContent : this.children.map((c) => c.textContent).join("");
    }
    set textContent(val: string) {
      this._textContent = val;
      this.children = [];
    }
    public classList = {
      toggle: (cls: string, force?: boolean) => {
        const parts = new Set(this.className.split(/\s+/).filter(Boolean));
        if (force === undefined) {
          if (parts.has(cls)) parts.delete(cls);
          else parts.add(cls);
        } else if (force) parts.add(cls);
        else parts.delete(cls);
        this.className = Array.from(parts).join(" ");
      },
      contains: (cls: string) => this.className.split(/\s+/).includes(cls),
    };
    appendChild(child: FakeElement) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    }
    setAttribute(k: string, v: string) {
      this.attributes[k] = String(v);
    }
    getAttribute(k: string) {
      return this.attributes[k] ?? null;
    }
    addEventListener(type: string, cb: Listener) {
      this.listeners.set(type, [...(this.listeners.get(type) ?? []), cb]);
    }
    dispatchEvent(type: string, ev: Record<string, unknown> = {}) {
      for (const cb of this.listeners.get(type) ?? []) {
        cb({ target: this, preventDefault: () => {}, stopPropagation: () => {}, ...ev });
      }
    }
    contains(other: unknown): boolean {
      return other === this || this.children.some((c) => c.contains(other));
    }
    querySelectorAll(selector: string): FakeElement[] {
      const cls = selector.startsWith(".") ? selector.slice(1) : null;
      const results: FakeElement[] = [];
      const walk = (node: FakeElement) => {
        for (const child of node.children) {
          if (cls && child.classList.contains(cls)) results.push(child);
          walk(child);
        }
      };
      walk(this);
      return results;
    }
    querySelector(selector: string): FakeElement | null {
      return this.querySelectorAll(selector)[0] ?? null;
    }
    focus() {}
    blur() {}
    select() {}
  }

  const elementsById = new Map<string, FakeElement>();
  const register = (tag: string, id: string, parent?: FakeElement) => {
    const el = new FakeElement(tag, id);
    elementsById.set(id, el);
    if (parent) parent.appendChild(el);
    return el;
  };

  register("input", "filter-search");
  register("select", "filter-ref");
  register("input", "filter-conflicts").type = "checkbox";
  const elRevset = register("input", "filter-revset");
  const elRevsetPreset = register("select", "filter-revset-preset");
  for (const preset of ["", "ancestors(@)", "conflicts()"]) {
    const opt = new FakeElement("option");
    opt.value = preset;
    elRevsetPreset.appendChild(opt);
  }
  const elRevsetClear = register("button", "btn-revset-clear");
  elRevsetClear.hidden = true;
  register("button", "btn-jump-wc");
  register("button", "btn-refresh");
  register("div", "repo-banner");
  const elCompareBanner = register("div", "compare-banner");
  elCompareBanner.hidden = true;
  const elCompareBannerText = register("span", "compare-banner-text", elCompareBanner);
  register("button", "btn-compare-cancel", elCompareBanner);
  register("div", "filter-status");
  const elEmptyState = register("div", "empty-state");
  const elGraphRows = register("div", "graph-rows");
  register("div", "footer-bar");
  register("button", "btn-load-more");
  const elDetailPanel = register("section", "detail-panel");
  elDetailPanel.hidden = true;
  const elDetailHeader = register("div", "detail-header", elDetailPanel);
  register("span", "detail-change-id", elDetailHeader);
  register("span", "detail-rev-id", elDetailHeader);
  register("div", "detail-description", elDetailHeader);
  register("div", "detail-meta", elDetailHeader);
  register("div", "detail-refs", elDetailHeader);
  const elComparePin = register("button", "btn-compare-pin", elDetailHeader);
  const elCompareWc = register("button", "btn-compare-wc", elDetailHeader);
  const elCompareHeader = register("div", "compare-header", elDetailPanel);
  elCompareHeader.hidden = true;
  const elCompareTitle = register("span", "compare-title", elCompareHeader);
  const elCompareSummary = register("span", "compare-summary", elCompareHeader);
  const elCompareSwap = register("button", "btn-compare-swap", elCompareHeader);
  const elCompareExit = register("button", "btn-compare-exit", elCompareHeader);
  register("div", "detail-files-status", elDetailPanel);
  const elDetailFiles = register("div", "detail-files", elDetailPanel);
  register("button", "btn-close-detail", elDetailHeader);

  const posted: Array<Record<string, unknown>> = [];
  const docListeners = new Map<string, Listener[]>();
  const winListeners = new Map<string, Listener[]>();
  const mediaDir = path.resolve(__dirname, "../../media");
  const scriptSrc = fs.readFileSync(path.join(mediaDir, "commitGraph.js"), "utf8");
  vm.runInNewContext(scriptSrc, {
    document: {
      activeElement: null as FakeElement | null,
      getElementById: (id: string) => elementsById.get(id) ?? null,
      createElement: (tag: string) => new FakeElement(tag),
      createElementNS: (_ns: string, tag: string) => new FakeElement(tag),
      createTextNode: (text: string) => Object.assign(new FakeElement("#text"), { textContent: text }),
      querySelectorAll: () => [],
      addEventListener: (t: string, cb: Listener) => docListeners.set(t, [...(docListeners.get(t) ?? []), cb]),
    },
    window: {
      addEventListener: (t: string, cb: Listener) => winListeners.set(t, [...(winListeners.get(t) ?? []), cb]),
    },
    acquireVsCodeApi: () => ({
      postMessage: (m: Record<string, unknown>) => posted.push(JSON.parse(JSON.stringify(m)) as Record<string, unknown>),
    }),
  });

  const dispatchMessage = (data: Record<string, unknown>) => {
    for (const cb of winListeners.get("message") ?? []) cb({ data });
  };
  const dispatchKeydown = (key: string) => {
    for (const cb of docListeners.get("keydown") ?? []) cb({ key, preventDefault: () => {}, target: null });
  };

  const rev2 = makeRev({ revision: "rev2", change_id: "chg:2222aaaa", working_copy: true, description: "WC" });
  const rev1 = makeRev({ revision: "rev1", change_id: "chg:1111bbbb", description: "Base" });
  const sampleRows = [
    { revision: rev2, index: 0, lane: 0, colorIndex: 0, incomingLanes: [], edges: [], isRoot: false, isMerge: false, relativeTime: "1m ago" },
    { revision: rev1, index: 1, lane: 0, colorIndex: 0, incomingLanes: [], edges: [], isRoot: true, isMerge: false, relativeTime: "5m ago" },
  ];

  // 1. Revset input submit, preset select, invalid revset alert + one-click Clear recovery.
  elRevset.value = "ancestors(@)";
  elRevset.dispatchEvent("keydown", { key: "Enter" });
  assert.deepEqual(posted[posted.length - 1], { type: "setRevset", revset: "ancestors(@)" });
  assert.equal(elRevsetClear.hidden, false);

  elRevsetPreset.value = "conflicts()";
  elRevsetPreset.dispatchEvent("change");
  assert.equal(elRevset.value, "conflicts()");
  assert.deepEqual(posted[posted.length - 1], { type: "setRevset", revset: "conflicts()" });

  dispatchMessage({
    type: "graphData",
    status: "error",
    repoKey: "repo-1",
    repoName: "repoA",
    filter: { searchText: "", selectedRef: "", conflictsOnly: false, revset: "bad(((" },
    message: "ord log [invalid_revset]: parse error",
    rows: [],
    totalCount: 0,
  });
  assert.equal(elEmptyState.getAttribute("role"), "alert");
  const recoveryClearBtn = elEmptyState.querySelector(".revset-error-clear-btn");
  assert.ok(recoveryClearBtn, "expected Clear revset recovery button in error alert");
  recoveryClearBtn.dispatchEvent("click");
  assert.deepEqual(posted[posted.length - 1], { type: "setRevset", revset: "" });

  // 2. Load rows, press 'm' on base row to pin, click target row -> compareRevisions + compareFiles + openFileDiff.
  dispatchMessage({
    type: "graphData",
    status: "ready",
    repoKey: "repo-1",
    repoName: "repoA",
    filter: { searchText: "", selectedRef: "", conflictsOnly: false, revset: "" },
    rows: sampleRows,
    totalCount: 2,
    maxLanes: 1,
  });
  const rowEls = elGraphRows.querySelectorAll(".graph-row");
  rowEls[1].dispatchEvent("keydown", { key: "m" });
  assert.equal(rowEls[1].classList.contains("compare-base"), true);
  assert.equal(elCompareBanner.hidden, false);
  assert.match(elCompareBannerText.textContent, /1111bbbb/);

  rowEls[0].dispatchEvent("click");
  assert.deepEqual(posted[posted.length - 1], { type: "compareRevisions", fromRev: "rev1", toRev: "rev2" });

  dispatchMessage({
    type: "compareFiles",
    status: "ready",
    fromRev: "rev1",
    toRev: "rev2",
    requestedFromRev: "rev1",
    requestedToRev: "rev2",
    files: [{ path: "src/main.ts", change: "modified", insertions: 4, deletions: 1 }],
    summary: { files: 1, insertions: 4, deletions: 1 },
  });
  assert.equal(elDetailPanel.hidden, false);
  assert.equal(elCompareHeader.hidden, false);
  assert.equal(elDetailHeader.hidden, true);
  assert.match(elCompareTitle.textContent, /1111bbbb -> 2222aaaa/);
  assert.match(elCompareSummary.textContent, /1 file \(\+4 -1\)/);

  const fileBtn = elDetailFiles.querySelector(".file-item");
  assert.ok(fileBtn);
  fileBtn.dispatchEvent("click");
  assert.deepEqual(posted[posted.length - 1], {
    type: "openFileDiff",
    fromRev: "rev1",
    toRev: "rev2",
    path: "src/main.ts",
    change: "modified",
  });

  // 3. Swap reverses endpoints; Escape cancels compare mode before closing selected details.
  elCompareSwap.dispatchEvent("click");
  assert.deepEqual(posted[posted.length - 1], { type: "compareRevisions", fromRev: "rev2", toRev: "rev1" });

  // Select rev1 first, then click Compare with @, then press Escape: exits compare mode while keeping detail open.
  elCompareExit.dispatchEvent("click");
  assert.equal(elCompareBanner.hidden, true);
  rowEls[1].dispatchEvent("click");
  assert.equal(elDetailPanel.hidden, false);
  elCompareWc.dispatchEvent("click");
  assert.deepEqual(posted[posted.length - 1], { type: "compareRevisions", fromRev: "rev1", toRev: "rev2" });
  dispatchKeydown("Escape");
  assert.equal(elCompareBanner.hidden, true);
  assert.equal(elDetailHeader.hidden, false);
  assert.equal(elDetailPanel.hidden, false, "Escape must exit compare mode before closing details");

  // 4. Pin via Compare... button, then repo switch exits compare mode cleanly.
  elComparePin.dispatchEvent("click");
  assert.equal(elCompareBanner.hidden, false);
  dispatchMessage({
    type: "graphData",
    status: "ready",
    repoKey: "repo-2",
    repoName: "repoB",
    filter: { searchText: "", selectedRef: "", conflictsOnly: false, revset: "" },
    rows: [],
    totalCount: 0,
    maxLanes: 1,
  });
  assert.equal(elCompareBanner.hidden, true, "repo switch must exit compare mode");
});

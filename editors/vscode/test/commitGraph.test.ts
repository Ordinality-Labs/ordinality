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
  filterRevisionsForLayout,
  type GraphRow,
} from "../src/graphLayout";
import { OrdClient, OrdClientError } from "../src/ordClient";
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

test("filterRevisionsForLayout and computeGraphLayout produce continuous lanes with no dangling segments", () => {
  // DAG:
  //   rev4 (main, wc) -> rev3 (hidden) -> rev2 (main) -> rev1 (root)
  //   revSide (feature, conflict) -> rev1
  const allRevs: LogRevision[] = [
    makeRev({
      revision: "rev4",
      change_id: "chg:4444",
      parents: ["rev3"],
      branches: ["main"],
      working_copy: true,
      description: "Top main commit",
    }),
    makeRev({
      revision: "rev3",
      change_id: "chg:3333",
      parents: ["rev2"],
      description: "Intermediate commit",
    }),
    makeRev({
      revision: "revSide",
      change_id: "chg:5555",
      parents: ["rev1"],
      branches: ["feature"],
      has_conflict: true,
      description: "Conflicted side branch",
    }),
    makeRev({
      revision: "rev2",
      change_id: "chg:2222",
      parents: ["rev1"],
      branches: ["main"],
      description: "Earlier main commit",
    }),
    makeRev({
      revision: "rev1",
      change_id: "chg:1111",
      parents: [],
      description: "Initial root",
    }),
  ];

  // Filter by ref "main": keeps rev4 and rev2 (skipping rev3 and rev1).
  const mainFiltered = filterRevisionsForLayout(allRevs, { selectedRef: "main" });
  assert.deepEqual(
    mainFiltered.map((r) => r.revision),
    ["rev4", "rev2"]
  );
  assert.deepEqual(mainFiltered[0].effective_parents, ["rev2"]);
  assert.deepEqual(mainFiltered[1].effective_parents, []);

  const mainLayout = computeGraphLayout(mainFiltered, {
    pruneMissingParents: true,
  });
  assert.equal(mainLayout.maxLanes, 1);
  assert.equal(mainLayout.rows[0].lane, 0);
  assert.equal(mainLayout.rows[0].edges.length, 1);
  assert.equal(mainLayout.rows[0].edges[0].fromLane, 0);
  assert.equal(mainLayout.rows[0].edges[0].toLane, 0);
  assert.equal(mainLayout.rows[0].edges[0].isEffective, true);
  // rev2 receives lane 0 from rev4 and terminates cleanly with no dangling downward edges.
  assert.equal(mainLayout.rows[1].lane, 0);
  assert.deepEqual(mainLayout.rows[1].incomingLanes, [{ lane: 0, colorIndex: 0 }]);
  assert.equal(mainLayout.rows[1].edges.length, 0);

  // Filter by conflictsOnly: keeps only revSide with no dangling lanes.
  const conflictFiltered = filterRevisionsForLayout(allRevs, {
    conflictsOnly: true,
  });
  assert.deepEqual(
    conflictFiltered.map((r) => r.revision),
    ["revSide"]
  );
  const conflictLayout = computeGraphLayout(conflictFiltered, {
    pruneMissingParents: true,
  });
  assert.equal(conflictLayout.maxLanes, 1);
  assert.equal(conflictLayout.rows[0].edges.length, 0);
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
            description: "Feature top",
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
            branches: ["main"],
            description: "Root commit",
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

    // Filter by ref "main" -> recomputes layout in memory without calling client.log again.
    await provider.handleMessage({
      type: "filter",
      selectedRef: "main",
      searchText: "",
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

function createDeferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createVscodeStub(isTrustedRef: { value: boolean }) {
  return {
    Uri: createMockUriApi(),
    ThemeIcon: MockThemeIcon,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    workspace: {
      get isTrusted() {
        return isTrustedRef.value;
      },
    },
    commands: {
      executeCommand: async () => {},
    },
    env: {
      clipboard: {
        writeText: async () => {},
      },
    },
  } as unknown as typeof vscode;
}

function createMockWebviewView(posted: unknown[]) {
  let disposeCb: (() => void) | undefined;
  let messageCb: ((msg: unknown) => void) | undefined;
  const view = {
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
        messageCb = cb;
        return { dispose: () => {} };
      },
    },
    onDidDispose: (cb: () => void) => {
      disposeCb = cb;
      return { dispose: () => {} };
    },
  } as unknown as vscode.WebviewView;
  return {
    view,
    fireDispose: () => disposeCb?.(),
    fireMessage: (msg: unknown) => messageCb?.(msg),
  };
}

test("CommitGraphViewProvider echoes activeFilter and repoKey on ready, status messages, and resets on repo switch", async () => {
  const posted: Array<Record<string, unknown>> = [];
  const trustedRef = { value: false };
  const vscodeStub = createVscodeStub(trustedRef);
  let activeRoot: string | undefined = "/workspace/repoA";
  let failLog = false;
  const logLimits: number[] = [];
  const inspectSignals: AbortSignal[] = [];
  const inspectDeferred = createDeferred<ShowData>();

  const fakeClient = {
    log: async (opts: { limit?: number; signal?: AbortSignal }): Promise<LogData> => {
      logLimits.push(opts.limit ?? 0);
      if (failLog) {
        throw new OrdClientError("log", "io_error", "disk busy", "retry");
      }
      const isRepoA = activeRoot === "/workspace/repoA";
      return {
        schema: "pqvcs/log/v1",
        mode: "revisions",
        revisions: [
          makeRev({
            revision: isRepoA ? "revA1" : "revB1",
            change_id: isRepoA ? "chg:aaaa" : "chg:bbbb",
            branches: ["main"],
            has_conflict: isRepoA,
            description: isRepoA ? "Repo A feat" : "Repo B commit",
          }),
        ],
      };
    },
    show: async (
      _rev: string,
      _opts?: { stat?: boolean },
      callOpts?: { signal?: AbortSignal }
    ): Promise<ShowData> => {
      if (callOpts?.signal) {
        inspectSignals.push(callOpts.signal);
      }
      return inspectDeferred.promise;
    },
  } as unknown as OrdClient;

  await withMockedVscode(vscodeStub, async () => {
    const { CommitGraphViewProvider } =
      require("../src/commitGraphProvider") as typeof CommitGraphProviderModule;
    const provider = new CommitGraphViewProvider(
      vscodeStub,
      vscodeStub.Uri.file("/ext"),
      () => fakeClient,
      () => activeRoot
    );

    const view1 = createMockWebviewView(posted);
    provider.resolveWebviewView(view1.view);
    await new Promise((r) => setTimeout(r, 10));

    // Untrusted status includes repoKey and empty filter.
    assert.equal(posted[posted.length - 1].status, "untrusted");
    assert.equal(posted[posted.length - 1].repoKey, "");
    assert.deepEqual(posted[posted.length - 1].filter, {
      searchText: "",
      selectedRef: "",
      conflictsOnly: false,
    });

    // No-repo status includes repoKey and empty filter.
    trustedRef.value = true;
    activeRoot = undefined;
    await provider.refresh();
    assert.equal(posted[posted.length - 1].status, "no-repo");
    assert.equal(posted[posted.length - 1].repoKey, "");
    assert.deepEqual(posted[posted.length - 1].filter, {
      searchText: "",
      selectedRef: "",
      conflictsOnly: false,
    });

    // Load repoA and apply active filter + loadMore.
    activeRoot = "/workspace/repoA";
    await provider.refresh();
    const repoAKey = posted[posted.length - 1].repoKey as string;
    assert.ok(repoAKey.length > 0);
    await provider.handleMessage({
      type: "filter",
      searchText: "feat",
      selectedRef: "main",
      conflictsOnly: true,
    });
    await provider.handleMessage({ type: "loadMore" });
    assert.equal(logLimits[logLimits.length - 1], 101);

    // Simulate hiding and restoring the webview (new view sends `ready`).
    view1.fireDispose();
    const view2 = createMockWebviewView(posted);
    provider.resolveWebviewView(view2.view);
    await provider.handleMessage({ type: "ready" });
    const restoredMsg = posted[posted.length - 1];
    assert.equal(restoredMsg.status, "ready");
    assert.equal(restoredMsg.repoKey, repoAKey);
    assert.deepEqual(restoredMsg.filter, {
      searchText: "feat",
      selectedRef: "main",
      conflictsOnly: true,
    });

    // Error status also includes repoKey and current activeFilter.
    failLog = true;
    await provider.refresh();
    const errorMsg = posted[posted.length - 1];
    assert.equal(errorMsg.status, "error");
    assert.equal(errorMsg.repoKey, repoAKey);
    assert.deepEqual(errorMsg.filter, {
      searchText: "feat",
      selectedRef: "main",
      conflictsOnly: true,
    });
    failLog = false;

    // Start an in-flight inspectFiles on repoA, then switch to repoB.
    const pendingInspect = provider.handleMessage({
      type: "inspectFiles",
      revision: "revA1",
    });
    assert.equal(inspectSignals.length, 1);
    assert.equal(inspectSignals[0].aborted, false);

    activeRoot = "/workspace/repoB";
    await provider.refresh();
    assert.equal(inspectSignals[0].aborted, true, "repo switch must abort in-flight inspectFiles");
    const repoBMsg = posted[posted.length - 1];
    assert.equal(repoBMsg.status, "ready");
    assert.notEqual(repoBMsg.repoKey, repoAKey, "repo switch must emit a distinct repoKey");
    assert.deepEqual(repoBMsg.filter, {
      searchText: "",
      selectedRef: "",
      conflictsOnly: false,
    });
    assert.equal(logLimits[logLimits.length - 1], 51, "repo switch must reset pagination limit");

    inspectDeferred.resolve({
      from: "rev0",
      to: "revA1",
      files: [{ path: "stale.ts", change: "modified", binary: false }],
    } as unknown as ShowData);
    await pendingInspect;
    assert.equal(
      posted.some((m) => m.type === "revisionFiles"),
      false,
      "aborted inspectFiles must not post stale revisionFiles"
    );

    provider.dispose();
  });
});

test("CommitGraphViewProvider cancels overlapping refresh/loadMore and rapid inspectFiles, and aborts on dispose", async () => {
  const posted: Array<Record<string, unknown>> = [];
  const trustedRef = { value: true };
  const vscodeStub = createVscodeStub(trustedRef);

  const logDeferreds: Array<{
    deferred: ReturnType<typeof createDeferred<LogData>>;
    signal?: AbortSignal;
  }> = [];
  const showDeferreds: Array<{
    revision: string;
    deferred: ReturnType<typeof createDeferred<ShowData>>;
    signal?: AbortSignal;
  }> = [];

  const fakeClient = {
    log: (opts: { signal?: AbortSignal }): Promise<LogData> => {
      const deferred = createDeferred<LogData>();
      logDeferreds.push({ deferred, signal: opts.signal });
      return deferred.promise;
    },
    show: (
      revision: string,
      _opts?: { stat?: boolean },
      callOpts?: { signal?: AbortSignal }
    ): Promise<ShowData> => {
      const deferred = createDeferred<ShowData>();
      showDeferreds.push({ revision, deferred, signal: callOpts?.signal });
      return deferred.promise;
    },
  } as unknown as OrdClient;

  await withMockedVscode(vscodeStub, async () => {
    const { CommitGraphViewProvider } =
      require("../src/commitGraphProvider") as typeof CommitGraphProviderModule;
    const provider = new CommitGraphViewProvider(
      vscodeStub,
      vscodeStub.Uri.file("/ext"),
      () => fakeClient,
      () => "/workspace/repoA"
    );

    const mockView = createMockWebviewView(posted);
    provider.resolveWebviewView(mockView.view);
    assert.equal(logDeferreds.length, 1);

    // Trigger loadMore while initial refresh is still in-flight.
    const loadMorePromise = provider.handleMessage({ type: "loadMore" });
    assert.equal(logDeferreds.length, 2);
    assert.equal(logDeferreds[0].signal?.aborted, true, "prior refresh must be aborted");
    assert.equal(logDeferreds[1].signal?.aborted, false, "latest refresh must remain active");

    // Latest refresh resolves first.
    logDeferreds[1].deferred.resolve({
      schema: "pqvcs/log/v1",
      mode: "revisions",
      revisions: [makeRev({ revision: "rev-newer", description: "Newer" })],
    });
    await loadMorePromise;
    assert.equal(posted.length, 1);
    assert.equal(
      ((posted[0].rows as Array<{ revision: LogRevision }>)[0]).revision.revision,
      "rev-newer"
    );

    // Stale refresh resolves later -> ignored.
    logDeferreds[0].deferred.resolve({
      schema: "pqvcs/log/v1",
      mode: "revisions",
      revisions: [makeRev({ revision: "rev-stale", description: "Stale" })],
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(posted.length, 1, "stale refresh must not overwrite newer graphData");

    // Rapid inspectFiles calls: first must be aborted and ignored.
    const inspect1 = provider.handleMessage({ type: "inspectFiles", revision: "rev-1" });
    const inspect2 = provider.handleMessage({ type: "inspectFiles", revision: "rev-2" });
    assert.equal(showDeferreds.length, 2);
    assert.equal(showDeferreds[0].signal?.aborted, true, "prior inspectFiles must be aborted");
    assert.equal(showDeferreds[1].signal?.aborted, false);

    showDeferreds[1].deferred.resolve({
      from: "rev-1",
      to: "rev-2",
      files: [{ path: "newer.ts", change: "added", binary: false }],
    } as unknown as ShowData);
    await inspect2;

    showDeferreds[0].deferred.resolve({
      from: "rev-0",
      to: "rev-1",
      files: [{ path: "stale.ts", change: "modified", binary: false }],
    } as unknown as ShowData);
    await inspect1;

    const fileMsgs = posted.filter((m) => m.type === "revisionFiles");
    assert.equal(fileMsgs.length, 1);
    assert.equal(fileMsgs[0].status, "ready");
    assert.equal(fileMsgs[0].revision, "rev-2");

    // Start new refresh and inspectFiles, then dispose -> both signals must abort.
    const refresh3 = provider.refresh();
    const inspect3 = provider.handleMessage({ type: "inspectFiles", revision: "rev-3" });
    assert.equal(logDeferreds.length, 3);
    assert.equal(showDeferreds.length, 3);

    provider.dispose();
    assert.equal(logDeferreds[2].signal?.aborted, true, "dispose must abort active refresh");
    assert.equal(showDeferreds[2].signal?.aborted, true, "dispose must abort active inspectFiles");

    logDeferreds[2].deferred.reject(new Error("after dispose"));
    showDeferreds[2].deferred.reject(new Error("after dispose"));
    await Promise.all([refresh3, inspect3]);
    assert.equal(posted.length, 2, "disposed provider must not post messages");
  });
});

test("CommitGraphViewProvider propagates ord show failures via revisionFiles error payload", async () => {
  const posted: Array<Record<string, unknown>> = [];
  const trustedRef = { value: true };
  const vscodeStub = createVscodeStub(trustedRef);
  let showError: Error = new Error("placeholder");

  const fakeClient = {
    log: async (): Promise<LogData> => ({
      schema: "pqvcs/log/v1",
      mode: "revisions",
      revisions: [makeRev({ revision: "rev-err" })],
    }),
    show: async (): Promise<ShowData> => {
      throw showError;
    },
  } as unknown as OrdClient;

  await withMockedVscode(vscodeStub, async () => {
    const { CommitGraphViewProvider } =
      require("../src/commitGraphProvider") as typeof CommitGraphProviderModule;
    const { OrdClientError: MockedOrdClientError } =
      require("../src/ordClient") as typeof import("../src/ordClient");
    showError = new MockedOrdClientError(
      "show",
      "lock_timeout",
      "could not acquire repo lock",
      "wait for running ord process"
    );
    const provider = new CommitGraphViewProvider(
      vscodeStub,
      vscodeStub.Uri.file("/ext"),
      () => fakeClient,
      () => "/workspace/repoA"
    );

    const mockView = createMockWebviewView(posted);
    provider.resolveWebviewView(mockView.view);
    await new Promise((r) => setTimeout(r, 10));

    await provider.handleMessage({ type: "inspectFiles", revision: "rev-err" });
    const errPayload1 = posted[posted.length - 1];
    assert.equal(errPayload1.type, "revisionFiles");
    assert.equal(errPayload1.status, "error");
    assert.equal(errPayload1.revision, "rev-err");
    assert.equal(
      errPayload1.errorMessage,
      "ord show [lock_timeout]: could not acquire repo lock (Hint: wait for running ord process)"
    );
    assert.equal(errPayload1.files, undefined);

    showError = new Error("unexpected failure");
    await provider.handleMessage({ type: "inspectFiles", revision: "rev-err" });
    const errPayload2 = posted[posted.length - 1];
    assert.equal(errPayload2.type, "revisionFiles");
    assert.equal(errPayload2.status, "error");
    assert.equal(errPayload2.errorMessage, "unexpected failure");

    provider.dispose();
  });
});

test("OrdClient.show forwards CallJsonOptions signal and stays backward compatible", async () => {
  const client = new OrdClient({ executablePath: "ord", repoDir: "/tmp/repo" });
  const calls: Array<{ args: string[]; options?: { signal?: AbortSignal; timeoutMs?: number } }> = [];
  const originalCallJson = client.callJson.bind(client);

  // Backward-compatible calls without CallJsonOptions.
  client.callJson = (async <T>(
    args: string[],
    options?: { signal?: AbortSignal; timeoutMs?: number }
  ): Promise<T> => {
    calls.push({ args, options });
    return { from: "r0", to: "r1", files: [] } as unknown as T;
  }) as typeof client.callJson;

  await client.show("rev1");
  await client.show("rev1", { stat: true });
  const ac = new AbortController();
  await client.show("rev1", { stat: true }, { signal: ac.signal, timeoutMs: 2500 });
  await client.show("rev2", { stat: false, signal: ac.signal });

  assert.deepEqual(calls[0], { args: ["show", "--", "rev1"], options: undefined });
  assert.deepEqual(calls[1], { args: ["show", "--stat", "--", "rev1"], options: undefined });
  assert.deepEqual(calls[2], {
    args: ["show", "--stat", "--", "rev1"],
    options: { signal: ac.signal, timeoutMs: 2500 },
  });
  assert.deepEqual(calls[3], {
    args: ["show", "--", "rev2"],
    options: { signal: ac.signal, timeoutMs: undefined },
  });

  // Real callJson immediately rejects with cancelled OrdClientError when signal is already aborted.
  client.callJson = originalCallJson;
  ac.abort();
  await assert.rejects(
    () => client.show("rev1", { stat: true }, { signal: ac.signal }),
    (err: unknown) => err instanceof OrdClientError && err.kind === "cancelled"
  );
});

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

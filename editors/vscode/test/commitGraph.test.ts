import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import { buildCommitGraphHtml } from "../src/commitGraphHtml";
import type * as CommitGraphProviderModule from "../src/commitGraphProvider";
import {
  computeGraphLayout,
  filterRevisionsForLayout,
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

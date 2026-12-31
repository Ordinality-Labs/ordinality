import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import { buildLogArgs } from "../src/logArgs";
import { OrdClient } from "../src/ordClient";
import type * as ScmHistoryModule from "../src/scmHistoryProvider";
import type * as ScmProviderModule from "../src/scmProvider";
import { OrdinalityTimelineProvider } from "../src/timelineProvider";
import type { LogData, LogRevision, ShowData } from "../src/types";
import {
  createMockUriApi,
  MockEventEmitter,
  MockThemeIcon,
  MockTreeItem,
  removeTempDir,
  TreeItemCollapsibleState,
  withMockedVscode,
} from "./vscodeTestHelpers";

const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");
const ORD_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "ord.exe" : "ord"
);

function makeRevision(overrides: Partial<LogRevision> = {}): LogRevision {
  return {
    change_id: "chg:aaaa111122223333",
    revision: "rev1111222233334444",
    parents: ["rev0000111122223333"],
    effective_parents: [],
    time: 1735600000000,
    timestamp: "2026-12-30T12:00:00Z",
    signer: "alice@ordinality.dev",
    agent_run: null,
    description: "Initial commit\n\nDetailed body",
    working_copy: false,
    has_conflict: false,
    branches: [],
    remotes: [],
    tags: [],
    ...overrides,
  };
}

function createVscodeStub(isTrusted = true): typeof vscode {
  class MockTimelineItem {
    label: string;
    timestamp: number;
    id?: string;
    description?: string;
    tooltip?: string;
    iconPath?: unknown;
    contextValue?: string;
    command?: unknown;
    constructor(label: string, timestamp: number) {
      this.label = label;
      this.timestamp = timestamp;
    }
  }

  return {
    Uri: createMockUriApi(),
    EventEmitter: MockEventEmitter,
    ThemeIcon: MockThemeIcon,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    TimelineItem: MockTimelineItem,
    workspace: {
      isTrusted,
    },
    scm: {
      createSourceControl: (id: string, label: string, rootUri: unknown) => ({
        id,
        label,
        rootUri,
        inputBox: { value: "", placeholder: "" },
        createResourceGroup: (gid: string, glabel: string) => ({
          id: gid,
          label: glabel,
          hideWhenEmpty: false,
          resourceStates: [],
          dispose: () => {},
        }),
        dispose: () => {},
      }),
    },
  } as unknown as typeof vscode;
}

test("buildLogArgs builds backwards-compatible and path-filtered/follow/revision log args", () => {
  assert.deepEqual(buildLogArgs(), ["log", "--all", "-n", "50"]);
  assert.deepEqual(buildLogArgs(25), ["log", "--all", "-n", "25"]);
  assert.deepEqual(
    buildLogArgs({ paths: ["src/app.ts"], follow: true, limit: 20 }),
    ["log", "--all", "-n", "20", "--follow", "--", "src/app.ts"]
  );
  assert.deepEqual(
    buildLogArgs({
      revision: "::rev123-",
      paths: ["src/app.ts"],
      follow: true,
      limit: 10,
    }),
    ["log", "-r", "::rev123-", "-n", "10", "--follow", "--", "src/app.ts"]
  );
  // --follow requires a single path; omit --follow when multiple paths are passed.
  assert.deepEqual(
    buildLogArgs({
      paths: ["a.ts", "b.ts"],
      follow: true,
      grep: "fix",
      author: "alice",
    }),
    ["log", "--all", "--grep", "fix", "--author", "alice", "--", "a.ts", "b.ts"]
  );
});

test("OrdClient.log integrates with live ord binary for path filtering and --follow across renames", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-log-follow-"));
  const repoDir = path.join(base, "repo");
  const keyDir = path.join(base, "keys");
  fs.mkdirSync(repoDir, { recursive: true });
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });

  const env = {
    ...process.env,
    ORD_KEY_DIR: keyDir,
    PQVCS_KEY_DIR: keyDir,
    PQVCS_SIGN_KEY_DIR: keyDir,
    ORD_ALLOW_UNENCRYPTED_KEY: "1",
  };

  try {
    execFileSync(ORD_BIN, ["-C", repoDir, "init", "--non-interactive"], { env });
    fs.writeFileSync(path.join(repoDir, "original.txt"), "line 1\nline 2\nline 3\n");
    fs.writeFileSync(path.join(repoDir, "other.txt"), "unrelated\n");
    execFileSync(ORD_BIN, ["-C", repoDir, "save", "-m", "add original", "--non-interactive"], { env });

    fs.renameSync(path.join(repoDir, "original.txt"), path.join(repoDir, "renamed.txt"));
    fs.appendFileSync(path.join(repoDir, "renamed.txt"), "line 4\n");
    execFileSync(ORD_BIN, ["-C", repoDir, "save", "-m", "rename to renamed.txt", "--non-interactive"], { env });

    const client = new OrdClient({
      executablePath: ORD_BIN,
      repoDir,
      lockTimeout: "5s",
      env,
    });

    const filtered = await client.log({
      paths: ["renamed.txt"],
      follow: true,
      limit: 10,
    });
    assert.ok(filtered.revisions.length >= 2, `expected >=2 revisions across rename, got ${filtered.revisions.length}`);
    assert.ok(
      filtered.revisions.some((r) => r.description.includes("rename to renamed.txt")),
      "expected rename commit in followed log"
    );
    assert.ok(
      filtered.revisions.some((r) => r.description.includes("add original")),
      "expected pre-rename commit in followed log"
    );
  } finally {
    await removeTempDir(base);
  }
});

test("OrdinalityTimelineProvider builds timeline items with diff commands, pagination, and trust/scope guards", async () => {
  const vscodeStub = createVscodeStub(true);
  const calls: Array<{ repo: string; opts: unknown }> = [];
  const rev2 = makeRevision({
    change_id: "chg:22222222aaaa",
    revision: "rev2222",
    parents: ["rev1111"],
    description: "Update widget",
    branches: ["main"],
    working_copy: true,
  });
  const rev1 = makeRevision({
    change_id: "chg:11111111bbbb",
    revision: "rev1111",
    parents: [],
    description: "Create widget",
    has_conflict: true,
  });
  const rev0 = makeRevision({
    change_id: "chg:00000000cccc",
    revision: "rev0000",
    parents: [],
    description: "Older entry",
  });

  const fakeClient = (repo: string) =>
    ({
      log: async (opts: unknown): Promise<LogData> => {
        calls.push({ repo, opts });
        return {
          schema: "pqvcs/log/v1",
          mode: "revisions",
          revisions: [rev2, rev1, rev0],
        };
      },
    }) as unknown as OrdClient;

  const provider = new OrdinalityTimelineProvider(
    vscodeStub,
    (uri) => (uri.fsPath.startsWith("/repoA/") ? "/repoA" : undefined),
    (repoRoot) => (repoRoot ? fakeClient(repoRoot) : undefined)
  );

  // Regular file inside /repoA with limit=2 -> returns 2 items + cursor = rev1111
  const timeline = await provider.provideTimeline(
    vscodeStub.Uri.file("/repoA/src/widget.ts"),
    { limit: 2, triggerKind: 1 } as vscode.TimelineOptions
  );
  assert.equal(timeline.items.length, 2);
  assert.equal(timeline.cursor, "rev1111");
  assert.equal(timeline.items[0].label, "Update widget");
  assert.match(String(timeline.items[0].description), /22222222.*alice@ordinality\.dev.*\[main\]/);
  assert.deepEqual(timeline.items[0].command, {
    command: "ordinality.openRevisionFileDiff",
    title: "Open Revision File Diff",
    arguments: ["/repoA", "rev1111", "rev2222", "src/widget.ts"],
  });
  assert.match(String(timeline.items[1].description), /\[conflict\]/);
  assert.equal(calls.length, 1);
  assert.deepEqual((calls[0].opts as { paths: string[]; follow: boolean }).paths, ["src/widget.ts"]);
  assert.equal((calls[0].opts as { follow: boolean }).follow, true);

  // Internal .ord path is ignored without calling ord.
  const ignored = await provider.provideTimeline(
    vscodeStub.Uri.file("/repoA/.ord/config.toml"),
    { limit: 10, triggerKind: 1 } as vscode.TimelineOptions
  );
  assert.equal(ignored.items.length, 0);
  assert.equal(calls.length, 1);

  // Untrusted workspace never calls ord.
  const untrustedProvider = new OrdinalityTimelineProvider(
    createVscodeStub(false),
    () => "/repoA",
    () => {
      throw new Error("must not invoke client in Restricted Mode");
    }
  );
  const untrustedResult = await untrustedProvider.provideTimeline(
    vscodeStub.Uri.file("/repoA/src/widget.ts"),
    { limit: 10, triggerKind: 1 } as vscode.TimelineOptions
  );
  assert.deepEqual(untrustedResult, { items: [] });

  provider.dispose();
  untrustedProvider.dispose();
});

test("OrdinalityScmHistoryProvider attaches to SourceControl and maps refs, parent links, and file changes", async () => {
  const vscodeStub = createVscodeStub(true);
  const revMerge = makeRevision({
    change_id: "chg:aaaa9999",
    revision: "revMerge",
    parents: ["revP1", "revP2"],
    effective_parents: ["revEff1", "revEff2"],
    description: "Merge feature",
    working_copy: true,
    has_conflict: true,
    branches: ["main"],
    remotes: ["origin/main"],
    tags: ["v0.1.0"],
  });

  const fakeClient = {
    log: async (): Promise<LogData> => ({
      schema: "pqvcs/log/v1",
      mode: "revisions",
      revisions: [revMerge],
    }),
    show: async (): Promise<ShowData> =>
      ({
        from: "revP1",
        to: "revMerge",
        files: [
          { path: "src/new.ts", change: "added", binary: false },
          { path: "src/renamed.ts", old_path: "src/old.ts", change: "renamed", binary: false },
          { path: "src/gone.ts", change: "deleted", binary: false },
        ],
      }) as unknown as ShowData,
  } as unknown as OrdClient;

  await withMockedVscode(vscodeStub, async () => {
    const { OrdinalityScmProvider } =
      require("../src/scmProvider") as typeof ScmProviderModule;
    const { OrdinalityScmHistoryProvider } =
      require("../src/scmHistoryProvider") as typeof ScmHistoryModule;

    const scm = new OrdinalityScmProvider(
      vscodeStub,
      "/repoA",
      "repoA",
      () => fakeClient
    );
    const scWithHistory = scm.sourceControl as ScmHistoryModule.SourceControlWithHistory;
    assert.ok(scWithHistory.historyProvider instanceof OrdinalityScmHistoryProvider);

    const refs = await scm.historyProvider.provideHistoryItemRefs();
    assert.ok(refs.some((r) => r.id === "refs/ordinality/working-copy"));
    assert.ok(refs.some((r) => r.id === "refs/heads/main"));
    assert.ok(refs.some((r) => r.id === "refs/remotes/origin/main"));
    assert.ok(refs.some((r) => r.id === "refs/tags/v0.1.0"));
    assert.equal(scm.historyProvider.currentHistoryItemRef?.revision, "revMerge");

    const items = await scm.historyProvider.provideHistoryItems({ limit: 10 });
    assert.equal(items.length, 1);
    assert.equal(items[0].id, "revMerge");
    assert.deepEqual(items[0].parentIds, ["revEff1", "revEff2"]);
    assert.equal(items[0].displayId, "aaaa9999");
    assert.ok(items[0].references?.some((r) => r.name === "conflict"));

    const changes = await scm.historyProvider.provideHistoryItemChanges("revMerge");
    assert.equal(changes.length, 3);
    assert.equal(changes[0].originalUri?.query, "empty=1&repo=%2FrepoA");
    assert.equal(changes[1].originalUri?.path, "/src/old.ts");
    assert.equal(changes[1].modifiedUri?.path, "/src/renamed.ts");
    assert.equal(changes[2].modifiedUri?.query, "empty=1&repo=%2FrepoA");

    scm.dispose();
  });
});

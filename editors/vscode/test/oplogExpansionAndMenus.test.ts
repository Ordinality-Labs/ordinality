import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";

import type * as OrdClientModule from "../src/ordClient";
import type { OpEntry, OpShowData } from "../src/types";
import { createMockOrdScript, createVscodeHarness } from "./scmWorkflowsHarness";
import { withMockedVscode, type MockUri } from "./vscodeTestHelpers";

const PKG_PATH = path.resolve(__dirname, "..", "..", "package.json");

function makeOpEntry(overrides: Partial<OpEntry> = {}): OpEntry {
  return {
    op_id: overrides.op_id ?? "sha384:op1111222233334444",
    position: overrides.position ?? 5,
    time: overrides.time ?? 1700000000000,
    timestamp: overrides.timestamp ?? "2026-01-15T12:30:00Z",
    op_type: overrides.op_type ?? "save",
    signer: overrides.signer ?? "alice@example.com",
    signer_key_id: overrides.signer_key_id ?? "key_alice",
    agent_run: overrides.agent_run ?? null,
    workload: overrides.workload ?? null,
    input_view: overrides.input_view ?? "sha384:view_in_0001",
    output_view: overrides.output_view ?? "sha384:view_out_0002",
    second_input: overrides.second_input ?? null,
    created: overrides.created ?? ["sha384:rev_created_1111"],
    undone: overrides.undone ?? false,
  };
}

function makeOpShowData(overrides: Partial<OpShowData> = {}): OpShowData {
  const base = makeOpEntry(overrides);
  return {
    ...base,
    created_revisions: overrides.created_revisions ?? [
      {
        change_id: "sha384:chg_created_aaaa1111",
        revision: "sha384:rev_created_bbbb2222",
        description: "add operation inspector\nsecond line ignored in label",
      },
    ],
    working_copy: overrides.working_copy ?? {
      before: "sha384:wc_before_1111",
      after: "sha384:wc_after_2222",
      changed: true,
    },
    branches: overrides.branches ?? [
      {
        name: "main",
        status: "moved",
        before: "sha384:br_before_3333",
        after: "sha384:br_after_4444",
      },
    ],
    stat: overrides.stat ?? [
      {
        status: "modified",
        path: "src/app.ts",
        insertions: 12,
        deletions: 3,
        binary: false,
        patch: "@@ -1,3 +1,5 @@\n-old\n+new\n",
      },
    ],
  };
}

function readOrdCalls(logFile: string): string[][] {
  if (!fs.existsSync(logFile)) {
    return [];
  }
  const content = fs.readFileSync(logFile, "utf8").trim();
  if (!content) {
    return [];
  }
  return content
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as string[]);
}

test("package.json contributes ordinality.inspectOperation command, activationEvent, and inline opLogEntry menus", () => {
  const pkg = JSON.parse(fs.readFileSync(PKG_PATH, "utf8")) as {
    activationEvents: string[];
    contributes: {
      commands: Array<{ command: string; title: string; icon?: string }>;
      menus: {
        "view/item/context": Array<{ command: string; when: string; group?: string }>;
      };
    };
  };

  assert.ok(
    pkg.activationEvents.includes("onCommand:ordinality.inspectOperation"),
    "expected onCommand:ordinality.inspectOperation activationEvent"
  );

  const inspectCmd = pkg.contributes.commands.find(
    (c) => c.command === "ordinality.inspectOperation"
  );
  assert.ok(inspectCmd, "expected ordinality.inspectOperation command contribution");
  assert.equal(inspectCmd.icon, "$(preview)");

  const itemMenus = pkg.contributes.menus["view/item/context"].filter(
    (m) => m.when === "view == ordinality.oplog && viewItem == opLogEntry"
  );
  const inspectMenu = itemMenus.find(
    (m) => m.command === "ordinality.inspectOperation"
  );
  const restoreMenu = itemMenus.find(
    (m) => m.command === "ordinality.restoreOperation"
  );
  assert.ok(inspectMenu, "expected inspectOperation in opLogEntry view/item/context");
  assert.ok(restoreMenu, "expected restoreOperation in opLogEntry view/item/context");
  assert.equal(inspectMenu.group, "inline@1");
  assert.equal(restoreMenu.group, "inline@2");
});

test("OpLogTreeItem is collapsible while preserving opLogEntry contextValue and metadata", async () => {
  const harness = createVscodeHarness();
  await withMockedVscode(harness.vscodeMock, async ({ providers }) => {
    const entry = makeOpEntry({
      op_id: "sha384:abcdef1234567890",
      op_type: "rebase",
      signer: "dev@example.com",
      undone: false,
    });
    const item = new providers.OpLogTreeItem(entry, "/tmp/repo-a");
    assert.equal(
      item.collapsibleState,
      harness.vscodeMock.TreeItemCollapsibleState.Collapsed
    );
    assert.equal(item.contextValue, "opLogEntry");
    assert.equal(item.entry, entry);
    assert.equal(item.repoRoot, "/tmp/repo-a");
    assert.equal(item.label, "abcdef1234 rebase");
    assert.equal(item.description, "2023-11-14 · dev@example.com");
  });
});

test("OpLogTreeProvider expands details, routes repo-scoped getClient, handles binary/null stats, empty details, and errors", async () => {
  const repoA = path.join(os.tmpdir(), "ord-oplog-repo-a");
  const repoB = path.join(os.tmpdir(), "ord-oplog-repo-b");
  const harness = createVscodeHarness({ folders: [repoA, repoB] });

  await withMockedVscode(harness.vscodeMock, async ({ providers }) => {
    const { OrdClientError } = require("../src/ordClient") as typeof OrdClientModule;
    const opShowCalls: Array<{
      repo: string;
      op: string;
      options?: { stat?: boolean; patch?: boolean };
    }> = [];
    const requestedRoots: Array<string | undefined> = [];

    const entryFull = makeOpEntry({ op_id: "sha384:op_full_1111" });
    const entryEmpty = makeOpEntry({ op_id: "sha384:op_empty_2222", op_type: "noop" });
    const entryError = makeOpEntry({ op_id: "sha384:op_err_3333", op_type: "save" });

    const makeFakeClient = (repoName: string, repoDir: string) =>
      ({
        getRepoDir: () => repoDir,
        opLog: async () => ({
          operations: [entryFull, entryEmpty, entryError],
        }),
        opShow: async (
          op: string,
          options?: { stat?: boolean; patch?: boolean }
        ) => {
          opShowCalls.push({ repo: repoName, op, options });
          if (op === entryFull.op_id) {
            return makeOpShowData({
              op_id: op,
              stat: [
                {
                  status: "modified",
                  path: "src/app.ts",
                  insertions: 7,
                  deletions: 2,
                  binary: false,
                },
                {
                  status: "added",
                  path: "assets/logo.png",
                  insertions: null,
                  deletions: null,
                  binary: true,
                },
                {
                  status: "deleted",
                  path: "docs/old.md",
                  insertions: null,
                  deletions: null,
                  binary: false,
                },
              ],
            });
          }
          if (op === entryEmpty.op_id) {
            return makeOpShowData({
              op_id: op,
              working_copy: { before: "sha384:same", after: "sha384:same", changed: false },
              branches: [],
              created_revisions: [],
              stat: [],
            });
          }
          throw new OrdClientError(
            "op show",
            "locked",
            "timed out waiting for lock",
            "retry with --lock-timeout 10s"
          );
        },
      }) as unknown as OrdClientModule.OrdClient;

    const clientA = makeFakeClient("A", repoA);
    const clientB = makeFakeClient("B", repoB);

    const provider = new providers.OpLogTreeProvider((requestedRoot) => {
      requestedRoots.push(requestedRoot);
      if (requestedRoot === repoB) {
        return clientB;
      }
      return clientA;
    });

    const roots = await provider.getChildren();
    assert.equal(roots.length, 3);
    assert.ok(roots[0] instanceof providers.OpLogTreeItem);
    assert.equal(roots[0].repoRoot, repoA);

    // 1. Expand full operation: working_copy + branches + created_revisions + 3 stat files
    const childrenFull = await provider.getChildren(roots[0]);
    assert.equal(childrenFull.length, 6);
    assert.match(String(childrenFull[0].label), /Working copy: wc_befor → wc_after/);
    assert.equal(childrenFull[1].label, "main");
    assert.match(String(childrenFull[1].description), /moved · br_befor → br_after/);
    assert.match(String(childrenFull[2].label), /chg_crea add operation inspector/);
    assert.match(String(childrenFull[2].description), /created · rev_crea/);

    // File stats: text, binary, and null insertions/deletions (no NaN)
    assert.equal(childrenFull[3].label, "src/app.ts");
    assert.equal(childrenFull[3].description, "modified · +7 -2");
    assert.equal(childrenFull[4].label, "assets/logo.png");
    assert.equal(childrenFull[4].description, "added · binary");
    assert.equal(childrenFull[5].label, "docs/old.md");
    assert.equal(childrenFull[5].description, "deleted");
    for (const child of childrenFull) {
      assert.doesNotMatch(String(child.description ?? ""), /NaN/);
      assert.doesNotMatch(String(child.label ?? ""), /NaN/);
    }

    // Leaf item returns []
    assert.deepEqual(await provider.getChildren(childrenFull[0]), []);

    // 2. Empty operation details -> "(no operation details)" placeholder
    const childrenEmpty = await provider.getChildren(roots[1]);
    assert.equal(childrenEmpty.length, 1);
    assert.equal(childrenEmpty[0].label, "(no operation details)");
    assert.equal(
      childrenEmpty[0].collapsibleState,
      harness.vscodeMock.TreeItemCollapsibleState.None
    );

    // 3. OrdClientError -> [errorItem(err)]
    const childrenError = await provider.getChildren(roots[2]);
    assert.equal(childrenError.length, 1);
    assert.match(String(childrenError[0].label), /ord op show \[locked\]/);
    assert.match(String(childrenError[0].label), /Hint: retry with --lock-timeout 10s/);

    // 4. Repo-scoped routing: expanding an item owned by repoB calls getClient(repoB)
    const itemRepoB = new providers.OpLogTreeItem(entryFull, repoB);
    await provider.getChildren(itemRepoB);
    assert.equal(requestedRoots.at(-1), repoB);
    assert.deepEqual(opShowCalls.at(-1), {
      repo: "B",
      op: entryFull.op_id,
      options: { stat: true },
    });
  });
});

test("OrdinalityContentProvider formats OP_SHOW_SCHEME previews and propagates OrdClientError", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-opshow-content");
  const harness = createVscodeHarness({ folders: [repoRoot] });

  await withMockedVscode(harness.vscodeMock, async ({ providers }) => {
    const { OrdClientError } = require("../src/ordClient") as typeof OrdClientModule;
    const opShowCalls: Array<{
      op: string;
      options?: { stat?: boolean; patch?: boolean };
    }> = [];

    const fakeClient = {
      opShow: async (
        op: string,
        options?: { stat?: boolean; patch?: boolean }
      ) => {
        opShowCalls.push({ op, options });
        if (op === "op_fail_locked") {
          throw new OrdClientError(
            "op show",
            "locked",
            "repository lock timed out",
            "retry with --lock-timeout 10s"
          );
        }
        return makeOpShowData({
          op_id: op,
          stat: [
            {
              status: "modified",
              path: "src/app.ts",
              insertions: 4,
              deletions: 1,
              binary: false,
              patch: "@@ -1,2 +1,5 @@\n-const a = 1;\n+const a = 2;\n",
            },
            {
              status: "added",
              path: "bin/data.bin",
              insertions: null,
              deletions: null,
              binary: true,
              patch: null,
            },
            {
              status: "deleted",
              path: "old.txt",
              insertions: null,
              deletions: null,
              binary: false,
              patch: null,
            },
          ],
        });
      },
    } as unknown as OrdClientModule.OrdClient;

    const contentProvider = new providers.OrdinalityContentProvider(
      () => fakeClient
    );

    const okUri = harness.vscodeMock.Uri.from({
      scheme: providers.OP_SHOW_SCHEME,
      path: "/operation-op11112222.txt",
      query: `op=${encodeURIComponent("sha384:op1111222233334444")}&repo=${encodeURIComponent(repoRoot)}`,
    });
    const text = await contentProvider.provideTextDocumentContent(
      okUri as unknown as vscode.Uri
    );
    assert.deepEqual(opShowCalls[0], {
      op: "sha384:op1111222233334444",
      options: { stat: true, patch: true },
    });
    assert.match(text, /Operation:\s+sha384:op1111222233334444/);
    assert.match(text, /Working Copy: sha384:wc_before_1111 -> sha384:wc_after_2222/);
    assert.match(text, /\[moved\] main \(br_befor → br_after\)/);
    assert.match(text, /chg_created_\s+\(rev_created_\)\s+add operation inspector/);
    assert.match(text, /\[modified\] src\/app\.ts \(\+4 -1\)/);
    assert.match(text, /\[added\] bin\/data\.bin \(binary\)/);
    assert.match(text, /\[deleted\] old\.txt\n/);
    assert.match(text, /Patches:\n\n--- src\/app\.ts ---\n@@ -1,2 \+1,5 @@/);
    assert.doesNotMatch(text, /NaN/);

    const errUri = harness.vscodeMock.Uri.from({
      scheme: providers.OP_SHOW_SCHEME,
      path: "/operation-err.txt",
      query: `op=op_fail_locked&repo=${encodeURIComponent(repoRoot)}`,
    });
    await assert.rejects(
      () =>
        contentProvider.provideTextDocumentContent(
          errUri as unknown as vscode.Uri
        ),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "locked");
        assert.match(err.message, /ord op show \[locked\]/);
        assert.match(err.message, /Hint: retry with --lock-timeout 10s/);
        assert.equal(err.formatForUser(), err.message);
        return true;
      }
    );
  });
});

test("ordinality.inspectOperation opens OP_SHOW_SCHEME preview from OpLogTreeItem and picker with repo ownership and trust checks", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-oplog-inspect-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const opB = makeOpEntry({ op_id: "sha384:op_repo_b_9999", op_type: "describe" });
  const opPicked = makeOpEntry({ op_id: "sha384:op_picked_8888", op_type: "save" });

  const mockOrd = createMockOrdScript(base, logFile, {
    "op log -n 50": {
      command: "op log",
      data: { operations: [opPicked] },
    },
    "op show --stat --patch -- sha384:op_repo_b_9999": {
      command: "op show",
      data: makeOpShowData({
        op_id: opB.op_id,
        op_type: "describe",
      }),
    },
    "op show --stat --patch -- sha384:op_picked_8888": {
      command: "op show",
      data: makeOpShowData({
        op_id: opPicked.op_id,
        op_type: "save",
      }),
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoA, repoB],
      executablePath: mockOrd,
    });

    const openedDocs: Array<{ uri: MockUri; content: string }> = [];
    const shownDocs: Array<{ uri: MockUri; options?: { preview?: boolean } }> = [];

    (harness.vscodeMock.workspace as Record<string, unknown>).openTextDocument = async (
      uri: MockUri
    ) => {
      const provider = harness.contentProviders.get(uri.scheme) as
        | { provideTextDocumentContent: (u: MockUri) => Promise<string> }
        | undefined;
      assert.ok(provider, `expected content provider for scheme ${uri.scheme}`);
      const content = await provider.provideTextDocumentContent(uri);
      const doc = { uri, getText: () => content };
      openedDocs.push({ uri, content });
      return doc;
    };
    (harness.vscodeMock.window as Record<string, unknown>).showTextDocument = async (
      doc: { uri: MockUri },
      options?: { preview?: boolean }
    ) => {
      shownDocs.push({ uri: doc.uri, options });
      return { document: doc };
    };

    await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      assert.ok(
        harness.contentProviders.has(providers.OP_SHOW_SCHEME),
        "expected OP_SHOW_SCHEME content provider to be registered"
      );

      const inspectCmd = harness.registeredCommands.get("ordinality.inspectOperation");
      assert.ok(inspectCmd, "expected ordinality.inspectOperation to be registered");

      // 1. Inspect from OpLogTreeItem owned by repoB (no repo picker)
      const itemB = new providers.OpLogTreeItem(opB, repoB);
      await inspectCmd(itemB);

      assert.equal(openedDocs.length, 1);
      assert.equal(openedDocs[0].uri.scheme, providers.OP_SHOW_SCHEME);
      assert.match(openedDocs[0].content, /Operation:\s+sha384:op_repo_b_9999/);
      assert.match(openedDocs[0].content, /Patches:/);
      assert.deepEqual(shownDocs[0].options, { preview: true });

      const callsAfterDirect = readOrdCalls(logFile);
      assert.equal(callsAfterDirect.length, 1);
      const cIdx = callsAfterDirect[0].indexOf("-C");
      assert.equal(callsAfterDirect[0][cIdx + 1], repoB);
      assert.ok(callsAfterDirect[0].includes("--stat"));
      assert.ok(callsAfterDirect[0].includes("--patch"));

      // 2. Inspect via picker targeting repoA
      harness.queueQuickPicks(
        (items) => items.find((i) => i.repoRoot === repoA) ?? items[0],
        (items) => items.find((i) => i.opId === opPicked.op_id) ?? items[0]
      );
      await inspectCmd();

      assert.equal(openedDocs.length, 2);
      assert.match(openedDocs[1].content, /Operation:\s+sha384:op_picked_8888/);

      // 3. Untrusted workspace blocks inspectOperation before invoking ord
      harness.vscodeMock.workspace.isTrusted = false;
      const callCountBeforeUntrusted = readOrdCalls(logFile).length;
      await inspectCmd(itemB);
      assert.equal(readOrdCalls(logFile).length, callCountBeforeUntrusted);
      assert.ok(
        harness.warningPrompts.some((w) => /trusted workspace/i.test(w.msg))
      );
      harness.vscodeMock.workspace.isTrusted = true;

      assert.deepEqual(harness.errorMessages, []);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

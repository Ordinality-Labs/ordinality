import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import { createVscodeHarness } from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

test("package.json hides ordinality.copyChangeId from Command Palette", () => {
  const packagePath = path.resolve(__dirname, "..", "..", "package.json");
  const pkg = JSON.parse(fs.readFileSync(packagePath, "utf8")) as {
    contributes: { menus: { commandPalette: Array<{ command: string; when: string }> } };
  };
  assert.deepEqual(
    pkg.contributes.menus.commandPalette.find(
      (entry) => entry.command === "ordinality.copyChangeId"
    ),
    { command: "ordinality.copyChangeId", when: "false" }
  );
});

test("ordinality.inspectRevision accepts a revision string and ordinality.copyChangeId writes to the clipboard", async () => {
  const harness = createVscodeHarness();
  await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
    const context = { subscriptions: [] as vscode.Disposable[] };
    ext.activate(context as unknown as vscode.ExtensionContext);
    try {
      const inspectRevision = harness.registeredCommands.get("ordinality.inspectRevision");
      const copyChangeId = harness.registeredCommands.get("ordinality.copyChangeId");
      assert.ok(inspectRevision);
      assert.ok(copyChangeId);

      const evolog = harness.treeProviders.get("ordinality.evolog") as
        | vscode.TreeDataProvider<vscode.TreeItem>
        | undefined;
      assert.ok(evolog?.onDidChangeTreeData);
      let targetChanges = 0;
      context.subscriptions.push(evolog.onDidChangeTreeData(() => targetChanges++));
      const initialCommandCount = harness.executedCommands.length;
      assert.doesNotThrow(() => inspectRevision("   "));
      assert.equal(harness.executedCommands.length, initialCommandCount);
      assert.equal(targetChanges, 0);

      assert.doesNotThrow(() => inspectRevision("rev_abcdef1234"));
      assert.equal(targetChanges, 1);
      assert.deepEqual(harness.executedCommands.at(-1), {
        command: "ordinality.evolog.focus",
        args: [],
      });

      await assert.doesNotReject(() => Promise.resolve(copyChangeId()));
      await assert.doesNotReject(() => Promise.resolve(copyChangeId("   ")));
      assert.deepEqual(harness.clipboardWrites, []);
      await copyChangeId("chg_9988776655");
      assert.deepEqual(harness.clipboardWrites, ["chg_9988776655"]);
      assert.deepEqual(harness.infoMessages, [
        "Select a revision in the Ordinality Revision Log to inspect its evolution log.",
        "No Change ID was provided to copy.",
        "No Change ID was provided to copy.",
        "Copied Change ID chg_99887766 to clipboard.",
      ]);
    } finally {
      for (const sub of context.subscriptions) {
        sub.dispose();
      }
    }
  });
});

test("OpLogTreeItem uses a short date in its description and retains the exact timestamp in its tooltip", async () => {
  const harness = createVscodeHarness();
  await withMockedVscode(harness.vscodeMock, async ({ providers }) => {
    const item = new providers.OpLogTreeItem({
      op_id: "sha384:abcdef1234567890",
      position: 2,
      time: 1700000000000,
      timestamp: "2026-01-01T00:00:00Z",
      op_type: "save",
      signer: "dev@example.com",
      signer_key_id: "key1",
      output_view: "sha384:view1",
      created: ["sha384:rev1"],
      undone: false,
    });
    assert.equal(item.description, "2023-11-14 · dev@example.com");
    assert.match(String(item.tooltip), /Time:\s+2026-01-01T00:00:00Z/);
  });
});

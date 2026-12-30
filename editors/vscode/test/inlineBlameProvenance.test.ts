import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";

import type * as OrdClientModule from "../src/ordClient";
import type { BlameData } from "../src/types";
import { createVscodeHarness } from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

const SAMPLE_PROVENANCE_BLAME: BlameData = {
  revision: "rev_9999",
  path: "src/app.ts",
  lines: [
    {
      line_number: 1,
      change_id: "chg_1111aaaa",
      revision: "rev_1111",
      time: 1000,
      timestamp: "2026-05-01T00:00:00Z",
      signer: "you (alice-laptop) aaaa11112222",
      provenance: {
        signer_kind: "human",
        key_id: "aaaa111122223333",
        key_id_prefix: "aaaa11112222",
        is_local_device: true,
        label: "alice-laptop",
        trusted: true,
        revoked: false,
        revocation_reason: null,
        trust_status: "trusted",
        operation_tag: null,
        run_id: null,
        run_id_prefix: null,
        workload: null,
        delegator: null,
      },
      content: "const humanTrusted = 1;",
    },
    {
      line_number: 2,
      change_id: "chg_2222bbbb",
      revision: "rev_2222",
      time: 2000,
      timestamp: "2026-05-02T00:00:00Z",
      signer: "agent 42424242 ci-refactor",
      provenance: {
        signer_kind: "agent",
        key_id: "bbbb111122223333",
        key_id_prefix: "bbbb11112222",
        is_local_device: false,
        label: null,
        trusted: true,
        revoked: false,
        revocation_reason: null,
        trust_status: "trusted",
        operation_tag: null,
        run_id: "4242424242424242",
        run_id_prefix: "42424242",
        workload: "ci-refactor",
        delegator: {
          key_id: "aaaa111122223333",
          key_id_prefix: "aaaa11112222",
          label: "alice-laptop",
          trusted: true,
          revoked: false,
          revocation_reason: null,
          trust_status: "trusted",
        },
      },
      content: "const agentTrusted = 2;",
    },
    {
      line_number: 3,
      change_id: "chg_3333cccc",
      revision: "rev_3333",
      time: 3000,
      timestamp: "2026-05-03T00:00:00Z",
      signer: "other device cccc11112222",
      provenance: {
        signer_kind: "human",
        key_id: "cccc111122223333",
        key_id_prefix: "cccc11112222",
        is_local_device: false,
        label: null,
        trusted: false,
        revoked: true,
        revocation_reason: "compromised-key",
        trust_status: "revoked",
        operation_tag: null,
        run_id: null,
        run_id_prefix: null,
        workload: null,
        delegator: null,
      },
      content: "const revokedSigner = 3;",
    },
    {
      line_number: 4,
      change_id: "chg_4444dddd",
      revision: "rev_4444",
      time: 4000,
      timestamp: "2026-05-04T00:00:00Z",
      signer: "working copy (unsaved)",
      provenance: {
        signer_kind: "working_copy",
        key_id: null,
        key_id_prefix: null,
        is_local_device: false,
        label: null,
        trusted: false,
        revoked: false,
        revocation_reason: null,
        trust_status: "unsaved",
        operation_tag: null,
        run_id: null,
        run_id_prefix: null,
        workload: null,
        delegator: null,
      },
      content: "const unsavedEdit = 4;",
    },
  ],
};

test("package.json declares ordinality.inlineBlame.gutter defaulting to true", () => {
  const pkgPath = path.resolve(__dirname, "..", "..", "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
    contributes: {
      configuration: {
        properties: Record<string, { type: string; default: unknown }>;
      };
    };
  };
  const prop = pkg.contributes.configuration.properties["ordinality.inlineBlame.gutter"];
  assert.ok(prop, "expected ordinality.inlineBlame.gutter setting in package.json");
  assert.equal(prop.type, "boolean");
  assert.equal(prop.default, true);
});

test("InlineBlameController renders gutter badges per provenance state, toggles gutter independently, and shows provenance hover details", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-inline-blame-provenance");
  const filePath = path.join(repoRoot, "src", "app.ts");
  const harness = createVscodeHarness({ folders: [repoRoot], inlineBlameEnabled: true });

  // Extend the mock configuration to support inlineBlame.gutter toggling.
  let gutterSetting = true;
  const origGetConfig = harness.vscodeMock.workspace.getConfiguration;
  harness.vscodeMock.workspace.getConfiguration = (section = "ordinality") => {
    const baseCfg = origGetConfig(section);
    return {
      ...baseCfg,
      get: (key: string, defaultValue?: unknown) => {
        if (key === "inlineBlame.gutter") {
          return gutterSetting;
        }
        return baseCfg.get(key, defaultValue);
      },
    };
  };

  // Track created decoration types and per-type applied decorations.
  const createdTypes: Array<{
    id: number;
    options: Record<string, unknown>;
  }> = [];
  (
    harness.vscodeMock.window as unknown as {
      createTextEditorDecorationType: (
        options: Record<string, unknown>
      ) => { id: number; options: Record<string, unknown>; dispose: () => void };
    }
  ).createTextEditorDecorationType = (options: Record<string, unknown>) => {
    const entry = { id: createdTypes.length, options, dispose() {} };
    createdTypes.push(entry);
    return entry;
  };

  await withMockedVscode(harness.vscodeMock, async ({ inlineBlame }) => {
    const fakeClient = {
      blame: async () => SAMPLE_PROVENANCE_BLAME,
    } as unknown as OrdClientModule.OrdClient;

    const byType = new Map<
      number,
      Array<{
        range: { start: { line: number } };
        renderOptions?: { after?: { contentText?: string } };
      }>
    >();
    const doc = {
      uri: harness.vscodeMock.Uri.file(filePath),
      version: 1,
      lineAt: () => ({ range: { end: { character: 20 } } }),
    };
    const editor = {
      document: doc,
      selection: { active: { line: 0, character: 0 } },
      setDecorations: (
        type: { id: number },
        decos: Array<{
          range: { start: { line: number } };
          renderOptions?: { after?: { contentText?: string } };
        }>
      ) => {
        byType.set(type.id, decos);
      },
    };
    harness.vscodeMock.window.activeTextEditor = editor;
    harness.vscodeMock.window.visibleTextEditors = [editor];

    const controller = new inlineBlame.InlineBlameController(
      harness.vscodeMock as unknown as typeof vscode,
      () => repoRoot,
      () => fakeClient
    );

    await controller.updateEditor(editor as unknown as vscode.TextEditor);

    // Inline decoration (id 0) has ghost text with provenance tag on line 0.
    const inlineDecos = byType.get(0) ?? [];
    assert.equal(inlineDecos.length, 1);
    assert.match(
      inlineDecos[0]?.renderOptions?.after?.contentText ?? "",
      /\[human · trusted\]/
    );

    // Gutter decorations cover lines 0, 1, 2, 3 across 4 distinct provenance buckets.
    const populatedGutterLines: number[] = [];
    for (const t of createdTypes.slice(1)) {
      const decos = byType.get(t.id) ?? [];
      for (const d of decos) {
        populatedGutterLines.push(d.range.start.line);
      }
    }
    populatedGutterLines.sort((a, b) => a - b);
    assert.deepEqual(populatedGutterLines, [0, 1, 2, 3]);

    // Hovering a non-active agent line (line 1) renders workload & delegator details.
    const agentHover = await controller.provideHover(
      doc as unknown as vscode.TextDocument,
      { line: 1, character: 0 } as unknown as vscode.Position
    );
    assert.ok(agentHover, "expected hover on non-active line when gutter is enabled");
    const agentMd = (agentHover.contents[0] as { value: string }).value;
    assert.match(agentMd, /Signer Kind:.*`agent`/);
    assert.match(agentMd, /Trust Status:.*`trusted`/);
    assert.match(agentMd, /Workload:.*`ci-refactor`/);
    assert.match(agentMd, /Agent Run ID:.*`4242424242424242`/);
    assert.match(agentMd, /Delegator:.*alice-laptop.*`aaaa111122223333`.*\(trusted\)/);

    // Hovering the revoked line (line 2) renders revocation reason.
    const revokedHover = await controller.provideHover(
      doc as unknown as vscode.TextDocument,
      { line: 2, character: 0 } as unknown as vscode.Position
    );
    assert.ok(revokedHover);
    const revokedMd = (revokedHover.contents[0] as { value: string }).value;
    assert.match(revokedMd, /Trust Status:.*`revoked`/);
    assert.match(revokedMd, /Revocation Reason:.*compromised-key/);

    // Disabling ordinality.inlineBlame.gutter clears gutter badges while keeping inline ghost text.
    gutterSetting = false;
    harness.emitConfigurationChange("ordinality.inlineBlame.gutter");
    assert.equal(controller.isGutterEnabled(), false);
    assert.equal(controller.isEnabled(), true);
    for (const t of createdTypes.slice(1)) {
      assert.deepEqual(byType.get(t.id), [], "gutter decoration should be cleared");
    }
    assert.equal((byType.get(0) ?? []).length, 1, "active-line ghost text should remain");

    // Re-enabling gutter restores gutter badges; disabling inlineBlame.enabled clears only ghost text.
    gutterSetting = true;
    harness.emitConfigurationChange("ordinality.inlineBlame.gutter");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(controller.isGutterEnabled(), true);

    harness.setInlineBlameEnabled(false);
    harness.emitConfigurationChange("ordinality.inlineBlame.enabled");
    assert.equal(controller.isEnabled(), false);
    assert.deepEqual(byType.get(0), [], "active-line ghost text should be cleared");
    const stillGuttered: number[] = [];
    for (const t of createdTypes.slice(1)) {
      for (const d of byType.get(t.id) ?? []) {
        stillGuttered.push(d.range.start.line);
      }
    }
    stillGuttered.sort((a, b) => a - b);
    assert.deepEqual(stillGuttered, [0, 1, 2, 3], "gutter badges should stay enabled independently");

    controller.dispose();
  });
});

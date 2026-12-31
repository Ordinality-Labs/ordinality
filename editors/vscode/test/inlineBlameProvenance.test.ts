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

interface TrackedDecorationType {
  id: number;
  options: Record<string, unknown>;
  dispose: () => void;
}

type AppliedDeco = {
  range: { start: { line: number } };
  renderOptions?: { after?: { contentText?: string } };
};

interface TrackedEditor {
  document: {
    uri: ReturnType<ReturnType<typeof createVscodeHarness>["vscodeMock"]["Uri"]["file"]>;
    version: number;
    lineAt: () => { range: { end: { character: number } } };
  };
  selection: { active: { line: number; character: number } };
  setDecorations: (type: { id: number }, decos: AppliedDeco[]) => void;
  byType: Map<number, AppliedDeco[]>;
  callCounts: Map<number, number>;
  gutterCallCount: () => number;
  populatedGutterLines: () => number[];
}

function setupProvenanceTestEnv(
  repoRoot: string,
  { inlineBlameEnabled = true, gutterEnabled = true } = {}
) {
  const harness = createVscodeHarness({ folders: [repoRoot], inlineBlameEnabled });
  let gutterSetting = gutterEnabled;
  const origGetConfig = harness.vscodeMock.workspace.getConfiguration;
  harness.vscodeMock.workspace.getConfiguration = (section = "ordinality") => {
    const baseCfg = origGetConfig(section);
    return {
      ...baseCfg,
      get: (key: string, defaultValue?: unknown) =>
        key === "inlineBlame.gutter" ? gutterSetting : baseCfg.get(key, defaultValue),
    };
  };

  const createdTypes: TrackedDecorationType[] = [];
  (
    harness.vscodeMock.window as unknown as {
      createTextEditorDecorationType: (options: Record<string, unknown>) => TrackedDecorationType;
    }
  ).createTextEditorDecorationType = (options: Record<string, unknown>) => {
    const entry: TrackedDecorationType = { id: createdTypes.length, options, dispose() {} };
    createdTypes.push(entry);
    return entry;
  };

  const makeEditor = (filePath: string, initialLine = 0): TrackedEditor => {
    const byType = new Map<number, AppliedDeco[]>();
    const callCounts = new Map<number, number>();
    const doc = {
      uri: harness.vscodeMock.Uri.file(filePath),
      version: 1,
      lineAt: () => ({ range: { end: { character: 20 } } }),
    };
    return {
      document: doc,
      selection: { active: { line: initialLine, character: 0 } },
      setDecorations: (type, decos) => {
        byType.set(type.id, decos);
        callCounts.set(type.id, (callCounts.get(type.id) ?? 0) + 1);
      },
      byType,
      callCounts,
      gutterCallCount: () =>
        createdTypes.slice(1).reduce((sum, t) => sum + (callCounts.get(t.id) ?? 0), 0),
      populatedGutterLines: () =>
        createdTypes
          .slice(1)
          .flatMap((t) => (byType.get(t.id) ?? []).map((d) => d.range.start.line))
          .sort((a, b) => a - b),
    };
  };

  return {
    harness,
    createdTypes,
    makeEditor,
    setGutterSetting(value: boolean) {
      gutterSetting = value;
    },
  };
}

function extractBadgeLetter(type: TrackedDecorationType): string | undefined {
  const light = type.options.light as { gutterIconPath?: { path?: string } | string } | undefined;
  const raw =
    typeof light?.gutterIconPath === "string"
      ? light.gutterIconPath
      : light?.gutterIconPath?.path ?? String(light?.gutterIconPath ?? "");
  return decodeURIComponent(raw).match(/<text[^>]*>([^<]+)<\/text>/)?.[1];
}

test("InlineBlameController supports gutter-only hover on any attributed line and keeps active-line restriction when gutter is disabled", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-inline-blame-gutter-hover");
  const filePath = path.join(repoRoot, "src", "app.ts");
  const env = setupProvenanceTestEnv(repoRoot, { inlineBlameEnabled: false, gutterEnabled: true });

  await withMockedVscode(env.harness.vscodeMock, async ({ inlineBlame }) => {
    const fakeClient = {
      blame: async () => SAMPLE_PROVENANCE_BLAME,
    } as unknown as OrdClientModule.OrdClient;
    const editor = env.makeEditor(filePath, 0);
    env.harness.vscodeMock.window.activeTextEditor = editor;
    env.harness.vscodeMock.window.visibleTextEditors = [editor];

    const controller = new inlineBlame.InlineBlameController(
      env.harness.vscodeMock as unknown as typeof vscode,
      () => repoRoot,
      () => fakeClient
    );
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(controller.isEnabled(), false);
    assert.equal(controller.isGutterEnabled(), true);
    assert.deepEqual(editor.populatedGutterLines(), [0, 1, 2, 3]);

    // Hover on non-active attributed line (line 1) works in gutter-only mode.
    const hover = await controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 1, character: 0 } as unknown as vscode.Position
    );
    assert.ok(hover, "expected full provenance hover in gutter-only mode");
    const md = (hover.contents[0] as { value: string }).value;
    assert.match(md, /Signer Kind:.*`agent`/);
    assert.match(md, /Workload:.*`ci-refactor`/);

    // Turning off gutter as well suppresses hover completely.
    env.setGutterSetting(false);
    env.harness.emitConfigurationChange("ordinality.inlineBlame.gutter");
    assert.equal(
      await controller.provideHover(
        editor.document as unknown as vscode.TextDocument,
        { line: 0, character: 0 } as unknown as vscode.Position
      ),
      undefined
    );

    // Inline-only mode (enabled=true, gutter=false) restricts hover to active line.
    env.harness.setInlineBlameEnabled(true);
    env.harness.emitConfigurationChange("ordinality.inlineBlame.enabled");
    assert.ok(
      await controller.provideHover(
        editor.document as unknown as vscode.TextDocument,
        { line: 0, character: 0 } as unknown as vscode.Position
      )
    );
    assert.equal(
      await controller.provideHover(
        editor.document as unknown as vscode.TextDocument,
        { line: 1, character: 0 } as unknown as vscode.Position
      ),
      undefined
    );

    controller.dispose();
  });
});

test("GUTTER_SPECS assigns distinct single-character glyphs to all six buckets including U for untrusted and ? for unknown", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-inline-blame-glyphs");
  const filePath = path.join(repoRoot, "src", "glyphs.ts");
  const env = setupProvenanceTestEnv(repoRoot, { inlineBlameEnabled: false, gutterEnabled: true });

  const allBucketsBlame: BlameData = {
    revision: "rev_glyphs",
    path: "src/glyphs.ts",
    lines: [
      ...SAMPLE_PROVENANCE_BLAME.lines,
      {
        line_number: 5,
        change_id: "chg_5555eeee",
        revision: "rev_5555",
        time: 5000,
        timestamp: "2026-05-05T00:00:00Z",
        signer: "untrusted human",
        provenance: {
          signer_kind: "human",
          key_id: "eeee111122223333",
          key_id_prefix: "eeee11112222",
          is_local_device: false,
          label: null,
          trusted: false,
          revoked: false,
          revocation_reason: null,
          trust_status: "untrusted",
          operation_tag: null,
          run_id: null,
          run_id_prefix: null,
          workload: null,
          delegator: null,
        },
        content: "const untrustedHuman = 5;",
      },
      {
        line_number: 6,
        change_id: "chg_6666ffff",
        revision: "rev_6666",
        time: 6000,
        timestamp: "2026-05-06T00:00:00Z",
        signer: "legacy unknown",
        provenance: {
          signer_kind: "unknown",
          key_id: null,
          key_id_prefix: null,
          is_local_device: false,
          label: null,
          trusted: false,
          revoked: false,
          revocation_reason: null,
          trust_status: "untrusted",
          operation_tag: null,
          run_id: null,
          run_id_prefix: null,
          workload: null,
          delegator: null,
        },
        content: "const unknownProv = 6;",
      },
    ],
  };

  await withMockedVscode(env.harness.vscodeMock, async ({ inlineBlame }) => {
    const fakeClient = { blame: async () => allBucketsBlame } as unknown as OrdClientModule.OrdClient;
    const editor = env.makeEditor(filePath, 0);
    env.harness.vscodeMock.window.activeTextEditor = editor;
    env.harness.vscodeMock.window.visibleTextEditors = [editor];

    const controller = new inlineBlame.InlineBlameController(
      env.harness.vscodeMock as unknown as typeof vscode,
      () => repoRoot,
      () => fakeClient
    );
    await new Promise((r) => setTimeout(r, 15));

    const gutterTypes = env.createdTypes.slice(1);
    assert.equal(gutterTypes.length, 6);
    const letters = gutterTypes.map((t) => extractBadgeLetter(t));
    assert.deepEqual(new Set(letters), new Set(["H", "A", "U", "!", "W", "?"]));
    assert.equal(new Set(letters).size, 6);

    const lineToLetter = new Map<number, string>();
    for (const t of gutterTypes) {
      const letter = extractBadgeLetter(t);
      assert.ok(letter);
      for (const d of editor.byType.get(t.id) ?? []) {
        lineToLetter.set(d.range.start.line, letter);
      }
    }
    assert.deepEqual(
      [0, 1, 2, 3, 4, 5].map((i) => lineToLetter.get(i)),
      ["H", "A", "!", "W", "U", "?"]
    );
    controller.dispose();
  });
});

test("InlineBlameController caches blame across unsaved edits, avoids redundant gutter redraws on cursor moves, debounces selection updates, and guards in-flight invalidations", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-inline-blame-cache-debounce");
  const filePath = path.join(repoRoot, "src", "app.ts");
  const env = setupProvenanceTestEnv(repoRoot, { inlineBlameEnabled: true, gutterEnabled: true });

  await withMockedVscode(env.harness.vscodeMock, async ({ inlineBlame }) => {
    let blameCalls = 0;
    let deferredResolve: ((data: BlameData) => void) | undefined;
    let useDeferred = false;
    let currentBlame: BlameData = SAMPLE_PROVENANCE_BLAME;
    const fakeClient = {
      blame: async () => {
        blameCalls += 1;
        if (useDeferred) {
          return new Promise<BlameData>((resolve) => {
            deferredResolve = resolve;
          });
        }
        return currentBlame;
      },
    } as unknown as OrdClientModule.OrdClient;

    const editor = env.makeEditor(filePath, 0);
    env.harness.vscodeMock.window.activeTextEditor = editor;
    env.harness.vscodeMock.window.visibleTextEditors = [editor];

    const controller = new inlineBlame.InlineBlameController(
      env.harness.vscodeMock as unknown as typeof vscode,
      () => repoRoot,
      () => fakeClient
    );
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(blameCalls, 1);
    const initialGutterCalls = editor.gutterCallCount();
    assert.equal(initialGutterCalls, 6);

    // Unsaved edits increment doc.version and emit rapid selection events.
    editor.document.version = 2;
    editor.selection = { active: { line: 1, character: 3 } };
    env.harness.emitSelectionChange(editor);
    editor.document.version = 3;
    editor.selection = { active: { line: 2, character: 1 } };
    env.harness.emitSelectionChange(editor);
    editor.document.version = 4;
    editor.selection = { active: { line: 1, character: 5 } };
    env.harness.emitSelectionChange(editor);

    // Before debounce elapses, active-line ghost text has not updated yet.
    assert.match(editor.byType.get(0)?.[0]?.renderOptions?.after?.contentText ?? "", /\[human · trusted\]/);
    await new Promise((r) => setTimeout(r, 80));

    assert.equal(blameCalls, 1, "unsaved edits must invoke client.blame zero additional times");
    assert.equal(editor.gutterCallCount(), initialGutterCalls, "cursor moves must not redraw gutters");
    assert.match(editor.byType.get(0)?.[0]?.renderOptions?.after?.contentText ?? "", /\[agent · trusted\]/);

    // Selection events are skipped when inlineBlame.enabled is false.
    env.harness.setInlineBlameEnabled(false);
    env.harness.emitConfigurationChange("ordinality.inlineBlame.enabled");
    const inlineCallsWhenDisabled = editor.callCounts.get(0) ?? 0;
    editor.selection = { active: { line: 2, character: 0 } };
    env.harness.emitSelectionChange(editor);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(editor.callCounts.get(0) ?? 0, inlineCallsWhenDisabled);
    assert.equal(editor.gutterCallCount(), initialGutterCalls);

    // In-flight blame request started before invalidation never populates stale cache or decorations.
    env.harness.setInlineBlameEnabled(true);
    env.harness.emitConfigurationChange("ordinality.inlineBlame.enabled");
    await new Promise((r) => setTimeout(r, 15));

    controller.invalidateDocument(editor.document.uri as unknown as vscode.Uri);
    useDeferred = true;
    const staleUpdatePromise = controller.updateEditor(editor as unknown as vscode.TextEditor);
    assert.ok(deferredResolve);
    const resolveStale = deferredResolve;

    useDeferred = false;
    currentBlame = {
      revision: "rev_fresh",
      path: "src/app.ts",
      lines: [{ ...SAMPLE_PROVENANCE_BLAME.lines[0], change_id: "chg_fresh999", signer: "fresh-signer" }],
    };
    editor.selection = { active: { line: 0, character: 0 } };
    env.harness.emitSave(editor.document);
    await new Promise((r) => setTimeout(r, 20));
    assert.match(editor.byType.get(0)?.[0]?.renderOptions?.after?.contentText ?? "", /fresh-signer/);

    resolveStale(SAMPLE_PROVENANCE_BLAME);
    await staleUpdatePromise;
    await new Promise((r) => setTimeout(r, 15));
    assert.match(editor.byType.get(0)?.[0]?.renderOptions?.after?.contentText ?? "", /fresh-signer/);
    const hoverAfterStale = await controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 0 } as unknown as vscode.Position
    );
    assert.match((hoverAfterStale?.contents[0] as { value: string })?.value ?? "", /fresh-signer/);

    // Dispose cancels pending selection debounce timers cleanly.
    editor.selection = { active: { line: 1, character: 0 } };
    env.harness.emitSelectionChange(editor);
    controller.dispose();
    const callsAtDispose = editor.callCounts.get(0) ?? 0;
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(editor.callCounts.get(0) ?? 0, callsAtDispose);
  });
});

test("InlineBlameController refreshes all visible split editors on startup, visible editor changes, save, and invalidateAll", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-inline-blame-split");
  const fileA = path.join(repoRoot, "src", "a.ts");
  const fileB = path.join(repoRoot, "src", "b.ts");
  const env = setupProvenanceTestEnv(repoRoot, { inlineBlameEnabled: false, gutterEnabled: true });

  await withMockedVscode(env.harness.vscodeMock, async ({ inlineBlame }) => {
    const blameCallsByPath = new Map<string, number>();
    let revCounter = 1;
    const fakeClient = {
      blame: async (relPath: string): Promise<BlameData> => {
        blameCallsByPath.set(relPath, (blameCallsByPath.get(relPath) ?? 0) + 1);
        return { revision: `rev_${revCounter}`, path: relPath, lines: SAMPLE_PROVENANCE_BLAME.lines };
      },
    } as unknown as OrdClientModule.OrdClient;

    const editorA1 = env.makeEditor(fileA, 0);
    const editorB = env.makeEditor(fileB, 0);
    env.harness.vscodeMock.window.activeTextEditor = editorA1;
    env.harness.vscodeMock.window.visibleTextEditors = [editorA1, editorB];

    // 1. Startup populates gutter badges across all visible editors.
    const controller = new inlineBlame.InlineBlameController(
      env.harness.vscodeMock as unknown as typeof vscode,
      () => repoRoot,
      () => fakeClient
    );
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(blameCallsByPath.get("src/a.ts"), 1);
    assert.equal(blameCallsByPath.get("src/b.ts"), 1);
    assert.deepEqual(editorA1.populatedGutterLines(), [0, 1, 2, 3]);
    assert.deepEqual(editorB.populatedGutterLines(), [0, 1, 2, 3]);

    // 2. Opening a new split pane populates its gutter immediately without redrawing existing panes.
    const editorA2 = env.makeEditor(fileA, 1);
    const a1BeforeSplit = editorA1.gutterCallCount();
    const bBeforeSplit = editorB.gutterCallCount();
    env.harness.emitVisibleEditorsChange([editorA1, editorB, editorA2]);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(blameCallsByPath.get("src/a.ts"), 1);
    assert.deepEqual(editorA2.populatedGutterLines(), [0, 1, 2, 3]);
    assert.equal(editorA1.gutterCallCount(), a1BeforeSplit);
    assert.equal(editorB.gutterCallCount(), bBeforeSplit);

    // 3. Saving fileA refreshes every visible split editor showing fileA even when editorB is active.
    revCounter = 2;
    env.harness.vscodeMock.window.activeTextEditor = editorB;
    const a1BeforeSave = editorA1.gutterCallCount();
    const a2BeforeSave = editorA2.gutterCallCount();
    const bBeforeSave = editorB.gutterCallCount();
    env.harness.emitSave(editorA1.document);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(blameCallsByPath.get("src/a.ts"), 2);
    assert.equal(blameCallsByPath.get("src/b.ts"), 1);
    assert.ok(editorA1.gutterCallCount() > a1BeforeSave);
    assert.ok(editorA2.gutterCallCount() > a2BeforeSave);
    assert.equal(editorB.gutterCallCount(), bBeforeSave);

    // 4. invalidateAll refreshes all visible split editors.
    revCounter = 3;
    const a1BeforeInv = editorA1.gutterCallCount();
    const a2BeforeInv = editorA2.gutterCallCount();
    const bBeforeInv = editorB.gutterCallCount();
    controller.invalidateAll();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(blameCallsByPath.get("src/a.ts"), 3);
    assert.equal(blameCallsByPath.get("src/b.ts"), 2);
    assert.ok(editorA1.gutterCallCount() > a1BeforeInv);
    assert.ok(editorA2.gutterCallCount() > a2BeforeInv);
    assert.ok(editorB.gutterCallCount() > bBeforeInv);

    controller.dispose();
  });
});

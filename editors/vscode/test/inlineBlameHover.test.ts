import assert from "node:assert/strict";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import {
  escapeMarkdown,
  formatInlineCode,
  formatRelativeTime,
} from "../src/formatting";
import type * as OrdClientModule from "../src/ordClient";
import {
  createMockTextEditor,
  createVscodeHarness,
  type MockDecorationEntry,
  type MockUri,
} from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

test("formatRelativeTime and escapeMarkdown handle relative ranges, fallbacks, and untrusted markdown", () => {
  const now = Date.UTC(2026, 4, 10, 12, 0, 0);
  assert.equal(formatRelativeTime(now - 15_000, undefined, now), "just now");
  assert.equal(formatRelativeTime(now - 5 * 60_000, undefined, now), "5m ago");
  assert.equal(formatRelativeTime(now - 2 * 3_600_000, undefined, now), "2h ago");
  assert.equal(formatRelativeTime(now - 3 * 86_400_000, undefined, now), "3d ago");
  assert.equal(formatRelativeTime(now - 45 * 86_400_000, undefined, now), "2026-03-26");
  // Unix seconds are normalized to ms
  assert.equal(
    formatRelativeTime(Math.floor((now - 5 * 60_000) / 1000), undefined, now),
    "5m ago"
  );
  // Missing/zero numeric time falls back to ISO timestamp
  assert.equal(
    formatRelativeTime(0, "2026-05-10T11:55:00Z", now),
    "5m ago"
  );
  assert.equal(formatRelativeTime(undefined, "not-a-date", now), "not-a-date");

  const malicious =
    'Fix [click](command:workbench.action.terminal.new) & <a href="command:evil">tag</a> `code`';
  const escaped = escapeMarkdown(malicious);
  assert.ok(!escaped.includes("[click]("), "markdown link must be escaped");
  assert.ok(!escaped.includes("<a "), "HTML tag must be escaped");
  assert.ok(!escaped.includes("command:"), "command: URI scheme must be neutralized");
  assert.match(escaped, /&lt;a /);

  const trickyCode = "id`with``ticks\nand newline";
  const formatted = formatInlineCode(trickyCode);
  assert.ok(formatted.startsWith("```") && formatted.endsWith("```"));
  assert.ok(!formatted.includes("\n"));
});

test("InlineBlameController renders relative ghost text, caches and deduplicates show lookups, handles cancellation, escapes markdown, and restricts trusted commands", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-inline-blame-rich-hover");
  const filePath = path.join(repoRoot, "src", "main.ts");
  const harness = createVscodeHarness({ folders: [repoRoot] });

  await withMockedVscode(harness.vscodeMock, async ({ inlineBlame }) => {
    const now = Date.now();
    const fiveMinAgoMs = now - 5 * 60_000;
    const fiveMinAgoIso = new Date(fiveMinAgoMs).toISOString();

    let showCalls = 0;
    let showResolver: ((value: unknown) => void) | undefined;
    let deferShow = false;
    let failShow = false;

    const showByRev: Record<string, Record<string, unknown>> = {
      rev_malicious: {
        change_id: "chg_aaaa1111",
        revision: "rev_malicious",
        parents: ["rev_parent00"],
        time: fiveMinAgoIso,
        time_ms: fiveMinAgoMs,
        signer: "alice [pwn](command:evil.signer)",
        agent_run: "run_99887766",
        branches: ["main", "feat/[bad](command:evil.branch)"],
        tags: ["v1.0<script>alert(1)</script>"],
        description:
          "Add hover [click](command:workbench.action.terminal.new)\n<a href=\"command:evil.html\">run</a>",
        to: "rev_malicious",
        files: [
          {
            path: "src/main.ts",
            change: "modified",
            binary: false,
            insertions: 10,
            deletions: 2,
          },
        ],
        summary: { files: 1, insertions: 10, deletions: 2 },
      },
      rev_root: {
        change_id: "chg_root0000",
        revision: "rev_root",
        parents: [],
        time: "2020-01-01T00:00:00Z",
        time_ms: Date.UTC(2020, 0, 1),
        signer: "bob",
        agent_run: null,
        branches: [],
        tags: [],
        description: "Initial root commit",
        to: "rev_root",
        files: [
          {
            path: "src/main.ts",
            change: "added",
            binary: false,
            insertions: 5,
            deletions: 0,
          },
        ],
        summary: { files: 1, insertions: 5, deletions: 0 },
      },
    };

    const fakeClient = {
      blame: async () => ({
        revision: "rev_malicious",
        path: "src/main.ts",
        lines: [
          {
            line_number: 1,
            change_id: "chg_aaaa1111",
            revision: "rev_malicious",
            time: fiveMinAgoMs,
            timestamp: fiveMinAgoIso,
            signer: "alice [pwn](command:evil.signer)",
            content: "const a = 1;",
          },
          {
            line_number: 2,
            change_id: "chg_root0000",
            revision: "rev_root",
            time: Date.UTC(2020, 0, 1),
            timestamp: "2020-01-01T00:00:00Z",
            signer: "bob",
            content: "const b = 2;",
          },
        ],
      }),
      show: async (rev: string) => {
        showCalls += 1;
        if (failShow) {
          throw new Error("show failed");
        }
        if (deferShow) {
          return new Promise((resolve) => {
            showResolver = resolve;
          });
        }
        return showByRev[rev];
      },
    } as unknown as OrdClientModule.OrdClient;

    const appliedDecorations: Array<MockDecorationEntry[]> = [];
    const editor = createMockTextEditor(
      harness.vscodeMock.Uri.file(filePath),
      appliedDecorations
    );
    harness.vscodeMock.window.activeTextEditor = editor;

    const controller = new inlineBlame.InlineBlameController(
      harness.vscodeMock as unknown as typeof vscode,
      () => repoRoot,
      () => fakeClient
    );

    // 1. Relative ghost text (not raw ISO timestamp)
    await controller.updateEditor(editor as unknown as vscode.TextEditor);
    const ghostText =
      appliedDecorations.at(-1)?.[0]?.renderOptions?.after?.contentText ?? "";
    assert.match(ghostText, /chg_aaaa · alice \[pwn\]\(command:evil\.signer\) · 5m ago/);
    assert.ok(!ghostText.includes(fiveMinAgoIso), "ghost text should use relative time instead of raw ISO");

    // 2. Pre-cancelled token skips show and returns undefined
    const cancelledToken = {
      isCancellationRequested: true,
      onCancellationRequested: () => ({ dispose() {} }),
    } as unknown as vscode.CancellationToken;
    const cancelledHover = await controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 0 } as unknown as vscode.Position,
      cancelledToken
    );
    assert.equal(cancelledHover, undefined);
    assert.equal(showCalls, 0, "pre-cancelled hover must not call client.show");

    // 3. Token cancelled during debounce skips client.show
    let cancelListener: (() => void) | undefined;
    const midCancelToken = {
      isCancellationRequested: false,
      onCancellationRequested: (cb: () => void) => {
        cancelListener = cb;
        return { dispose() {} };
      },
    };
    const pendingCancelled = controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 0 } as unknown as vscode.Position,
      midCancelToken as unknown as vscode.CancellationToken
    );
    await new Promise((r) => setTimeout(r, 10));
    midCancelToken.isCancellationRequested = true;
    cancelListener?.();
    assert.equal(await pendingCancelled, undefined);
    assert.equal(showCalls, 0, "cancelled debounce must skip client.show");

    // 4. Rich hover card: cached, escaped, allowlisted commands
    const hover1 = await controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 0 } as unknown as vscode.Position
    );
    assert.ok(hover1);
    assert.equal(showCalls, 1);

    const md1 = hover1.contents[0] as {
      value: string;
      supportThemeIcons?: boolean;
      isTrusted?: { enabledCommands?: string[] };
    };
    assert.equal(md1.supportThemeIcons, true);
    assert.deepEqual(md1.isTrusted, {
      enabledCommands: [
        "ordinality.openRevisionFileDiff",
        "ordinality.inspectRevision",
        "ordinality.blameActiveFile",
        "ordinality.copyChangeId",
      ],
    });
    assert.match(md1.value, /Add hover/);
    assert.match(md1.value, /5m ago/);
    assert.ok(md1.value.includes(fiveMinAgoIso), "hover should include exact ISO timestamp");
    assert.match(md1.value, /run_99887766/);
    assert.match(md1.value, /1 file\(s\), \+10 -2/);
    assert.match(md1.value, /ordinality\.openRevisionFileDiff/);
    assert.match(md1.value, /ordinality\.inspectRevision/);
    assert.match(md1.value, /ordinality\.blameActiveFile/);
    assert.match(md1.value, /ordinality\.copyChangeId/);
    // Untrusted markdown links, HTML tags, and command URIs must be neutralized
    assert.ok(!md1.value.includes("command:workbench.action.terminal.new"));
    assert.ok(!md1.value.includes("command:evil.signer"));
    assert.ok(!md1.value.includes("command:evil.branch"));
    assert.ok(!md1.value.includes("command:evil.html"));
    assert.ok(!md1.value.includes("<script>"));
    assert.ok(!md1.value.includes("<a href="));

    // Second hover on same revision uses showCache -> no extra show call
    const hover2 = await controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 3 } as unknown as vscode.Position
    );
    assert.ok(hover2);
    assert.equal(showCalls, 1, "second hover on same revision must reuse showCache");

    // 5. Root revision with empty parents passes null/undefined as fromRevArg
    const rootHover = await controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 1, character: 0 } as unknown as vscode.Position
    );
    assert.ok(rootHover);
    assert.equal(showCalls, 2);
    const rootMd = (rootHover.contents[0] as { value: string }).value;
    const diffMatch = rootMd.match(/command:ordinality\.openRevisionFileDiff\?([^)]+)\)/);
    assert.ok(diffMatch, "expected openRevisionFileDiff command URI");
    const parsedDiffArgs = JSON.parse(decodeURIComponent(diffMatch[1])) as unknown[];
    assert.equal(parsedDiffArgs[0], repoRoot);
    assert.equal(parsedDiffArgs[1], null, "root revision must pass null/undefined as fromRevArg");
    assert.equal(parsedDiffArgs[2], "rev_root");
    assert.equal(parsedDiffArgs[3], "src/main.ts");

    // 6. invalidateAll clears showCache and inflight deduplication collapses concurrent hovers
    controller.invalidateAll();
    deferShow = true;
    const pA = controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 0 } as unknown as vscode.Position
    );
    const pB = controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 1 } as unknown as vscode.Position
    );
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(showCalls, 3, "concurrent hovers for same revision must deduplicate inflight show");
    showResolver?.(showByRev.rev_malicious);
    const [resA, resB] = await Promise.all([pA, pB]);
    assert.ok(resA && resB);
    deferShow = false;

    // 7. Fallback to BlameLine fields when client.show fails
    controller.invalidateAll();
    failShow = true;
    const fallbackHover = await controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 0 } as unknown as vscode.Position
    );
    assert.ok(fallbackHover, "hover should fall back to BlameLine when client.show fails");
    const fallbackMd = (fallbackHover.contents[0] as { value: string }).value;
    assert.match(fallbackMd, /chg_aaaa1111/);
    assert.match(fallbackMd, /rev_malicious/);
    failShow = false;

    // 8. Untrusted workspace never invokes show or emits trusted markdown
    const callsBeforeUntrusted = showCalls;
    harness.vscodeMock.workspace.isTrusted = false;
    controller.invalidateAll();
    const untrustedHover = await controller.provideHover(
      editor.document as unknown as vscode.TextDocument,
      { line: 0, character: 0 } as unknown as vscode.Position
    );
    assert.equal(untrustedHover, undefined);
    assert.equal(showCalls, callsBeforeUntrusted);

    controller.dispose();
  });
});

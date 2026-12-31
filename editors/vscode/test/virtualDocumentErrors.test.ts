import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import type { OrdClient } from "../src/ordClient";
import { createVscodeHarness } from "./scmWorkflowsHarness";
import { withMockedVscode, type MockUri } from "./vscodeTestHelpers";

test("ordinality.openDiff passes empty=1 for added files without invoking fileShow", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-added-diff-"));
  const repoRoot = path.join(base, "repo");
  fs.mkdirSync(path.join(repoRoot, ".ord"), { recursive: true });
  const harness = createVscodeHarness({ folders: [repoRoot], isTrusted: true });

  try {
    await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const openDiff = harness.registeredCommands.get("ordinality.openDiff");
      assert.ok(openDiff, "expected ordinality.openDiff command");

      const fileShowCalls: Array<{ relPath: string; rev: string }> = [];
      const contentProvider = new providers.OrdinalityContentProvider(
        () =>
          ({
            fileShow: async (relPath: string, rev: string) => {
              fileShowCalls.push({ relPath, rev });
              return "unexpected";
            },
          }) as unknown as OrdClient
      );

      await openDiff(
        path.join(repoRoot, "brand-new.txt"),
        "brand-new.txt",
        repoRoot,
        "added"
      );

      // Also verify SCM resource state with "added:" tooltip decoration
      await openDiff({
        resourceUri: harness.vscodeMock.Uri.file(
          path.join(repoRoot, "scm-added.txt")
        ),
        decorations: { tooltip: "added: scm-added.txt" },
      });

      const diffCalls = harness.executedCommands.filter(
        (c) => c.command === "vscode.diff"
      );
      assert.equal(diffCalls.length, 2);

      for (const [idx, expectedName] of [
        [0, "brand-new.txt"],
        [1, "scm-added.txt"],
      ] as const) {
        const [addedBaseUri, addedRightUri] = diffCalls[idx].args as [
          MockUri,
          MockUri,
        ];
        assert.equal(addedBaseUri.scheme, providers.REV_SCHEME);
        assert.equal(addedBaseUri.path, `/${expectedName}`);
        assert.match(addedBaseUri.query, /empty=1/);
        assert.equal(addedRightUri.scheme, "file");
        assert.equal(addedRightUri.fsPath, path.join(repoRoot, expectedName));
        assert.equal(
          await contentProvider.provideTextDocumentContent(
            addedBaseUri as unknown as vscode.Uri
          ),
          ""
        );
      }
      assert.equal(fileShowCalls.length, 0);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdinalityContentProvider propagates formatted OrdClientError rejections for ordinality-rev and ordinality-conflict", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-provider-err-repo");
  const harness = createVscodeHarness({ folders: [repoRoot], isTrusted: true });

  await withMockedVscode(harness.vscodeMock, async ({ providers }) => {
    const { OrdClientError } = require("../src/ordClient") as typeof import("../src/ordClient");
    const fakeClient = {
      fileShow: async (_relPath: string, rev: string) => {
        if (rev === "locked") {
          throw new OrdClientError(
            "file show",
            "locked",
            "timed out waiting for repository lock",
            "retry with --lock-timeout 10s"
          );
        }
        if (rev === "missing-bin") {
          throw new OrdClientError(
            "file show",
            "spawn_failed",
            "could not find 'ord' executable",
            "configure 'ordinality.executablePath' or add `ord` to PATH"
          );
        }
        throw new OrdClientError(
          "file show",
          "unknown_revision",
          `unknown revision: ${rev}`,
          "run 'ord log' to see available revisions"
        );
      },
      resolveExtractContent: async (_relPath: string, side: string) => {
        if (side === "after") {
          return "";
        }
        throw new OrdClientError(
          "resolve",
          "locked",
          "repository lock timed out",
          "retry with --lock-timeout 10s"
        );
      },
    } as unknown as OrdClient;

    const contentProvider = new providers.OrdinalityContentProvider(
      () => fakeClient
    );

    const revLockedUri = harness.vscodeMock.Uri.from({
      scheme: providers.REV_SCHEME,
      path: "/src/app.ts",
      query: `rev=locked&repo=${encodeURIComponent(repoRoot)}`,
    });
    await assert.rejects(
      () =>
        contentProvider.provideTextDocumentContent(
          revLockedUri as unknown as vscode.Uri
        ),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "locked");
        assert.match(err.message, /ord file show \[locked\]/);
        assert.match(err.message, /Hint: retry with --lock-timeout 10s/);
        assert.equal(err.formatForUser(), err.message);
        return true;
      }
    );

    const revMissingBinUri = harness.vscodeMock.Uri.from({
      scheme: providers.REV_SCHEME,
      path: "/src/app.ts",
      query: `rev=missing-bin&repo=${encodeURIComponent(repoRoot)}`,
    });
    await assert.rejects(
      () =>
        contentProvider.provideTextDocumentContent(
          revMissingBinUri as unknown as vscode.Uri
        ),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "spawn_failed");
        assert.match(err.message, /could not find 'ord' executable/);
        return true;
      }
    );

    const conflictLockedUri = harness.vscodeMock.Uri.from({
      scheme: providers.CONFLICT_SCHEME,
      path: "/src/conflict.ts",
      query: `side=side-1&repo=${encodeURIComponent(repoRoot)}`,
    });
    await assert.rejects(
      () =>
        contentProvider.provideTextDocumentContent(
          conflictLockedUri as unknown as vscode.Uri
        ),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "locked");
        assert.match(err.message, /ord resolve \[locked\]/);
        assert.match(err.message, /Hint: retry with --lock-timeout 10s/);
        return true;
      }
    );

    // Absent conflict side still resolves cleanly to ""
    const conflictAbsentUri = harness.vscodeMock.Uri.from({
      scheme: providers.CONFLICT_SCHEME,
      path: "/src/conflict.ts",
      query: `side=after&repo=${encodeURIComponent(repoRoot)}`,
    });
    assert.equal(
      await contentProvider.provideTextDocumentContent(
        conflictAbsentUri as unknown as vscode.Uri
      ),
      ""
    );
  });
});

import * as path from "node:path";
import * as vscode from "vscode";
import { InlineBlameController } from "./inlineBlame";
import { OrdClient, OrdClientError } from "./ordClient";
import {
  CONFLICT_SCHEME,
  ConflictTreeItem,
  LogTreeItem,
  REV_SCHEME,
  StatusChangeTreeItem,
} from "./providers";
import { DryRunWcSummary, StashEntry } from "./types";
import { WorkspaceManager } from "./workspaceManager";

export interface ScmCommandsDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  getActiveRoot: () => string | undefined;
  refreshAll: () => void;
  inlineBlame: InlineBlameController;
}

function showError(err: unknown): void {
  const message =
    err instanceof OrdClientError
      ? err.formatForUser()
      : err instanceof Error
        ? err.message
        : String(err);
  void vscode.window.showErrorMessage(message);
}

function formatWcSummary(summary?: DryRunWcSummary): string {
  if (!summary || summary.total === 0) {
    return "No working-copy file changes.";
  }
  return `Working-copy changes (${summary.total}): ${summary.revert} revert, ${summary.remove} remove, ${summary.restore} restore.`;
}

function resolveFileTarget(
  target:
    | StatusChangeTreeItem
    | ConflictTreeItem
    | vscode.SourceControlResourceState
    | string
    | undefined,
  relPathArg: string | undefined,
  repoRootArg: string | undefined,
  workspaceManager: WorkspaceManager,
  getActiveRoot: () => string | undefined
): { repoRoot: string; relPath: string; absPath: string } | undefined {
  if (target instanceof StatusChangeTreeItem) {
    return {
      repoRoot: target.repoRoot,
      relPath: target.relPath,
      absPath: path.join(target.repoRoot, target.relPath),
    };
  }
  if (target instanceof ConflictTreeItem) {
    return {
      repoRoot: target.repoRoot,
      relPath: target.conflict.path,
      absPath: path.join(target.repoRoot, target.conflict.path),
    };
  }
  if (typeof target === "string" && target.trim().length > 0) {
    const absPath = target;
    const repoRoot =
      repoRootArg ??
      workspaceManager.getRepoRootForUri(vscode.Uri.file(absPath)) ??
      getActiveRoot();
    if (!repoRoot) {
      return undefined;
    }
    const relPath =
      relPathArg ??
      path.relative(repoRoot, absPath).split(path.sep).join("/");
    return { repoRoot, relPath, absPath };
  }
  if (target && typeof target === "object" && "resourceUri" in target && target.resourceUri?.fsPath) {
    const absPath = target.resourceUri.fsPath;
    const repoRoot =
      repoRootArg ??
      workspaceManager.getRepoRootForUri(target.resourceUri) ??
      getActiveRoot();
    if (!repoRoot) {
      return undefined;
    }
    const relPath =
      relPathArg ??
      path.relative(repoRoot, absPath).split(path.sep).join("/");
    return { repoRoot, relPath, absPath };
  }
  return undefined;
}

function makeConflictSideUri(
  repoRoot: string,
  relPath: string,
  side: string
): vscode.Uri {
  return vscode.Uri.from({
    scheme: CONFLICT_SCHEME,
    path: `/${relPath}`,
    query: `side=${encodeURIComponent(side)}&repo=${encodeURIComponent(repoRoot)}`,
  });
}

async function openThreeWayMergeOrDiff(
  repoRoot: string,
  relPath: string,
  absPath: string
): Promise<void> {
  const baseUri = makeConflictSideUri(repoRoot, relPath, "after");
  const currentUri = makeConflictSideUri(repoRoot, relPath, "current");
  const otherUri = makeConflictSideUri(repoRoot, relPath, "before");
  const outputUri = vscode.Uri.file(absPath);

  try {
    await vscode.commands.executeCommand("_openMergeEditor", {
      base: baseUri,
      input1: { uri: currentUri, title: "Current (Ours)" },
      input2: { uri: otherUri, title: "Other (Theirs)" },
      output: outputUri,
    });
  } catch {
    await vscode.commands.executeCommand(
      "vscode.diff",
      currentUri,
      otherUri,
      `${relPath} (Current ↔ Other)`
    );
  }
}

async function pickStash(
  client: OrdClient,
  placeHolder: string
): Promise<{ selector: string; entry: StashEntry } | undefined> {
  const listed = await client.stashList();
  if (!listed.stashes || listed.stashes.length === 0) {
    void vscode.window.showInformationMessage("No stashes exist in this repository.");
    return undefined;
  }
  const picked = await vscode.window.showQuickPick(
    listed.stashes.map((s) => ({
      label: s.label ? `${s.name} [${s.label}]` : s.name,
      description: s.message || "(no message)",
      detail: s.change_id ? `change ${s.change_id.slice(0, 8)}` : s.legacy ? "legacy shelf" : undefined,
      selector: s.name,
      entry: s,
    })),
    { placeHolder }
  );
  if (!picked) {
    return undefined;
  }
  return { selector: picked.selector, entry: picked.entry };
}

export function registerScmCommands(deps: ScmCommandsDeps): vscode.Disposable[] {
  const {
    workspaceManager,
    getClient,
    getActiveRoot,
    refreshAll,
    inlineBlame,
  } = deps;

  return [
    vscode.commands.registerCommand(
      "ordinality.discardChanges",
      async (
        target?:
          | StatusChangeTreeItem
          | vscode.SourceControlResourceState
          | string,
        relPathArg?: string,
        repoRootArg?: string
      ) => {
        const resolved = resolveFileTarget(
          target,
          relPathArg,
          repoRootArg,
          workspaceManager,
          getActiveRoot
        );
        if (!resolved) {
          void vscode.window.showInformationMessage(
            "Select a changed file in the Ordinality view to discard edits."
          );
          return;
        }
        const client = getClient(resolved.repoRoot);
        if (!client) {
          return;
        }
        try {
          const preview = await client.restore([resolved.relPath], {
            dryRun: true,
          });
          const confirm = await vscode.window.showWarningMessage(
            `Discard working-copy changes in '${resolved.relPath}' (restore from ${preview.from})?\n${formatWcSummary(preview.working_copy_summary)}`,
            { modal: true },
            "Discard Changes"
          );
          if (confirm !== "Discard Changes") {
            return;
          }
          await client.restore([resolved.relPath]);
          refreshAll();
          void vscode.window.showInformationMessage(
            `Discarded changes in '${resolved.relPath}'.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.undo",
      async (target?: string | vscode.SourceControl) => {
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(target);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        try {
          const preview = await client.undoOp({ dryRun: true });
          const targetLabel = preview.target_op_id
            ? `${preview.target_op_id.slice(0, 12)} (${preview.target_op_type})`
            : preview.target_op_type;
          const confirm = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord undo':\nTarget operation: ${targetLabel}\n${formatWcSummary(preview.working_copy_summary)}`,
            { modal: true },
            "Execute Undo"
          );
          if (confirm !== "Execute Undo") {
            return;
          }
          const applied = await client.undoOp();
          refreshAll();
          void vscode.window.showInformationMessage(
            `Undid ${applied.target_op_type} (${applied.target_op_id?.slice(0, 12) ?? "-"}).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.redo",
      async (target?: string | vscode.SourceControl) => {
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(target);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        try {
          const preview = await client.redo({ dryRun: true });
          const confirm = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord redo':\nTarget operation: ${preview.target_op_id.slice(0, 12)} (${preview.target_op_type})\n${formatWcSummary(preview.working_copy_summary)}`,
            { modal: true },
            "Execute Redo"
          );
          if (confirm !== "Execute Redo") {
            return;
          }
          const applied = await client.redo();
          refreshAll();
          void vscode.window.showInformationMessage(
            `Redid ${applied.target_op_type} (${applied.target_op_id.slice(0, 12)}).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.stash",
      async (target?: string | vscode.SourceControl) => {
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(target);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        const action = await vscode.window.showQuickPick(
          [
            { label: "Save (Push) Working Copy Changes", action: "push" as const },
            { label: "List Stashes", action: "list" as const },
            { label: "Pop Stash", action: "pop" as const },
            { label: "Apply Stash", action: "apply" as const },
            { label: "Drop Stash", action: "drop" as const },
          ],
          { placeHolder: "Select stash action" }
        );
        if (!action) {
          return;
        }
        try {
          if (action.action === "push") {
            const message = await vscode.window.showInputBox({
              prompt: "Optional stash message",
              placeHolder: "Work in progress...",
            });
            if (message === undefined) {
              return;
            }
            const pushed = await client.stashPush(
              message.trim() ? { message: message.trim() } : undefined
            );
            refreshAll();
            void vscode.window.showInformationMessage(
              `Stashed working copy${pushed.change_id ? ` (${pushed.change_id.slice(0, 8)})` : ""}${pushed.message ? `: ${pushed.message}` : ""}.`
            );
            return;
          }

          if (action.action === "list") {
            const chosen = await pickStash(client, "Active stashes (select to act)");
            if (!chosen) {
              return;
            }
            const followUp = await vscode.window.showQuickPick(
              [
                { label: `Pop ${chosen.selector}`, op: "pop" as const },
                { label: `Apply ${chosen.selector}`, op: "apply" as const },
                { label: `Drop ${chosen.selector}`, op: "drop" as const },
              ],
              { placeHolder: `Action for ${chosen.selector}` }
            );
            if (!followUp) {
              return;
            }
            if (followUp.op === "drop") {
              const preview = await client.stashDrop(chosen.selector, { dryRun: true });
              const confirm = await vscode.window.showWarningMessage(
                `Drop stash '${preview.label}'? This removes it from the stash stack without applying.`,
                { modal: true },
                "Drop Stash"
              );
              if (confirm !== "Drop Stash") {
                return;
              }
              await client.stashDrop(chosen.selector);
              refreshAll();
              void vscode.window.showInformationMessage(`Dropped ${preview.label}.`);
              return;
            }
            const res =
              followUp.op === "pop"
                ? await client.stashPop(chosen.selector)
                : await client.stashApply(chosen.selector);
            refreshAll();
            void vscode.window.showInformationMessage(
              `${followUp.op === "pop" ? "Popped" : "Applied"} ${res.label}${res.conflicts.length > 0 ? ` (${res.conflicts.length} conflict(s))` : ""}.`
            );
            return;
          }

          const chosen = await pickStash(
            client,
            action.action === "drop"
              ? "Select stash to drop"
              : action.action === "pop"
                ? "Select stash to pop"
                : "Select stash to apply"
          );
          if (!chosen) {
            return;
          }

          if (action.action === "drop") {
            const preview = await client.stashDrop(chosen.selector, { dryRun: true });
            const confirm = await vscode.window.showWarningMessage(
              `Drop stash '${preview.label}'? This removes it from the stash stack without applying.`,
              { modal: true },
              "Drop Stash"
            );
            if (confirm !== "Drop Stash") {
              return;
            }
            await client.stashDrop(chosen.selector);
            refreshAll();
            void vscode.window.showInformationMessage(`Dropped ${preview.label}.`);
            return;
          }

          const res =
            action.action === "pop"
              ? await client.stashPop(chosen.selector)
              : await client.stashApply(chosen.selector);
          refreshAll();
          void vscode.window.showInformationMessage(
            `${action.action === "pop" ? "Popped" : "Applied"} ${res.label}${res.conflicts.length > 0 ? ` (${res.conflicts.length} conflict(s))` : ""}.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.abandon",
      async (target?: string | vscode.SourceControl | LogTreeItem) => {
        const defaultRev =
          target instanceof LogTreeItem ? target.revision.revision : "@";
        const repoHint = target instanceof LogTreeItem ? undefined : target;
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(repoHint);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        const revision = await vscode.window.showInputBox({
          prompt: "Revision or change ID to abandon",
          value: defaultRev,
        });
        if (!revision?.trim()) {
          return;
        }
        try {
          const preview = await client.abandon([revision.trim()], {
            dryRun: true,
          });
          const confirm = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord abandon ${revision.trim()}':\nRevisions to abandon: ${preview.abandoned_count}\nDescendants to replay: ${preview.replayed_descendants}\nConflicts: ${preview.conflicts.length}`,
            { modal: true },
            "Abandon Revision"
          );
          if (confirm !== "Abandon Revision") {
            return;
          }
          const applied = await client.abandon([revision.trim()]);
          refreshAll();
          void vscode.window.showInformationMessage(
            `Abandoned ${applied.abandoned_count} revision(s) (replayed ${applied.replayed_descendants} descendant(s)).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.openConflictMerge",
      async (
        target?:
          | ConflictTreeItem
          | vscode.SourceControlResourceState
          | string,
        relPathArg?: string,
        repoRootArg?: string
      ) => {
        const resolved = resolveFileTarget(
          target,
          relPathArg,
          repoRootArg,
          workspaceManager,
          getActiveRoot
        );
        if (!resolved) {
          void vscode.window.showInformationMessage(
            "Select a conflicted file in the Ordinality Conflicts view to open a merge view."
          );
          return;
        }
        await openThreeWayMergeOrDiff(
          resolved.repoRoot,
          resolved.relPath,
          resolved.absPath
        );
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.resolveConflict",
      async (
        target?:
          | ConflictTreeItem
          | vscode.SourceControlResourceState
          | string,
        relPathArg?: string,
        repoRootArg?: string
      ) => {
        const resolved = resolveFileTarget(
          target,
          relPathArg,
          repoRootArg,
          workspaceManager,
          getActiveRoot
        );
        if (!resolved) {
          void vscode.window.showInformationMessage(
            "Select a conflicted file in the Ordinality Conflicts view to resolve it."
          );
          return;
        }
        const client = getClient(resolved.repoRoot);
        if (!client) {
          return;
        }
        const action = await vscode.window.showQuickPick(
          [
            { label: "Open 3-Way Merge View", mode: "merge" as const },
            { label: "Compare Conflict Sides (Diff)", mode: "diff" as const },
            { label: "Take Current (Ours)", mode: "take" as const, side: "current" },
            { label: "Take Other (Theirs)", mode: "take" as const, side: "before" },
            { label: "Take Base", mode: "take" as const, side: "after" },
            { label: "Mark Resolved (Use On-Disk Content)", mode: "mark" as const },
          ],
          { placeHolder: `Resolve conflict in ${resolved.relPath}` }
        );
        if (!action) {
          return;
        }
        try {
          if (action.mode === "merge") {
            await openThreeWayMergeOrDiff(
              resolved.repoRoot,
              resolved.relPath,
              resolved.absPath
            );
            return;
          }
          if (action.mode === "diff") {
            const currentUri = makeConflictSideUri(
              resolved.repoRoot,
              resolved.relPath,
              "current"
            );
            const otherUri = makeConflictSideUri(
              resolved.repoRoot,
              resolved.relPath,
              "before"
            );
            await vscode.commands.executeCommand(
              "vscode.diff",
              currentUri,
              otherUri,
              `${resolved.relPath} (Current ↔ Other)`
            );
            return;
          }
          if (action.mode === "take") {
            const preview = await client.resolveTake(
              [resolved.relPath],
              action.side,
              { dryRun: true }
            );
            const confirm = await vscode.window.showWarningMessage(
              `Resolve '${resolved.relPath}' by taking '${action.side}'?\n${formatWcSummary(preview.working_copy_summary)}`,
              { modal: true },
              "Resolve Conflict"
            );
            if (confirm !== "Resolve Conflict") {
              return;
            }
            await client.resolveTake([resolved.relPath], action.side);
            refreshAll();
            void vscode.window.showInformationMessage(
              `Resolved '${resolved.relPath}' (${action.label}).`
            );
            return;
          }
          await client.resolveMarkResolved([resolved.relPath]);
          refreshAll();
          void vscode.window.showInformationMessage(
            `Marked '${resolved.relPath}' as resolved.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.markConflictResolved",
      async (
        target?:
          | ConflictTreeItem
          | vscode.SourceControlResourceState
          | string,
        relPathArg?: string,
        repoRootArg?: string
      ) => {
        const resolved = resolveFileTarget(
          target,
          relPathArg,
          repoRootArg,
          workspaceManager,
          getActiveRoot
        );
        if (!resolved) {
          void vscode.window.showInformationMessage(
            "Select a conflicted file in the Ordinality Conflicts view to mark it resolved."
          );
          return;
        }
        const client = getClient(resolved.repoRoot);
        if (!client) {
          return;
        }
        try {
          await client.resolveMarkResolved([resolved.relPath]);
          refreshAll();
          void vscode.window.showInformationMessage(
            `Marked '${resolved.relPath}' as resolved.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.openRevisionFileDiff",
      async (
        repoRootArg?: string,
        fromRevArg?: string,
        toRevArg?: string,
        relPathArg?: string,
        changeKindArg?: string,
        oldPathArg?: string
      ) => {
        if (!toRevArg || !relPathArg) {
          void vscode.window.showInformationMessage(
            "Select a file under a revision in the Ordinality Revision Log to inspect its diff."
          );
          return;
        }
        const repoParam = repoRootArg
          ? `&repo=${encodeURIComponent(repoRootArg)}`
          : "";
        const isAdded = changeKindArg === "added" || !fromRevArg;
        const isDeleted = changeKindArg === "deleted";
        const leftPath = oldPathArg ?? relPathArg;

        const leftUri = isAdded
          ? vscode.Uri.from({
              scheme: REV_SCHEME,
              path: `/${leftPath}`,
              query: `empty=1${repoParam}`,
            })
          : vscode.Uri.from({
              scheme: REV_SCHEME,
              path: `/${leftPath}`,
              query: `rev=${encodeURIComponent(fromRevArg)}${repoParam}`,
            });

        const rightUri = isDeleted
          ? vscode.Uri.from({
              scheme: REV_SCHEME,
              path: `/${relPathArg}`,
              query: `empty=1${repoParam}`,
            })
          : vscode.Uri.from({
              scheme: REV_SCHEME,
              path: `/${relPathArg}`,
              query: `rev=${encodeURIComponent(toRevArg)}${repoParam}`,
            });

        const fromLabel = isAdded ? "(empty)" : fromRevArg.slice(0, 8);
        const toLabel = isDeleted ? "(deleted)" : toRevArg.slice(0, 8);
        await vscode.commands.executeCommand(
          "vscode.diff",
          leftUri,
          rightUri,
          `${relPathArg} (${fromLabel} ↔ ${toLabel})`
        );
      }
    ),

    vscode.commands.registerCommand("ordinality.toggleInlineBlame", () => {
      const enabled = inlineBlame.toggle();
      void vscode.window.showInformationMessage(
        `Ordinality inline blame ${enabled ? "enabled" : "disabled"}.`
      );
    }),
  ];
}

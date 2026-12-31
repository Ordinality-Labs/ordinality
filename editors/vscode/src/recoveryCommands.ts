import * as path from "node:path";
import * as vscode from "vscode";
import { showMutationToast } from "./dialogFormatting";
import type { RepoClientResolver } from "./extension";
import { OrdClient } from "./ordClient";
import { pickOperation } from "./pickers";
import {
  ConflictTreeItem,
  OpLogTreeItem,
  StatusChangeTreeItem,
} from "./providers";
import {
  BranchDelta,
  DryRunWcChange,
  DryRunWcSummary,
  ResolveConflict,
} from "./types";
import {
  extractMultiSides,
  isMultiSidedConflict,
  makeConflictSideUri,
  openThreeWayMergeOrDiff,
  pickAndDiffConflictSides,
} from "./scmCommands";
import { WorkspaceManager } from "./workspaceManager";

export type ResolveConflictSide =
  | "current"
  | "before"
  | "after"
  | "ours"
  | "theirs"
  | "base"
  | `side-${number}`
  | `base-${number}`;

export type ResolveConflictAction =
  | ResolveConflictSide
  | "merge"
  | "diff"
  | "mark-resolved"
  | {
      mode: "merge" | "diff" | "take" | "mark-resolved";
      side?: ResolveConflictSide;
    };

interface NormalizedResolveChoice {
  mode: "merge" | "diff" | "take" | "mark-resolved";
  side?: ResolveConflictSide;
}

const VALID_RESOLVE_SIDES: ReadonlySet<string> = new Set([
  "current",
  "before",
  "after",
  "ours",
  "theirs",
  "base",
]);

const MULTI_SIDE_RE = /^(?:side|base)-[1-9]\d*$/;

function isValidResolveSide(side: string): side is ResolveConflictSide {
  return VALID_RESOLVE_SIDES.has(side) || MULTI_SIDE_RE.test(side);
}

function normalizePreselectedResolveAction(
  action: ResolveConflictAction | undefined
): NormalizedResolveChoice | undefined {
  if (!action) {
    return undefined;
  }
  if (typeof action === "string") {
    if (action === "merge" || action === "diff" || action === "mark-resolved") {
      return { mode: action };
    }
    if (isValidResolveSide(action)) {
      return { mode: "take", side: action };
    }
    return undefined;
  }
  if (typeof action === "object") {
    if (
      action.mode === "merge" ||
      action.mode === "diff" ||
      action.mode === "mark-resolved"
    ) {
      return { mode: action.mode };
    }
    if (
      action.mode === "take" &&
      typeof action.side === "string" &&
      isValidResolveSide(action.side)
    ) {
      return { mode: "take", side: action.side };
    }
  }
  return undefined;
}

function normalizeHunkIndex(hunkIndex: unknown): number | undefined {
  if (
    typeof hunkIndex === "number" &&
    Number.isInteger(hunkIndex) &&
    hunkIndex >= 1
  ) {
    return hunkIndex;
  }
  return undefined;
}

function formatWcChangesPreview(
  changes?: DryRunWcChange[],
  summary?: DryRunWcSummary
): string[] {
  const lines: string[] = [];
  if (summary) {
    if (summary.total === 0) {
      lines.push("Working copy: no file changes.");
    } else {
      lines.push(
        `Working copy: ${summary.total} file(s) (${summary.revert} revert, ${summary.remove} remove, ${summary.restore} restore)`
      );
    }
  }
  if (changes && changes.length > 0) {
    const shown = changes.slice(0, 12);
    for (const c of shown) {
      lines.push(`  [${c.action}] ${c.path}`);
    }
    if (changes.length > shown.length) {
      lines.push(`  ... and ${changes.length - shown.length} more file(s)`);
    }
  }
  return lines;
}

function formatBranchDeltasPreview(branches: BranchDelta[]): string[] {
  if (branches.length === 0) {
    return ["Branches: no changes."];
  }
  const lines = [`Branches (${branches.length}):`];
  const shown = branches.slice(0, 10);
  for (const b of shown) {
    lines.push(`  [${b.status}] ${b.name}`);
  }
  if (branches.length > shown.length) {
    lines.push(`  ... and ${branches.length - shown.length} more branch(es)`);
  }
  return lines;
}

function toPosixRepoRelative(
  repoRoot: string,
  fsPath: string
): string | undefined {
  const relNative = path.relative(repoRoot, fsPath);
  if (
    !relNative ||
    relNative === "." ||
    relNative.startsWith("..") ||
    path.isAbsolute(relNative)
  ) {
    return undefined;
  }
  return relNative.split(path.sep).join("/");
}

async function resolveFileTarget(
  workspaceManager: WorkspaceManager,
  getActiveRoot: () => string | undefined,
  target?:
    | StatusChangeTreeItem
    | ConflictTreeItem
    | vscode.SourceControlResourceState
    | vscode.Uri
    | string,
  relPathArg?: string,
  repoRootArg?: string
): Promise<{ repoRoot?: string; relPath?: string }> {
  let repoRoot = repoRootArg;
  let relPath = relPathArg;

  if (target instanceof StatusChangeTreeItem || target instanceof ConflictTreeItem) {
    return { repoRoot: target.repoRoot, relPath: target.path };
  }
  if (
    target &&
    typeof target === "object" &&
    "resourceUri" in target &&
    target.resourceUri?.fsPath
  ) {
    repoRoot =
      repoRoot ??
      workspaceManager.getRepoRootForUri(target.resourceUri) ??
      getActiveRoot();
    if (repoRoot) {
      relPath =
        relPath ?? toPosixRepoRelative(repoRoot, target.resourceUri.fsPath);
    }
    return { repoRoot, relPath };
  }
  if (
    target &&
    typeof target === "object" &&
    "fsPath" in target &&
    typeof target.fsPath === "string"
  ) {
    repoRoot =
      repoRoot ?? workspaceManager.getRepoRootForUri(target) ?? getActiveRoot();
    if (repoRoot) {
      relPath = relPath ?? toPosixRepoRelative(repoRoot, target.fsPath);
    }
    return { repoRoot, relPath };
  }
  if (typeof target === "string" && target.trim().length > 0) {
    if (path.isAbsolute(target)) {
      repoRoot =
        repoRoot ??
        workspaceManager.getRepoRootForUri(vscode.Uri.file(target)) ??
        getActiveRoot();
      if (repoRoot) {
        relPath = relPath ?? toPosixRepoRelative(repoRoot, target);
      }
    } else {
      repoRoot = repoRoot ?? (await workspaceManager.resolveTargetRepoRoot());
      relPath = relPath ?? target.trim();
    }
  }
  return { repoRoot, relPath };
}

function getActiveEditorFileInRepo(
  workspaceManager: WorkspaceManager
): { repoRoot: string; relPath: string } | undefined {
  const editor = vscode.window.activeTextEditor;
  const uri = editor?.document?.uri;
  if (!uri || (uri.scheme && uri.scheme !== "file") || !uri.fsPath) {
    return undefined;
  }
  const repoRoot = workspaceManager.getRepoRootForUri(uri);
  if (!repoRoot) {
    return undefined;
  }
  const relPath = toPosixRepoRelative(repoRoot, uri.fsPath);
  if (!relPath) {
    return undefined;
  }
  return { repoRoot, relPath };
}

export interface RecoveryCommandDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  getActiveRoot: () => string | undefined;
  resolveRepoClient: RepoClientResolver;
  refreshAll: (repoRoot?: string) => void;
  showError: (err: unknown) => void;
}

export function registerRecoveryCommands(
  deps: RecoveryCommandDeps
): vscode.Disposable[] {
  const { workspaceManager, getActiveRoot, resolveRepoClient, refreshAll, showError } =
    deps;

  return [
    vscode.commands.registerCommand(
      "ordinality.undo",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        try {
          const preview = await client.undo({ dryRun: true });
          const targetLabel = preview.target_op_id
            ? `${preview.target_op_id.slice(0, 12)} (${preview.target_op_type})`
            : `unsaved working-copy changes (${preview.target_op_type})`;
          const details = [
            `Target operation: ${targetLabel}`,
            ...formatWcChangesPreview(
              preview.working_copy_changes,
              preview.working_copy_summary
            ),
          ];
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord undo':\n${details.join("\n")}`,
            { modal: true },
            "Execute Undo"
          );
          if (choice !== "Execute Undo") {
            return;
          }
          const applied = await client.undo();
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            `Undid ${applied.target_op_type} (${applied.target_op_id?.slice(0, 12) ?? "-"}, op ${applied.op_id?.slice(0, 12) ?? "-"}).`,
            { repoRoot, primaryAction: "redo", showError }
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.redo",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        try {
          const preview = await client.redo({ dryRun: true });
          const details = [
            `Target operation: ${preview.target_op_id.slice(0, 12)} (${preview.target_op_type})`,
            ...formatWcChangesPreview(
              preview.working_copy_changes,
              preview.working_copy_summary
            ),
          ];
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord redo':\n${details.join("\n")}`,
            { modal: true },
            "Execute Redo"
          );
          if (choice !== "Execute Redo") {
            return;
          }
          const applied = await client.redo();
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            `Redid ${applied.target_op_type} (${applied.target_op_id.slice(0, 12)}, op ${applied.op_id?.slice(0, 12) ?? "-"}).`,
            { repoRoot, primaryAction: "undo", showError }
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.discardFile",
      async (
        target?:
          | StatusChangeTreeItem
          | vscode.SourceControlResourceState
          | vscode.Uri
          | string,
        relPathArg?: string,
        repoRootArg?: string
      ) => {
        if (!vscode.workspace.isTrusted) {
          await resolveRepoClient();
          return;
        }
        let repoRoot: string | undefined;
        let relPath: string | undefined;
        let client: OrdClient | undefined;

        if (
          typeof target === "string" &&
          target.trim().length > 0 &&
          !path.isAbsolute(target) &&
          !repoRootArg
        ) {
          const resolved = await resolveRepoClient();
          if (!resolved) {
            return;
          }
          repoRoot = resolved.repoRoot;
          client = resolved.client;
          relPath = relPathArg ?? target.trim();
        } else {
          const fileTarget = await resolveFileTarget(
            workspaceManager,
            getActiveRoot,
            target,
            relPathArg,
            repoRootArg
          );
          repoRoot = fileTarget.repoRoot;
          relPath = fileTarget.relPath;
        }

        if (!repoRoot || !relPath) {
          const activeEditorFile = getActiveEditorFileInRepo(workspaceManager);
          const resolved = await resolveRepoClient(
            repoRoot ?? activeEditorFile?.repoRoot
          );
          if (!resolved) {
            return;
          }
          repoRoot = resolved.repoRoot;
          client = resolved.client;
          try {
            const status = await client.status();
            if (status.changes.length === 0) {
              void vscode.window.showInformationMessage(
                "No working-copy changes to discard."
              );
              return;
            }
            if (
              activeEditorFile &&
              activeEditorFile.repoRoot === repoRoot &&
              status.changes.some((c) => c.path === activeEditorFile.relPath)
            ) {
              relPath = activeEditorFile.relPath;
            } else {
              const pickedFile = await vscode.window.showQuickPick(
                status.changes.map((c) => ({
                  label: c.path,
                  description: c.kind,
                  relPath: c.path,
                })),
                { placeHolder: "Select a changed file to discard changes" }
              );
              if (!pickedFile) {
                return;
              }
              relPath = pickedFile.relPath;
            }
          } catch (err) {
            showError(err);
            return;
          }
        }
        if (!client) {
          const resolved = await resolveRepoClient(repoRoot);
          if (!resolved) {
            return;
          }
          repoRoot = resolved.repoRoot;
          client = resolved.client;
        }
        try {
          const preview = await client.restore([relPath], { dryRun: true });
          const details = [
            `Restore '${relPath}' from ${preview.from}`,
            ...formatWcChangesPreview(
              preview.working_copy_changes,
              preview.working_copy_summary
            ),
          ];
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord restore -- ${relPath}':\n${details.join("\n")}`,
            { modal: true },
            "Discard Changes"
          );
          if (choice !== "Discard Changes") {
            return;
          }
          const applied = await client.restore([relPath]);
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            `Discarded changes to '${relPath}' from ${applied.from} (op ${applied.op_id?.slice(0, 12) ?? "-"}).`,
            { repoRoot, showError }
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.restoreOperation",
      async (target?: OpLogTreeItem | string | vscode.SourceControl) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const opId =
          target instanceof OpLogTreeItem
            ? target.entry.op_id
            : await pickOperation(client);
        if (!opId) {
          return;
        }
        try {
          const preview = await client.opRestore(opId, { dryRun: true });
          const details = [
            `Target operation: ${preview.target_op_id.slice(0, 12)} (${preview.target_op_type})`,
            ...formatWcChangesPreview(
              preview.working_copy_changes,
              preview.working_copy_summary
            ),
            ...formatBranchDeltasPreview(preview.branches),
          ];
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord op restore ${opId.slice(0, 12)}':\n${details.join("\n")}`,
            { modal: true },
            "Restore Operation"
          );
          if (choice !== "Restore Operation") {
            return;
          }
          const applied = await client.opRestore(opId);
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            `Restored operation ${applied.target_op_id.slice(0, 12)} (${applied.target_op_type}) as ${applied.op_id?.slice(0, 12) ?? "-"}.`,
            { repoRoot, showError }
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.resolveConflict",
      async (
        target?:
          | ConflictTreeItem
          | vscode.SourceControlResourceState
          | vscode.Uri
          | string,
        relPathArg?: string,
        repoRootArg?: string,
        preselectedAction?: ResolveConflictAction,
        hunkIndexArg?: number,
        availableSidesArg?: readonly string[]
      ) => {
        if (!vscode.workspace.isTrusted) {
          await resolveRepoClient();
          return;
        }
        const validHunk = normalizeHunkIndex(hunkIndexArg);
        let repoRoot: string | undefined;
        let relPath: string | undefined;
        let client: OrdClient | undefined;
        let conflictEntry: ResolveConflict | undefined =
          target instanceof ConflictTreeItem ? target.conflict : undefined;

        if (
          typeof target === "string" &&
          target.trim().length > 0 &&
          !path.isAbsolute(target) &&
          !repoRootArg
        ) {
          const resolved = await resolveRepoClient();
          if (!resolved) {
            return;
          }
          repoRoot = resolved.repoRoot;
          client = resolved.client;
          relPath = relPathArg ?? target.trim();
        } else {
          const fileTarget = await resolveFileTarget(
            workspaceManager,
            getActiveRoot,
            target,
            relPathArg,
            repoRootArg
          );
          repoRoot = fileTarget.repoRoot;
          relPath = fileTarget.relPath;
        }

        if (!repoRoot || !relPath) {
          const activeEditorFile = getActiveEditorFileInRepo(workspaceManager);
          const resolved = await resolveRepoClient(
            repoRoot ?? activeEditorFile?.repoRoot
          );
          if (!resolved) {
            return;
          }
          repoRoot = resolved.repoRoot;
          client = resolved.client;
          try {
            const conflictList = await client.conflicts();
            if (conflictList.conflicts.length === 0) {
              void vscode.window.showInformationMessage(
                "No conflicted files in this repository."
              );
              return;
            }
            if (
              activeEditorFile &&
              activeEditorFile.repoRoot === repoRoot &&
              conflictList.conflicts.some(
                (c) => c.path === activeEditorFile.relPath
              )
            ) {
              relPath = activeEditorFile.relPath;
              conflictEntry = conflictList.conflicts.find(
                (c) => c.path === activeEditorFile.relPath
              );
            } else {
              const pickedFile = await vscode.window.showQuickPick(
                conflictList.conflicts.map((c) => ({
                  label: c.path,
                  description:
                    c.modified || c.modified_on_disk
                      ? `${c.kind} (modified)`
                      : c.kind,
                  relPath: c.path,
                  conflict: c,
                })),
                { placeHolder: "Select a conflicted file to resolve" }
              );
              if (!pickedFile) {
                return;
              }
              relPath = pickedFile.relPath;
              conflictEntry = pickedFile.conflict;
            }
          } catch (err) {
            showError(err);
            return;
          }
        }
        if (!client) {
          const resolved = await resolveRepoClient(repoRoot);
          if (!resolved) {
            return;
          }
          repoRoot = resolved.repoRoot;
          client = resolved.client;
        }

        const preselected = normalizePreselectedResolveAction(preselectedAction);
        const needsMetadata =
          !preselected || preselected.mode === "diff" || preselected.mode === "merge";
        if (
          needsMetadata &&
          !conflictEntry &&
          !isMultiSidedConflict(undefined, availableSidesArg)
        ) {
          try {
            const conflictList = await client.conflicts();
            conflictEntry = conflictList.conflicts.find((c) => c.path === relPath);
          } catch {
            // Best-effort metadata inspection; fall back to standard 2-sided options.
          }
        }

        const isMultiSided = isMultiSidedConflict(conflictEntry, availableSidesArg);
        const multiSides = isMultiSided
          ? extractMultiSides(conflictEntry, availableSidesArg, validHunk)
          : [];

        const scopeLabel =
          validHunk !== undefined ? `hunk ${validHunk}` : "whole file";
        const hunkFlagHint =
          validHunk !== undefined ? ` --hunk ${validHunk}` : "";

        const quickPickItems: Array<{
          label: string;
          description: string;
          detail?: string;
          mode: "merge" | "diff" | "take" | "mark-resolved";
          side?: ResolveConflictSide;
        }> = isMultiSided
          ? [
              {
                label: "Compare Conflict Sides (Diff)",
                description: "Pick two sides to compare in a diff view",
                mode: "diff",
                side: undefined,
              },
              ...multiSides.map((opt) => ({
                label: `Take ${opt.side}${opt.kind ? ` (${opt.kind})` : ""} — ${scopeLabel}`,
                description: `ord resolve --take ${opt.side}${hunkFlagHint}`,
                detail: opt.detail,
                mode: "take" as const,
                side: opt.side as ResolveConflictSide,
              })),
              {
                label: "Mark resolved (use file on disk)",
                description: "ord resolve --mark-resolved",
                mode: "mark-resolved",
                side: undefined,
              },
            ]
          : [
              {
                label: "Open 3-Way Merge View",
                description: "Open conflict sides in VS Code merge editor",
                mode: "merge",
                side: undefined,
              },
              {
                label: "Compare Conflict Sides (Diff)",
                description: "Diff current (ours) against before (theirs)",
                mode: "diff",
                side: undefined,
              },
              {
                label: `Take current (ours) — ${scopeLabel}`,
                description: `ord resolve --take current${hunkFlagHint}`,
                mode: "take",
                side: "current",
              },
              {
                label: `Take before (theirs) — ${scopeLabel}`,
                description: `ord resolve --take before${hunkFlagHint}`,
                mode: "take",
                side: "before",
              },
              {
                label: `Take after (base) — ${scopeLabel}`,
                description: `ord resolve --take after${hunkFlagHint}`,
                mode: "take",
                side: "after",
              },
              {
                label: "Mark resolved (use file on disk)",
                description: "ord resolve --mark-resolved",
                mode: "mark-resolved",
                side: undefined,
              },
            ];

        const picked: NormalizedResolveChoice | undefined =
          preselected ??
          (await vscode.window.showQuickPick(quickPickItems, {
            placeHolder:
              validHunk !== undefined
                ? `Resolve hunk ${validHunk} in ${relPath}`
                : `Resolve whole-file conflict in ${relPath}`,
          }));
        if (!picked) {
          return;
        }

        try {
          if (picked.mode === "merge") {
            await openThreeWayMergeOrDiff(
              repoRoot,
              relPath,
              path.join(repoRoot, relPath),
              {
                client,
                conflict: conflictEntry,
                availableSides: availableSidesArg,
              }
            );
            return;
          }
          if (picked.mode === "diff") {
            if (isMultiSided) {
              await pickAndDiffConflictSides(repoRoot, relPath, multiSides);
              return;
            }
            const currentUri = makeConflictSideUri(repoRoot, relPath, "current");
            const otherUri = makeConflictSideUri(repoRoot, relPath, "before");
            await vscode.commands.executeCommand(
              "vscode.diff",
              currentUri,
              otherUri,
              `${relPath} (Current ↔ Other)`
            );
            return;
          }
          const preview =
            picked.mode === "take" && picked.side
              ? await client.resolveTake(picked.side, [relPath], {
                  dryRun: true,
                  hunk: validHunk,
                })
              : await client.resolveMarkResolved([relPath], { dryRun: true });

          const actionSummary = preview.resolved
            .map((r) => `  ${r.path}: ${r.action}`)
            .join("\n");
          const details: string[] = [];
          if (actionSummary) {
            details.push(actionSummary);
          }
          if (
            validHunk !== undefined &&
            typeof preview.remaining_hunks === "number"
          ) {
            details.push(
              `Remaining hunks after this edit: ${preview.remaining_hunks}`
            );
          }
          if (typeof preview.replayed_descendants === "number") {
            details.push(
              `Descendant revisions to replay: ${preview.replayed_descendants}`
            );
          }
          if (preview.replay_conflicts && preview.replay_conflicts.length > 0) {
            details.push(
              `Replay conflicts: ${preview.replay_conflicts.length} revision(s)`
            );
          }
          details.push(
            ...formatWcChangesPreview(
              preview.working_copy_changes,
              preview.working_copy_summary
            )
          );

          const cmdLabel =
            picked.mode === "take"
              ? validHunk !== undefined
                ? `ord resolve --take ${picked.side} --hunk ${validHunk} -- ${relPath}`
                : `ord resolve --take ${picked.side} -- ${relPath}`
              : `ord resolve --mark-resolved -- ${relPath}`;
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for '${cmdLabel}':\n${details.join("\n")}`,
            { modal: true },
            "Apply Resolution"
          );
          if (choice !== "Apply Resolution") {
            return;
          }

          const applied =
            picked.mode === "take" && picked.side
              ? await client.resolveTake(picked.side, [relPath], {
                  hunk: validHunk,
                })
              : await client.resolveMarkResolved([relPath]);
          refreshAll(repoRoot);
          if (picked.mode === "take" && validHunk !== undefined) {
            const remaining = applied.remaining_hunks;
            if (applied.ready_to_mark_resolved || remaining === 0) {
              const markChoice = await vscode.window.showInformationMessage(
                `Resolved hunk ${validHunk} in '${relPath}' (0 conflict hunks remaining). Mark file resolved?`,
                "Mark Resolved"
              );
              if (markChoice === "Mark Resolved") {
                const marked = await client.resolveMarkResolved([relPath]);
                refreshAll(repoRoot);
                showMutationToast(
                  vscode,
                  `Marked '${relPath}' resolved (op ${marked.op_id?.slice(0, 12) ?? "-"}).`,
                  {
                    repoRoot,
                    hasConflicts: (marked.replay_conflicts?.length ?? 0) > 0,
                    showError,
                  }
                );
              }
            } else {
              void vscode.window.showInformationMessage(
                `Resolved hunk ${validHunk} in '${relPath}' (${remaining ?? "more"} hunk(s) remaining; conflict remains open).`
              );
            }
          } else {
            showMutationToast(
              vscode,
              `Resolved '${relPath}' (${applied.mode}, op ${applied.op_id?.slice(0, 12) ?? "-"}).`,
              {
                repoRoot,
                hasConflicts: (applied.replay_conflicts?.length ?? 0) > 0,
                showError,
              }
            );
          }
        } catch (err) {
          showError(err);
        }
      }
    ),
  ];
}

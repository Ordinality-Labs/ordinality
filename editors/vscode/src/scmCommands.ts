import * as path from "node:path";
import * as vscode from "vscode";
import { showMutationToast } from "./dialogFormatting";
import type { RepoClientResolver } from "./extension";
import { InlineBlameController } from "./inlineBlame";
import { OrdClient, OrdClientError } from "./ordClient";
import { pickRevision } from "./pickers";
import {
  CONFLICT_SCHEME,
  ConflictTreeItem,
  LogTreeItem,
  REV_SCHEME,
  StatusChangeTreeItem,
} from "./providers";
import { ResolveConflict, StashEntry } from "./types";
import { WorkspaceManager } from "./workspaceManager";

export interface ScmCommandsDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  getActiveRoot: () => string | undefined;
  resolveRepoClient: RepoClientResolver;
  refreshAll: (repoRoot?: string) => void;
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

export function makeConflictSideUri(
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

const MULTI_SIDE_KEY_RE = /^(side|base)-([1-9]\d*)$/;

export interface MultiSidedOption {
  side: `side-${number}` | `base-${number}`;
  label?: string;
  detail?: string;
  kind?: string;
}

export interface OpenConflictMergeOptions {
  client?: OrdClient;
  conflict?: ResolveConflict;
  availableSides?: readonly string[];
}

function isMultiSideKey(
  value: string
): value is `side-${number}` | `base-${number}` {
  return MULTI_SIDE_KEY_RE.test(value);
}

function compareMultiSideKeys(a: string, b: string): number {
  const ma = MULTI_SIDE_KEY_RE.exec(a);
  const mb = MULTI_SIDE_KEY_RE.exec(b);
  if (!ma || !mb) {
    return a.localeCompare(b);
  }
  const groupA = ma[1] === "side" ? 0 : 1;
  const groupB = mb[1] === "side" ? 0 : 1;
  if (groupA !== groupB) {
    return groupA - groupB;
  }
  return Number.parseInt(ma[2], 10) - Number.parseInt(mb[2], 10);
}

export function isMultiSidedConflict(
  conflict?: ResolveConflict,
  availableSides?: readonly string[]
): boolean {
  if (availableSides?.some((s) => isMultiSideKey(s))) {
    return true;
  }
  if (!conflict) {
    return false;
  }
  if (conflict.multi_sided) {
    return true;
  }
  if (conflict.sides) {
    let addCount = 0;
    for (const side of conflict.sides) {
      if (isMultiSideKey(side.role)) {
        return true;
      }
      if (side.role === "add") {
        addCount += 1;
      }
    }
    if (addCount > 2) {
      return true;
    }
  }
  if (conflict.hunks?.some((h) => h.available_sides.some((s) => isMultiSideKey(s)))) {
    return true;
  }
  return false;
}

export function extractMultiSides(
  conflict?: ResolveConflict,
  availableSides?: readonly string[],
  hunkIndex?: number
): MultiSidedOption[] {
  const metaBySide = new Map<
    `side-${number}` | `base-${number}`,
    { label?: string; detail?: string; kind?: string }
  >();

  if (conflict?.sides) {
    let addIdx = 0;
    let baseIdx = 0;
    for (const s of conflict.sides) {
      let key: `side-${number}` | `base-${number}` | undefined;
      if (isMultiSideKey(s.role)) {
        key = s.role;
      } else if (s.role === "add") {
        addIdx += 1;
        key = `side-${addIdx}`;
      } else if (s.role === "base") {
        baseIdx += 1;
        key = `base-${baseIdx}`;
      }
      if (key) {
        metaBySide.set(key, {
          label: s.label || undefined,
          detail: s.detail ?? undefined,
          kind: s.kind || undefined,
        });
      }
    }
  }

  const keys = new Set<`side-${number}` | `base-${number}`>();
  if (availableSides) {
    for (const s of availableSides) {
      if (isMultiSideKey(s)) {
        keys.add(s);
      }
    }
  }

  if (keys.size === 0 && hunkIndex !== undefined && conflict?.hunks) {
    const hunk = conflict.hunks.find((h) => h.index === hunkIndex);
    if (hunk) {
      for (const s of hunk.available_sides) {
        if (isMultiSideKey(s)) {
          keys.add(s);
        }
      }
    }
  }

  if (keys.size === 0 && metaBySide.size > 0 && isMultiSidedConflict(conflict, availableSides)) {
    for (const key of metaBySide.keys()) {
      keys.add(key);
    }
  }

  if (keys.size === 0 && conflict?.hunks) {
    for (const hunk of conflict.hunks) {
      for (const s of hunk.available_sides) {
        if (isMultiSideKey(s)) {
          keys.add(s);
        }
      }
    }
  }

  return Array.from(keys)
    .sort(compareMultiSideKeys)
    .map((side) => {
      const meta = metaBySide.get(side);
      return {
        side,
        label: meta?.label,
        detail: meta?.detail,
        kind: meta?.kind,
      };
    });
}

export async function pickAndDiffConflictSides(
  repoRoot: string,
  relPath: string,
  sides: readonly MultiSidedOption[]
): Promise<void> {
  if (sides.length < 2) {
    void vscode.window.showInformationMessage(
      `Cannot compare sides for '${relPath}': fewer than two conflict sides are available.`
    );
    return;
  }

  const formatPickItem = (opt: MultiSidedOption) => {
    const descParts: string[] = [];
    if (opt.label && opt.label.replace(/\s+/g, "-").toLowerCase() !== opt.side) {
      descParts.push(opt.label);
    }
    if (opt.kind) {
      descParts.push(opt.kind);
    }
    return {
      label: opt.side,
      description: descParts.length > 0 ? descParts.join(" · ") : undefined,
      detail: opt.detail,
      side: opt.side,
    };
  };

  const left = await vscode.window.showQuickPick(sides.map(formatPickItem), {
    placeHolder: `Select left side to compare in ${relPath}`,
  });
  if (!left) {
    return;
  }

  const remaining = sides.filter((opt) => opt.side !== left.side);
  const right = await vscode.window.showQuickPick(remaining.map(formatPickItem), {
    placeHolder: `Select right side to compare against ${left.side} in ${relPath}`,
  });
  if (!right) {
    return;
  }

  const leftUri = makeConflictSideUri(repoRoot, relPath, left.side);
  const rightUri = makeConflictSideUri(repoRoot, relPath, right.side);
  await vscode.commands.executeCommand(
    "vscode.diff",
    leftUri,
    rightUri,
    `${relPath} (${left.side} ↔ ${right.side})`
  );
}

export async function openThreeWayMergeOrDiff(
  repoRoot: string,
  relPath: string,
  absPath: string,
  options?: OpenConflictMergeOptions
): Promise<void> {
  let conflict = options?.conflict;
  const availableSides = options?.availableSides;
  if (!isMultiSidedConflict(conflict, availableSides) && !conflict && options?.client) {
    try {
      const list = await options.client.conflicts();
      conflict = list.conflicts.find((c) => c.path === relPath);
    } catch {
      // Best-effort lookup; fall through to standard 2-sided flow if unavailable.
    }
  }

  if (isMultiSidedConflict(conflict, availableSides)) {
    const multiSides = extractMultiSides(conflict, availableSides);
    await pickAndDiffConflictSides(repoRoot, relPath, multiSides);
    return;
  }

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
    getActiveRoot,
    resolveRepoClient,
    refreshAll,
    inlineBlame,
  } = deps;

  return [
    vscode.commands.registerCommand(
      "ordinality.stash",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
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
            refreshAll(repoRoot);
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
              refreshAll(repoRoot);
              void vscode.window.showInformationMessage(`Dropped ${preview.label}.`);
              return;
            }
            const res =
              followUp.op === "pop"
                ? await client.stashPop(chosen.selector)
                : await client.stashApply(chosen.selector);
            refreshAll(repoRoot);
            showMutationToast(
              vscode,
              `${followUp.op === "pop" ? "Popped" : "Applied"} ${res.label}${res.conflicts.length > 0 ? ` (${res.conflicts.length} conflict(s))` : ""}.`,
              { repoRoot, hasConflicts: res.conflicts.length > 0, showError }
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
            refreshAll(repoRoot);
            void vscode.window.showInformationMessage(`Dropped ${preview.label}.`);
            return;
          }

          const res =
            action.action === "pop"
              ? await client.stashPop(chosen.selector)
              : await client.stashApply(chosen.selector);
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            `${action.action === "pop" ? "Popped" : "Applied"} ${res.label}${res.conflicts.length > 0 ? ` (${res.conflicts.length} conflict(s))` : ""}.`,
            { repoRoot, hasConflicts: res.conflicts.length > 0, showError }
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.abandon",
      async (target?: string | vscode.SourceControl | LogTreeItem) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const revision =
          target instanceof LogTreeItem
            ? target.revision.revision
            : await pickRevision(client, {
                placeHolder: "Select revision or change ID to abandon",
                inputPrompt: "Revision or change ID to abandon",
                defaultValue: "@",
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
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            `Abandoned ${applied.abandoned_count} revision(s) (replayed ${applied.replayed_descendants} descendant(s)).`,
            { repoRoot, hasConflicts: applied.conflicts.length > 0, showError }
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
          resolved.absPath,
          {
            client: deps.getClient(resolved.repoRoot),
            conflict: target instanceof ConflictTreeItem ? target.conflict : undefined,
          }
        );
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
        if (!vscode.workspace.isTrusted) {
          await resolveRepoClient();
          return;
        }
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
        const repoClient = await resolveRepoClient(resolved.repoRoot);
        if (!repoClient) {
          return;
        }
        const { client } = repoClient;
        try {
          const applied = await client.resolveMarkResolved([resolved.relPath]);
          refreshAll(resolved.repoRoot);
          showMutationToast(
            vscode,
            `Marked '${resolved.relPath}' as resolved.`,
            {
              repoRoot: resolved.repoRoot,
              hasConflicts: (applied.replay_conflicts?.length ?? 0) > 0,
              showError,
            }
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

    vscode.commands.registerCommand("ordinality.toggleInlineBlame", async () => {
      const nextEnabled = !inlineBlame.isEnabled();
      const cfg = vscode.workspace.getConfiguration?.("ordinality");
      const hasWorkspace = (vscode.workspace.workspaceFolders?.length ?? 0) > 0;
      const target = hasWorkspace
        ? vscode.ConfigurationTarget?.Workspace
        : vscode.ConfigurationTarget?.Global;

      let persisted = false;
      if (typeof cfg?.update === "function") {
        try {
          await cfg.update("inlineBlame.enabled", nextEnabled, target);
          persisted = true;
        } catch {
          persisted = false;
        }
      }

      if (!persisted || inlineBlame.isEnabled() !== nextEnabled) {
        inlineBlame.setEnabled(nextEnabled);
      }

      void vscode.window.showInformationMessage(
        `Ordinality inline blame ${inlineBlame.isEnabled() ? "enabled" : "disabled"}.`
      );
    }),
  ];
}

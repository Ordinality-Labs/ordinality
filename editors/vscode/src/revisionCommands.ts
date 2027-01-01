import * as vscode from "vscode";
import { notifyCommandPreconditionFailure } from "./commandPreconditions";
import { showError } from "./errors";
import type { OrdClient } from "./ordClient";
import type { EvologTreeItem, EvologTreeProvider, LogTreeItem } from "./providers";

export function createInspectRevisionHandler(
  evologProvider: Pick<EvologTreeProvider, "setTarget">,
  getDefaultRepoRoot?: () => string | undefined
): (item?: LogTreeItem | string) => void {
  return (item) => {
    const revision =
      typeof item === "string" ? item.trim() : item?.revision?.revision?.trim();
    if (!revision) {
      void vscode.window.showInformationMessage(
        "Select a revision in the Ordinality Revision Log to inspect its evolution log."
      );
      return;
    }
    const repoRoot =
      typeof item === "string"
        ? getDefaultRepoRoot?.()
        : item?.repoRoot ?? getDefaultRepoRoot?.();
    evologProvider.setTarget(revision, repoRoot);
    void vscode.commands.executeCommand("ordinality.evolog.focus");
  };
}

export async function copyChangeId(
  target?: string | EvologTreeItem | LogTreeItem
): Promise<void> {
  const raw =
    typeof target === "string"
      ? target
      : target && "entry" in target
        ? target.entry?.change_id
        : target && "revision" in target
          ? target.revision?.change_id
          : undefined;
  const normalized = typeof raw === "string" ? raw.trim() : "";
  if (!normalized) {
    void vscode.window.showInformationMessage("No Change ID was provided to copy.");
    return;
  }
  await vscode.env.clipboard.writeText(normalized);
  void vscode.window.showInformationMessage(
    `Copied Change ID ${normalized.slice(0, 12)} to clipboard.`
  );
}

export function createEvologResetTargetHandler(
  evologProvider: Pick<EvologTreeProvider, "setTarget">,
  getDefaultRepoRoot?: () => string | undefined
): () => void {
  return () => {
    evologProvider.setTarget("@", getDefaultRepoRoot?.());
  };
}

export function createEvologToggleDiffModeHandler(
  evologProvider: Pick<EvologTreeProvider, "toggleDiffMode">
): () => void {
  return () => {
    const mode = evologProvider.toggleDiffMode();
    const label =
      mode === "predecessor"
        ? "predecessor interdiffs (previous snapshot)"
        : "commit-parent diffs";
    void vscode.window.showInformationMessage(
      `Evolution Log now shows ${label}.`
    );
  };
}

export function createEvologDiffPredecessorHandler(
  getClient: (repoRoot?: string) => OrdClient | undefined,
  getDefaultRepoRoot?: () => string | undefined
): (item?: EvologTreeItem) => Promise<void> {
  return async (item) => {
    if (!vscode.workspace.isTrusted) {
      notifyCommandPreconditionFailure({ status: "untrusted" });
      return;
    }
    if (!item || !("entry" in item) || !item.entry?.revision?.trim()) {
      void vscode.window.showInformationMessage(
        "Select a snapshot in the Ordinality Evolution Log to diff against its predecessor."
      );
      return;
    }
    const predecessors = (item.entry.predecessors ?? [])
      .map((p) => p.trim())
      .filter((p) => p.length > 0);
    if (predecessors.length === 0) {
      void vscode.window.showInformationMessage(
        "This evolution snapshot has no predecessor to diff against."
      );
      return;
    }

    let selectedPredecessor = predecessors[0];
    if (predecessors.length > 1) {
      const picked = await vscode.window.showQuickPick(
        predecessors.map((pred, idx) => ({
          label: pred.slice(0, 12),
          description: `Predecessor ${idx + 1}`,
          detail: pred,
          revision: pred,
        })),
        {
          placeHolder: "Select predecessor snapshot to diff against",
        }
      );
      if (!picked) {
        return;
      }
      selectedPredecessor = picked.revision;
    }

    const repoRoot = item.repoRoot ?? getDefaultRepoRoot?.();
    const client = getClient(repoRoot);
    if (!client) {
      void vscode.window.showInformationMessage(
        "No Ordinality repository is available for this snapshot."
      );
      return;
    }

    try {
      const diff = await client.diff({
        from: selectedPredecessor,
        to: item.entry.revision,
        stat: true,
      });
      if (!diff.files || diff.files.length === 0) {
        void vscode.window.showInformationMessage(
          "No file changes between predecessor and this evolution snapshot."
        );
        return;
      }
      const effectiveRepoRoot =
        item.repoRoot ??
        (typeof client.getRepoDir === "function"
          ? client.getRepoDir()
          : undefined) ??
        repoRoot;
      const fromRev = diff.from || selectedPredecessor;
      const toRev = diff.to || item.entry.revision;
      for (const file of diff.files) {
        await vscode.commands.executeCommand(
          "ordinality.openRevisionFileDiff",
          effectiveRepoRoot,
          fromRev,
          toRev,
          file.path,
          file.change,
          file.old_path
        );
      }
    } catch (err) {
      showError(err);
    }
  };
}

export async function copyRevisionId(
  item?: LogTreeItem | EvologTreeItem
): Promise<void> {
  const revisionId =
    item && "entry" in item
      ? item.entry?.revision?.trim()
      : item?.revision?.revision?.trim();
  if (!revisionId) {
    void vscode.window.showInformationMessage(
      "Select a revision in the Ordinality Revision Log or Evolution Log to copy its revision ID."
    );
    return;
  }
  await vscode.env.clipboard.writeText(revisionId);
  void vscode.window.showInformationMessage(
    `Copied revision ID ${revisionId.slice(0, 12)} to clipboard.`
  );
}

export function resolveTreeItemSwitchTarget(
  target: LogTreeItem | EvologTreeItem
): { target: string; detach: boolean } | undefined {
  if ("entry" in target) {
    const rev = target.entry?.revision?.trim();
    return rev ? { target: rev, detach: true } : undefined;
  }
  const branch = target.revision.branches[0];
  return { target: branch || target.revision.revision, detach: !branch };
}

export function registerRevisionCommands(deps: {
  evologProvider: Pick<EvologTreeProvider, "setTarget" | "toggleDiffMode">;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  getActiveRoot: () => string | undefined;
}): vscode.Disposable[] {
  return [
    vscode.commands.registerCommand(
      "ordinality.inspectRevision",
      createInspectRevisionHandler(deps.evologProvider, deps.getActiveRoot)
    ),
    vscode.commands.registerCommand(
      "ordinality.evologResetTarget",
      createEvologResetTargetHandler(deps.evologProvider, deps.getActiveRoot)
    ),
    vscode.commands.registerCommand(
      "ordinality.evologToggleDiffMode",
      createEvologToggleDiffModeHandler(deps.evologProvider)
    ),
    vscode.commands.registerCommand(
      "ordinality.evologDiffPredecessor",
      createEvologDiffPredecessorHandler(deps.getClient, deps.getActiveRoot)
    ),
    vscode.commands.registerCommand("ordinality.copyChangeId", copyChangeId),
    vscode.commands.registerCommand("ordinality.copyRevisionId", copyRevisionId),
  ];
}

import * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { LogTreeItem, OpLogTreeItem } from "./providers";
import { WorkspaceManager } from "./workspaceManager";

export const MANAGE_WORKSPACE_TRUST_ACTION = "Manage Workspace Trust";

export type CommandPreconditionResult =
  | { status: "ready"; repoRoot: string; client: OrdClient }
  | { status: "untrusted" }
  | { status: "no-repo" }
  | { status: "cancelled" };

export type CommandTargetHint =
  | string
  | vscode.SourceControl
  | vscode.Uri
  | LogTreeItem
  | OpLogTreeItem;

export type RepoClientResolver = (
  target?: CommandTargetHint
) => Promise<{ repoRoot: string; client: OrdClient } | undefined>;

export async function resolveCommandPrecondition(
  workspaceManager: WorkspaceManager,
  getClient: (repoRoot?: string) => OrdClient | undefined,
  target?: CommandTargetHint
): Promise<CommandPreconditionResult> {
  if (!vscode.workspace.isTrusted) {
    return { status: "untrusted" };
  }
  const repoHint =
    target instanceof LogTreeItem || target instanceof OpLogTreeItem
      ? target.repoRoot
      : target;
  const repoResult =
    await workspaceManager.resolveTargetRepoRootDetailed(repoHint);
  if (repoResult.status !== "ready") {
    return repoResult;
  }
  const client = getClient(repoResult.repoRoot);
  if (!client) {
    return !vscode.workspace.isTrusted
      ? { status: "untrusted" }
      : { status: "no-repo" };
  }
  return { status: "ready", repoRoot: repoResult.repoRoot, client };
}

export function notifyCommandPreconditionFailure(
  result: Exclude<CommandPreconditionResult, { status: "ready" }>
): void {
  if (result.status === "cancelled") {
    return;
  }
  if (result.status === "untrusted") {
    const shown = vscode.window.showWarningMessage?.(
      "Ordinality commands require a trusted workspace. Trust this workspace to run `ord` commands.",
      MANAGE_WORKSPACE_TRUST_ACTION
    );
    if (shown && typeof shown.then === "function") {
      void shown.then((choice) => {
        if (choice === MANAGE_WORKSPACE_TRUST_ACTION) {
          void vscode.commands.executeCommand?.("workbench.action.manageTrust");
        }
      });
    }
    return;
  }
  void vscode.window.showInformationMessage?.(
    "No Ordinality (.ord) repository is open in the current workspace."
  );
}

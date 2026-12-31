import * as vscode from "vscode";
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

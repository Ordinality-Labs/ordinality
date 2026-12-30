import * as vscode from "vscode";
import type { EvologTreeProvider, LogTreeItem } from "./providers";

export function createInspectRevisionHandler(
  evologProvider: Pick<EvologTreeProvider, "setTarget">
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
    evologProvider.setTarget(revision);
    void vscode.commands.executeCommand("ordinality.evolog.focus");
  };
}

export async function copyChangeId(changeId?: string): Promise<void> {
  const normalized = typeof changeId === "string" ? changeId.trim() : "";
  if (!normalized) {
    void vscode.window.showInformationMessage("No Change ID was provided to copy.");
    return;
  }
  await vscode.env.clipboard.writeText(normalized);
  void vscode.window.showInformationMessage(
    `Copied Change ID ${normalized.slice(0, 12)} to clipboard.`
  );
}

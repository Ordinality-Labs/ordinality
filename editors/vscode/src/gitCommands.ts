import * as vscode from "vscode";
import { registerAgentCommands } from "./agentCommands";
import type { RepoClientResolver } from "./extension";
import { registerHistoryCommands } from "./historyCommands";
import { OrdClient } from "./ordClient";
import { withCancellableProgress } from "./progress";
import { WorkspaceManager } from "./workspaceManager";

export interface GitCommandDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  resolveRepoClient: RepoClientResolver;
  refreshAll: (repoRoot?: string) => void;
  showError: (err: unknown) => void;
}

export function registerWorkflowParityCommands(
  deps: GitCommandDeps
): vscode.Disposable[] {
  return [
    ...registerGitCommands(deps),
    ...registerHistoryCommands(deps),
    ...registerAgentCommands(deps),
  ];
}

export function registerGitCommands(deps: GitCommandDeps): vscode.Disposable[] {
  const { resolveRepoClient, refreshAll, showError } = deps;

  return [
    vscode.commands.registerCommand(
      "ordinality.gitPull",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const strategy = await vscode.window.showQuickPick(
          [
            { label: "Fast-forward only (default)", mode: "ffOnly" as const },
            { label: "Rebase local commits onto upstream (--rebase)", mode: "rebase" as const },
            { label: "Create native merge revision (--merge)", mode: "merge" as const },
          ],
          { placeHolder: "Select Git pull integration strategy" }
        );
        if (!strategy) {
          return;
        }
        const opts =
          strategy.mode === "rebase"
            ? { rebase: true }
            : strategy.mode === "merge"
              ? { merge: true }
              : { ffOnly: true };
        try {
          const preview = await withCancellableProgress(
            "Ordinality: Previewing Git pull (--dry-run)...",
            (signal) => client.gitPull({ ...opts, dryRun: true, signal })
          );
          const details = [
            `Remote: ${preview.remote}`,
            `Branch: ${preview.branch ?? "(detached)"}`,
            `Upstream: ${preview.upstream}`,
            `Planned action: ${preview.action}`,
          ];
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord git pull':\n${details.join("\n")}`,
            { modal: true },
            "Execute Pull"
          );
          if (choice !== "Execute Pull") {
            return;
          }
          const applied = await withCancellableProgress(
            "Ordinality: Pulling from Git remote...",
            (signal) => client.gitPull({ ...opts, signal })
          );
          refreshAll(repoRoot);
          void vscode.window.showInformationMessage(
            `Git pull (${applied.action}) from ${applied.remote}/${applied.upstream} complete.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.gitColocate",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        try {
          const result = await client.gitColocate();
          refreshAll(repoRoot);
          void vscode.window.showInformationMessage(
            result.already_colocated
              ? "Repository is already colocated with Git."
              : "Enabled Git colocation for this Ordinality repository."
          );
        } catch (err) {
          showError(err);
        }
      }
    ),
  ];
}

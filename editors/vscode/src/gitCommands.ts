import * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { WorkspaceManager } from "./workspaceManager";

export interface GitCommandDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  refreshAll: (repoRoot?: string) => void;
  showError: (err: unknown) => void;
}

export function registerGitCommands(deps: GitCommandDeps): vscode.Disposable[] {
  const { workspaceManager, getClient, refreshAll, showError } = deps;

  return [
    vscode.commands.registerCommand(
      "ordinality.gitSync",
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
          const result = await client.gitSync();
          refreshAll(repoRoot);
          if (!result.changed) {
            void vscode.window.showInformationMessage(
              "Ordinality Git sync: already up to date."
            );
            return;
          }
          void vscode.window.showInformationMessage(
            `Git sync complete: imported ${result.imported_commits} commit(s), exported ${result.exported_commits} commit(s), updated ${result.updated_refs.length} ref(s).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.gitFetch",
      async (target?: string | vscode.SourceControl) => {
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(target);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        const remote = await vscode.window.showInputBox({
          prompt: "Remote to fetch from (leave empty for default remote)",
          placeHolder: "origin",
        });
        if (remote === undefined) {
          return;
        }
        try {
          const result = await client.gitFetch(
            remote.trim().length > 0 ? { remote: remote.trim() } : undefined
          );
          refreshAll(repoRoot);
          const remoteLabel = result.remote ?? "default remote";
          void vscode.window.showInformationMessage(
            `Fetched from ${remoteLabel}: imported ${result.imported_commits} commit(s).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.gitPull",
      async (target?: string | vscode.SourceControl) => {
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(target);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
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
          const preview = await client.gitPull({ ...opts, dryRun: true });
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
          const applied = await client.gitPull(opts);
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
      "ordinality.gitPush",
      async (target?: string | vscode.SourceControl) => {
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(target);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        const remote = await vscode.window.showInputBox({
          prompt: "Remote to push to (leave empty for default remote)",
          placeHolder: "origin",
        });
        if (remote === undefined) {
          return;
        }
        const opts =
          remote.trim().length > 0 ? { remote: remote.trim() } : {};
        try {
          const preview = await client.gitPush({ ...opts, dryRun: true });
          if (preview.up_to_date) {
            void vscode.window.showInformationMessage(
              `Git push to '${preview.remote}': already up to date.`
            );
            return;
          }
          const refsLabel =
            preview.refspecs.length > 0
              ? preview.refspecs.join(", ")
              : "(current branch)";
          const details = [
            `Remote: ${preview.remote}`,
            `Refspecs: ${refsLabel}`,
            `Force with lease: ${preview.force_with_lease ? "yes" : "no"}`,
          ];
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord git push':\n${details.join("\n")}`,
            { modal: true },
            "Execute Push"
          );
          if (choice !== "Execute Push") {
            return;
          }
          const applied = await client.gitPush(opts);
          refreshAll(repoRoot);
          void vscode.window.showInformationMessage(
            `Pushed to '${applied.remote}' (${applied.refspecs.join(", ") || "default"}, exported ${applied.exported_commits} commit(s)).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.gitColocate",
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

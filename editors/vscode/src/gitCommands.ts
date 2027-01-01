import * as path from "node:path";
import * as vscode from "vscode";
import { registerAgentCommands } from "./agentCommands";
import { notifyCommandPreconditionFailure } from "./commandPreconditions";
import type { RepoClientResolver } from "./extension";
import { registerHistoryCommands } from "./historyCommands";
import { OrdClient } from "./ordClient";
import { withCancellableProgress } from "./progress";
import {
  findGitRepoRoot,
  findOrdRepoRoot,
  WorkspaceManager,
} from "./workspaceManager";

export interface GitCommandDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  createClientForDir?: (repoDir: string) => OrdClient | undefined;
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

async function resolveGitOnlyColocateTarget(
  workspaceManager: WorkspaceManager,
  target?: string | vscode.SourceControl | vscode.Uri
): Promise<
  | { status: "ready"; gitRoot: string }
  | { status: "cancelled" }
  | { status: "none" }
> {
  const directPath =
    typeof target === "string" && target.trim().length > 0
      ? path.resolve(target.trim())
      : target && typeof target === "object" && "fsPath" in target && target.fsPath
        ? path.resolve(target.fsPath)
        : undefined;
  if (directPath) {
    if (!findOrdRepoRoot(directPath)) {
      const gitRoot = findGitRepoRoot(directPath);
      if (gitRoot) {
        return { status: "ready", gitRoot };
      }
    }
    return { status: "none" };
  }

  if (target !== undefined || workspaceManager.getManagedRepos().length > 0) {
    return { status: "none" };
  }

  const folders = vscode.workspace.workspaceFolders ?? [];
  const gitCandidates = new Map<string, string>();
  for (const folder of folders) {
    const folderPath = folder.uri?.fsPath;
    if (!folderPath || findOrdRepoRoot(folderPath)) {
      continue;
    }
    const gitRoot = findGitRepoRoot(folderPath);
    if (gitRoot && !gitCandidates.has(gitRoot)) {
      gitCandidates.set(gitRoot, folder.name || path.basename(gitRoot));
    }
  }

  const entries = Array.from(gitCandidates.entries());
  if (entries.length === 0) {
    return { status: "none" };
  }
  if (entries.length === 1) {
    return { status: "ready", gitRoot: entries[0][0] };
  }
  if (typeof vscode.window.showQuickPick === "function") {
    const picked = await vscode.window.showQuickPick(
      entries.map(([root, name]) => ({
        label: name,
        description: root,
        root,
      })),
      { placeHolder: "Select Git repository to initialize with Ordinality colocation" }
    );
    return picked
      ? { status: "ready", gitRoot: picked.root }
      : { status: "cancelled" };
  }
  return { status: "ready", gitRoot: entries[0][0] };
}

export function registerGitCommands(deps: GitCommandDeps): vscode.Disposable[] {
  const { workspaceManager, createClientForDir, resolveRepoClient, refreshAll, showError } = deps;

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
      async (target?: string | vscode.SourceControl | vscode.Uri) => {
        if (!vscode.workspace.isTrusted) {
          notifyCommandPreconditionFailure({ status: "untrusted" });
          return;
        }
        const gitOnly = await resolveGitOnlyColocateTarget(workspaceManager, target);
        if (gitOnly.status === "cancelled") {
          return;
        }
        if (gitOnly.status === "ready") {
          const client =
            createClientForDir?.(gitOnly.gitRoot) ??
            workspaceManager.createClient(gitOnly.gitRoot);
          if (!client) {
            notifyCommandPreconditionFailure({ status: "untrusted" });
            return;
          }
          try {
            const result = await withCancellableProgress(
              "Ordinality: Initializing colocated repository...",
              (signal) => client.init({ git: true, signal })
            );
            workspaceManager.syncWorkspaceFolders();
            refreshAll(result.root);
            void vscode.window.showInformationMessage(
              `Initialized Ordinality repository with Git colocation in ${result.root}.`
            );
          } catch (err) {
            showError(err);
          }
          return;
        }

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

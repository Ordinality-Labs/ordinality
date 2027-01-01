import { execFile } from "node:child_process";
import * as path from "node:path";
import { promisify } from "node:util";
import * as vscode from "vscode";
import {
  notifyCommandPreconditionFailure,
  resolveExecutablePath,
} from "./commandPreconditions";
import { OrdClient, resolveExecInvocation } from "./ordClient";
import { withCancellableProgress } from "./progress";
import { findOrdRepoRoot, WorkspaceManager } from "./workspaceManager";

const execFileAsync = promisify(execFile);

export interface OnboardingCommandDeps {
  workspaceManager: WorkspaceManager;
  createClientForDir: (repoDir: string) => OrdClient | undefined;
  refreshAll: (repoRoot?: string) => void;
  showError: (err: unknown) => void;
}

function isPathInsideWorkspace(targetDir: string): boolean {
  const resolvedTarget = path.resolve(targetDir);
  const folders = vscode.workspace.workspaceFolders ?? [];
  for (const folder of folders) {
    if (!folder.uri?.fsPath) {
      continue;
    }
    const rel = path.relative(path.resolve(folder.uri.fsPath), resolvedTarget);
    if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
      return true;
    }
  }
  return false;
}

async function pickFolderWithDialog(openLabel: string): Promise<string | undefined> {
  if (typeof vscode.window.showOpenDialog !== "function") {
    return undefined;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectFiles: false,
    canSelectFolders: true,
    canSelectMany: false,
    openLabel,
  });
  return picked?.[0]?.fsPath;
}

async function resolveInitTargetDir(
  target?: string | vscode.Uri
): Promise<string | undefined> {
  if (typeof target === "string" && target.trim().length > 0) {
    return path.resolve(target.trim());
  }
  if (target && typeof target === "object" && "fsPath" in target && target.fsPath) {
    return path.resolve(target.fsPath);
  }

  const folders = vscode.workspace.workspaceFolders ?? [];
  const uninitialized = folders.filter(
    (folder) => folder.uri?.fsPath && !findOrdRepoRoot(folder.uri.fsPath)
  );

  if (uninitialized.length === 0) {
    return pickFolderWithDialog("Initialize Ordinality Repository");
  }

  if (typeof vscode.window.showQuickPick === "function") {
    type InitFolderPick = vscode.QuickPickItem & {
      folderPath?: string;
      chooseCustom?: boolean;
    };
    const items: InitFolderPick[] = [
      ...uninitialized.map((folder) => ({
        label: folder.name || path.basename(folder.uri.fsPath),
        description: folder.uri.fsPath,
        folderPath: folder.uri.fsPath,
      })),
      {
        label: "Choose Folder...",
        description: "Pick another directory to initialize",
        chooseCustom: true,
      },
    ];
    const picked = await vscode.window.showQuickPick(items, {
      placeHolder: "Select folder to initialize an Ordinality repository",
    });
    if (!picked) {
      return undefined;
    }
    if (picked.chooseCustom) {
      return pickFolderWithDialog("Initialize Ordinality Repository");
    }
    return picked.folderPath;
  }

  return uninitialized[0].uri.fsPath;
}

async function promptOpenFolder(
  targetRoot: string,
  message: string
): Promise<void> {
  const choice = await vscode.window.showInformationMessage(
    message,
    "Open",
    "Open in New Window"
  );
  if (choice === "Open") {
    await vscode.commands.executeCommand(
      "vscode.openFolder",
      vscode.Uri.file(targetRoot),
      false
    );
  } else if (choice === "Open in New Window") {
    await vscode.commands.executeCommand(
      "vscode.openFolder",
      vscode.Uri.file(targetRoot),
      true
    );
  }
}

export function registerOnboardingCommands(
  deps: OnboardingCommandDeps
): vscode.Disposable[] {
  const { workspaceManager, createClientForDir, refreshAll, showError } = deps;

  return [
    vscode.commands.registerCommand(
      "ordinality.init",
      async (target?: string | vscode.Uri) => {
        if (!vscode.workspace.isTrusted) {
          notifyCommandPreconditionFailure({ status: "untrusted" });
          return;
        }
        const targetDir = await resolveInitTargetDir(target);
        if (!targetDir) {
          return;
        }
        const client = createClientForDir(targetDir);
        if (!client) {
          notifyCommandPreconditionFailure({ status: "untrusted" });
          return;
        }
        try {
          const result = await withCancellableProgress(
            "Ordinality: Initializing repository...",
            (signal) => client.init({ signal })
          );
          workspaceManager.syncWorkspaceFolders();
          refreshAll(result.root);
          const colocationNote = result.colocated
            ? "Git colocation active"
            : `Git colocation: ${result.git_colocation}`;
          if (isPathInsideWorkspace(result.root)) {
            void vscode.window.showInformationMessage(
              `Initialized Ordinality repository in ${result.root} (${colocationNote}).`
            );
          } else {
            await promptOpenFolder(
              result.root,
              `Initialized Ordinality repository in ${result.root} (${colocationNote}). Would you like to open it?`
            );
          }
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.clone",
      async (urlArg?: string) => {
        if (!vscode.workspace.isTrusted) {
          notifyCommandPreconditionFailure({ status: "untrusted" });
          return;
        }
        const rawUrl =
          typeof urlArg === "string" && urlArg.trim().length > 0
            ? urlArg.trim()
            : await vscode.window.showInputBox({
                prompt: "Provide repository URL to clone",
                placeHolder: "https://github.com/owner/repo.git",
                ignoreFocusOut: true,
                validateInput: (value) => {
                  const trimmed = value.trim();
                  if (!trimmed) {
                    return "Repository URL is required.";
                  }
                  if (trimmed.startsWith("-")) {
                    return "Repository URL must not start with '-'.";
                  }
                  return undefined;
                },
              });
        const url = rawUrl?.trim();
        if (!url) {
          return;
        }
        if (url.startsWith("-")) {
          void vscode.window.showErrorMessage(
            "Repository URL must not start with '-'."
          );
          return;
        }
        const parentDir = await pickFolderWithDialog(
          "Select Repository Destination"
        );
        if (!parentDir) {
          return;
        }
        const client = createClientForDir(parentDir);
        if (!client) {
          notifyCommandPreconditionFailure({ status: "untrusted" });
          return;
        }
        try {
          const result = await withCancellableProgress(
            `Ordinality: Cloning ${url}...`,
            (signal) => client.clone(url, { signal })
          );
          workspaceManager.syncWorkspaceFolders();
          await promptOpenFolder(
            result.root,
            `Cloned repository into ${result.root}${result.colocated ? " (colocated with Git)" : ""}. Would you like to open it?`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand("ordinality.checkCli", async () => {
      if (!vscode.workspace.isTrusted) {
        notifyCommandPreconditionFailure({ status: "untrusted" });
        return;
      }
      const config = vscode.workspace.getConfiguration("ordinality");
      const { executablePath } = resolveExecutablePath(config);
      const invocation = resolveExecInvocation(executablePath, ["--version"]);
      try {
        const { stdout } = await execFileAsync(
          invocation.command,
          invocation.args,
          { timeout: 10_000 }
        );
        await vscode.commands.executeCommand(
          "setContext",
          "ordinality.cliAvailable",
          true
        );
        const versionText = stdout.trim() || executablePath;
        void vscode.window.showInformationMessage(
          `Ordinality CLI is available: ${versionText}`
        );
      } catch {
        await vscode.commands.executeCommand(
          "setContext",
          "ordinality.cliAvailable",
          false
        );
        const choice = await vscode.window.showWarningMessage(
          `Could not run '${executablePath}'. Install the Ordinality CLI or configure 'ordinality.executablePath'.`,
          "Open Settings"
        );
        if (choice === "Open Settings") {
          await vscode.commands.executeCommand(
            "workbench.action.openSettings",
            "ordinality.executablePath"
          );
        }
      }
    }),
  ];
}

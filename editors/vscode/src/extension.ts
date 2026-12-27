import * as path from "node:path";
import * as vscode from "vscode";
import { OrdClient, OrdClientError } from "./ordClient";
import {
  AgentRunTreeItem,
  AgentsTreeProvider,
  BLAME_SCHEME,
  ConflictsTreeProvider,
  EvologTreeProvider,
  LogTreeItem,
  LogTreeProvider,
  OrdinalityContentProvider,
  ProofTreeProvider,
  REV_SCHEME,
  StatusTreeProvider,
} from "./providers";

export const DEFAULT_EXECUTABLE_PATH = "ord";

export interface ExecutablePathResolution {
  executablePath: string;
  ignoredWorkspaceOverride: boolean;
}

export function resolveExecutablePath(
  config: Pick<vscode.WorkspaceConfiguration, "inspect">
): ExecutablePathResolution {
  const inspected = config.inspect<string>("executablePath");
  const ignoredWorkspaceOverride =
    inspected?.workspaceValue !== undefined ||
    inspected?.workspaceFolderValue !== undefined ||
    inspected?.workspaceLanguageValue !== undefined ||
    inspected?.workspaceFolderLanguageValue !== undefined;
  const candidate = inspected?.globalValue ?? inspected?.defaultValue;
  const executablePath =
    typeof candidate === "string" && candidate.trim().length > 0
      ? candidate
      : DEFAULT_EXECUTABLE_PATH;
  return { executablePath, ignoredWorkspaceOverride };
}

let warnedWorkspaceExecutablePath = false;

function getWorkspaceRoot(): string | undefined {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
}

function createClient(): OrdClient | undefined {
  if (!vscode.workspace.isTrusted) {
    return undefined;
  }
  const repoDir = getWorkspaceRoot();
  if (!repoDir) {
    return undefined;
  }
  const config = vscode.workspace.getConfiguration("ordinality");
  const { executablePath, ignoredWorkspaceOverride } =
    resolveExecutablePath(config);
  if (ignoredWorkspaceOverride && !warnedWorkspaceExecutablePath) {
    warnedWorkspaceExecutablePath = true;
    void vscode.window.showWarningMessage?.(
      "Ordinality ignored 'ordinality.executablePath' from workspace settings. Configure it in User or Remote (Machine) settings instead."
    );
  }
  const lockTimeout = config.get<string>("lockTimeout", "5s");
  return new OrdClient({ executablePath, repoDir, lockTimeout });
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

export function activate(context: vscode.ExtensionContext): void {
  warnedWorkspaceExecutablePath = false;
  const contentProvider = new OrdinalityContentProvider(createClient);
  const statusProvider = new StatusTreeProvider(createClient, getWorkspaceRoot);
  const logProvider = new LogTreeProvider(createClient);
  const evologProvider = new EvologTreeProvider(createClient);
  const conflictsProvider = new ConflictsTreeProvider(
    createClient,
    getWorkspaceRoot
  );
  const agentsProvider = new AgentsTreeProvider(createClient);
  const proofProvider = new ProofTreeProvider(createClient);

  const refreshAll = (): void => {
    statusProvider.refresh();
    logProvider.refresh();
    evologProvider.refresh();
    conflictsProvider.refresh();
    agentsProvider.refresh();
    proofProvider.refresh();
  };

  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider(
      REV_SCHEME,
      contentProvider
    ),
    vscode.workspace.registerTextDocumentContentProvider(
      BLAME_SCHEME,
      contentProvider
    ),
    vscode.window.registerTreeDataProvider("ordinality.status", statusProvider),
    vscode.window.registerTreeDataProvider("ordinality.log", logProvider),
    vscode.window.registerTreeDataProvider("ordinality.evolog", evologProvider),
    vscode.window.registerTreeDataProvider(
      "ordinality.conflicts",
      conflictsProvider
    ),
    vscode.window.registerTreeDataProvider("ordinality.agents", agentsProvider),
    vscode.window.registerTreeDataProvider("ordinality.proof", proofProvider),

    vscode.commands.registerCommand("ordinality.refresh", refreshAll),

    vscode.commands.registerCommand(
      "ordinality.openDiff",
      async (absPath: string, relPath: string) => {
        const baseUri = vscode.Uri.from({
          scheme: REV_SCHEME,
          path: `/${relPath}`,
          query: "rev=@-",
        });
        const workingUri = vscode.Uri.file(absPath);
        await vscode.commands.executeCommand(
          "vscode.diff",
          baseUri,
          workingUri,
          `${relPath} (@- ↔ Working Copy)`
        );
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.inspectRevision",
      (item?: LogTreeItem) => {
        if (item?.revision) {
          evologProvider.setTarget(item.revision.revision);
        }
      }
    ),

    vscode.commands.registerCommand("ordinality.blameActiveFile", async () => {
      const editor = vscode.window.activeTextEditor;
      const root = getWorkspaceRoot();
      if (!editor || !root) {
        void vscode.window.showInformationMessage(
          "Open a file inside the Ordinality workspace to view blame."
        );
        return;
      }
      const relPath = path
        .relative(root, editor.document.uri.fsPath)
        .split(path.sep)
        .join("/");
      const blameUri = vscode.Uri.from({
        scheme: BLAME_SCHEME,
        path: `/${relPath}`,
      });
      const doc = await vscode.workspace.openTextDocument(blameUri);
      await vscode.window.showTextDocument(doc, { preview: true });
    }),

    vscode.commands.registerCommand(
      "ordinality.undoAgentRun",
      async (item?: AgentRunTreeItem) => {
        const client = createClient();
        if (!client) {
          return;
        }
        const runId =
          item?.run.run_id ??
          (await vscode.window.showInputBox({
            prompt: "Enter Agent Run ID prefix to preview undo",
          }));
        if (!runId) {
          return;
        }
        try {
          const preview = await client.undoRunDryRun(runId);
          if (preview.noop || preview.plans.length === 0) {
            void vscode.window.showInformationMessage(
              `Nothing to undo for agent run ${runId}.`
            );
            return;
          }
          const planSummary = preview.plans
            .map((p) => `[${p.action}] ${p.path}`)
            .join("\n");
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord undo --run ${runId}':\n${planSummary}`,
            { modal: true },
            "Execute Undo"
          );
          if (choice !== "Execute Undo") {
            return;
          }
          const applied = await client.undoRunConfirm(runId);
          refreshAll();
          void vscode.window.showInformationMessage(
            `Undid agent run ${runId} (op ${applied.op_id?.slice(0, 12) ?? "-"}).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand("ordinality.verifyRepo", async () => {
      const client = createClient();
      if (!client) {
        return;
      }
      try {
        const verify = await client.verify();
        proofProvider.refresh();
        void vscode.window.showInformationMessage(
          `Ordinality offline verify PASS: ${verify.operations} operations, ${verify.objects} objects, ${verify.signers.length} signer(s).`
        );
      } catch (err) {
        showError(err);
      }
    }),

    vscode.commands.registerCommand(
      "ordinality.inspectProofBundle",
      async () => {
        const client = createClient();
        if (!client) {
          return;
        }
        const picked = await vscode.window.showOpenDialog({
          canSelectMany: false,
          filters: { "Ordinality Proof Bundles": ["ocp"] },
        });
        if (!picked?.[0]) {
          return;
        }
        try {
          const shown = await client.proofShow(picked[0].fsPath);
          void vscode.window.showInformationMessage(
            `Proof bundle (${shown.schema ?? "unknown"}): change_id=${shown.ids?.change_id ?? "-"}, bundle_id=${shown.ids?.bundle_id ?? "-"}`
          );
        } catch (err) {
          showError(err);
        }
      }
    )
  );

  // Debounced read-only refresh when workspace files change.
  let timer: NodeJS.Timeout | undefined;
  const watcher = vscode.workspace.createFileSystemWatcher("**/*");
  const scheduleRefresh = (): void => {
    if (timer) {
      clearTimeout(timer);
    }
    timer = setTimeout(() => {
      statusProvider.refresh();
      conflictsProvider.refresh();
    }, 500);
  };
  watcher.onDidChange(scheduleRefresh);
  watcher.onDidCreate(scheduleRefresh);
  watcher.onDidDelete(scheduleRefresh);
  context.subscriptions.push(watcher);

  if (typeof vscode.workspace.onDidGrantWorkspaceTrust === "function") {
    context.subscriptions.push(
      vscode.workspace.onDidGrantWorkspaceTrust(refreshAll)
    );
  }
}

export function deactivate(): void {
  // No persistent background processes or temporary files to clean up.
}

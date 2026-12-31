import type * as vscode from "vscode";
import { CommitGraphViewProvider } from "./commitGraphProvider";
import { OrdClient } from "./ordClient";
import { OrdinalityTimelineProvider } from "./timelineProvider";
import { WorkspaceManager } from "./workspaceManager";

export interface HistoryUiProviders {
  readonly timelineProvider: OrdinalityTimelineProvider;
  readonly commitGraphProvider: CommitGraphViewProvider;
  readonly disposables: vscode.Disposable[];
}

export function registerHistoryUiProviders(
  vscodeApi: typeof vscode,
  context: vscode.ExtensionContext,
  workspaceManager: WorkspaceManager,
  getClient: (repoRoot?: string) => OrdClient | undefined,
  getActiveRoot: () => string | undefined
): HistoryUiProviders {
  const timelineProvider = new OrdinalityTimelineProvider(
    vscodeApi,
    (uri) => workspaceManager.getRepoRootForUri(uri),
    getClient
  );
  const extensionUri =
    context.extensionUri ??
    (typeof vscodeApi.Uri?.file === "function"
      ? vscodeApi.Uri.file(__dirname)
      : ({ fsPath: __dirname } as vscode.Uri));
  const commitGraphProvider = new CommitGraphViewProvider(
    vscodeApi,
    extensionUri,
    getClient,
    getActiveRoot
  );

  const disposables: vscode.Disposable[] = [
    timelineProvider,
    commitGraphProvider,
  ];
  if (typeof vscodeApi.workspace.registerTimelineProvider === "function") {
    disposables.push(
      vscodeApi.workspace.registerTimelineProvider(
        "ordinality.timeline",
        "Ordinality",
        "file",
        timelineProvider
      )
    );
  }
  if (typeof vscodeApi.window.registerWebviewViewProvider === "function") {
    disposables.push(
      vscodeApi.window.registerWebviewViewProvider(
        CommitGraphViewProvider.viewType,
        commitGraphProvider
      )
    );
  }

  return { timelineProvider, commitGraphProvider, disposables };
}

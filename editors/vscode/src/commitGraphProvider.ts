import * as path from "node:path";
import type * as vscode from "vscode";
import { buildCommitGraphHtml } from "./commitGraphHtml";
import { computeGraphLayout } from "./graphLayout";
import { OrdClient, OrdClientError } from "./ordClient";
import { LogTreeItem } from "./providers";
import { LogRevision } from "./types";

const INITIAL_LIMIT = 50;
const LOAD_MORE_STEP = 50;

export interface CommitGraphMessage {
  readonly type: string;
  readonly revision?: string;
  readonly changeId?: string;
  readonly action?: string;
  readonly fromRev?: string;
  readonly toRev?: string;
  readonly path?: string;
  readonly change?: string;
  readonly oldPath?: string;
}

export class CommitGraphViewProvider
  implements vscode.WebviewViewProvider, vscode.Disposable
{
  public static readonly viewType = "ordinality.graph";

  private readonly vscodeApi: typeof vscode;
  private readonly extensionUri: vscode.Uri;
  private readonly getClient: (repoRoot?: string) => OrdClient | undefined;
  private readonly getActiveRoot: () => string | undefined;
  private view?: vscode.WebviewView;
  private limit = INITIAL_LIMIT;
  private lastRepoRoot?: string;
  private cachedRevisions = new Map<string, LogRevision>();
  private readonly disposables: vscode.Disposable[] = [];

  constructor(
    vscodeApi: typeof vscode,
    extensionUri: vscode.Uri,
    getClient: (repoRoot?: string) => OrdClient | undefined,
    getActiveRoot: () => string | undefined
  ) {
    this.vscodeApi = vscodeApi;
    this.extensionUri = extensionUri;
    this.getClient = getClient;
    this.getActiveRoot = getActiveRoot;
  }

  public resolveWebviewView(webviewView: vscode.WebviewView): void {
    this.view = webviewView;
    const mediaUri = this.vscodeApi.Uri.joinPath
      ? this.vscodeApi.Uri.joinPath(this.extensionUri, "media")
      : this.vscodeApi.Uri.file(path.join(this.extensionUri.fsPath, "media"));

    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: [mediaUri],
    };

    const scriptResource = this.vscodeApi.Uri.joinPath
      ? this.vscodeApi.Uri.joinPath(mediaUri, "commitGraph.js")
      : this.vscodeApi.Uri.file(path.join(mediaUri.fsPath, "commitGraph.js"));
    const styleResource = this.vscodeApi.Uri.joinPath
      ? this.vscodeApi.Uri.joinPath(mediaUri, "commitGraph.css")
      : this.vscodeApi.Uri.file(path.join(mediaUri.fsPath, "commitGraph.css"));

    const scriptUri = String(webviewView.webview.asWebviewUri(scriptResource));
    const styleUri = String(webviewView.webview.asWebviewUri(styleResource));

    webviewView.webview.html = buildCommitGraphHtml({
      cspSource: webviewView.webview.cspSource,
      scriptUri,
      styleUri,
    });

    const msgSub = webviewView.webview.onDidReceiveMessage((msg: unknown) => {
      void this.handleMessage(msg as CommitGraphMessage);
    });
    this.disposables.push(msgSub);

    if (typeof webviewView.onDidDispose === "function") {
      this.disposables.push(
        webviewView.onDidDispose(() => {
          if (this.view === webviewView) {
            this.view = undefined;
          }
        })
      );
    }

    void this.refresh();
  }

  public async refresh(): Promise<void> {
    if (!this.view) {
      return;
    }

    if (!this.vscodeApi.workspace.isTrusted) {
      this.cachedRevisions.clear();
      await this.view.webview.postMessage({
        type: "graphData",
        status: "untrusted",
        message:
          "Ordinality is disabled in Restricted Mode because it executes the ord CLI.",
        rows: [],
        maxLanes: 1,
        hasMore: false,
      });
      return;
    }

    const repoRoot = this.getActiveRoot();
    if (!repoRoot) {
      this.cachedRevisions.clear();
      await this.view.webview.postMessage({
        type: "graphData",
        status: "no-repo",
        message: "No Ordinality (.ord) repository is open in this workspace.",
        rows: [],
        maxLanes: 1,
        hasMore: false,
      });
      return;
    }

    if (this.lastRepoRoot && this.lastRepoRoot !== repoRoot) {
      this.limit = INITIAL_LIMIT;
    }
    this.lastRepoRoot = repoRoot;

    const client = this.getClient(repoRoot);
    if (!client) {
      return;
    }

    try {
      const log = await client.log({ all: true, limit: this.limit + 1 });
      const hasMore = log.revisions.length > this.limit;
      const visible = hasMore
        ? log.revisions.slice(0, this.limit)
        : log.revisions;
      this.cachedRevisions = new Map(visible.map((r) => [r.revision, r]));
      const layout = computeGraphLayout(visible);

      await this.view.webview.postMessage({
        type: "graphData",
        status: "ready",
        repoName: path.basename(repoRoot),
        rows: layout.rows,
        maxLanes: layout.maxLanes,
        hasMore,
      });
    } catch (err) {
      const message =
        err instanceof OrdClientError
          ? err.formatForUser()
          : err instanceof Error
            ? err.message
            : String(err);
      await this.view.webview.postMessage({
        type: "graphData",
        status: "error",
        repoName: path.basename(repoRoot),
        message,
        rows: [],
        maxLanes: 1,
        hasMore: false,
      });
    }
  }

  public async handleMessage(msg: CommitGraphMessage): Promise<void> {
    if (!msg || typeof msg !== "object") {
      return;
    }
    if (msg.type === "ready" || msg.type === "refresh") {
      await this.refresh();
      return;
    }
    if (msg.type === "loadMore") {
      this.limit += LOAD_MORE_STEP;
      await this.refresh();
      return;
    }
    if (!this.vscodeApi.workspace.isTrusted) {
      return;
    }
    const repoRoot = this.getActiveRoot();
    if (!repoRoot) {
      return;
    }

    if (msg.type === "inspectFiles" && msg.revision) {
      const client = this.getClient(repoRoot);
      if (!client || !this.view) {
        return;
      }
      try {
        const shown = await client.show(msg.revision, { stat: true });
        await this.view.webview.postMessage({
          type: "revisionFiles",
          revision: msg.revision,
          fromRev: shown.from ?? undefined,
          files: shown.files ?? [],
        });
      } catch {
        await this.view.webview.postMessage({
          type: "revisionFiles",
          revision: msg.revision,
          files: [],
        });
      }
      return;
    }

    if (msg.type === "openFileDiff" && msg.toRev && msg.path) {
      await this.vscodeApi.commands.executeCommand(
        "ordinality.openRevisionFileDiff",
        repoRoot,
        msg.fromRev,
        msg.toRev,
        msg.path,
        msg.change,
        msg.oldPath
      );
      return;
    }

    if (msg.type === "action" && msg.action && msg.revision) {
      await this.handleRevisionAction(
        msg.action,
        msg.revision,
        msg.changeId,
        repoRoot
      );
    }
  }

  private async handleRevisionAction(
    action: string,
    revisionId: string,
    changeId: string | undefined,
    repoRoot: string
  ): Promise<void> {
    const revObj = this.cachedRevisions.get(revisionId);
    const treeItem = revObj ? new LogTreeItem(revObj, repoRoot) : undefined;

    switch (action) {
      case "evolog":
        await this.vscodeApi.commands.executeCommand(
          "ordinality.inspectRevision",
          treeItem ?? revisionId
        );
        break;
      case "switch":
        await this.vscodeApi.commands.executeCommand(
          "ordinality.switch",
          treeItem ?? repoRoot
        );
        break;
      case "squash":
        await this.vscodeApi.commands.executeCommand(
          "ordinality.squash",
          treeItem ?? repoRoot
        );
        break;
      case "rebase":
        await this.vscodeApi.commands.executeCommand(
          "ordinality.rebase",
          treeItem ?? repoRoot
        );
        break;
      case "copyChangeId":
        if (changeId) {
          await this.vscodeApi.commands.executeCommand(
            "ordinality.copyChangeId",
            changeId
          );
        }
        break;
      case "copyRevisionId":
        if (treeItem) {
          await this.vscodeApi.commands.executeCommand(
            "ordinality.copyRevisionId",
            treeItem
          );
        } else if (this.vscodeApi.env?.clipboard) {
          await this.vscodeApi.env.clipboard.writeText(revisionId);
        }
        break;
      default:
        break;
    }
  }

  public dispose(): void {
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables.length = 0;
  }
}

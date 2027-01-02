import * as path from "node:path";
import type * as vscode from "vscode";
import { buildCommitGraphHtml } from "./commitGraphHtml";
import { formatRelativeTime } from "./formatting";
import {
  CommitGraphFilter,
  computeGraphLayout,
  filterRevisionsForLayout,
  isFilterActive,
} from "./graphLayout";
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
  readonly searchText?: string;
  readonly selectedRef?: string;
  readonly conflictsOnly?: boolean;
  readonly revset?: string;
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
  private lastHasMore = false;
  private cachedRevisions = new Map<string, LogRevision>();
  private cachedRevisionList: LogRevision[] = [];
  private activeFilter: CommitGraphFilter = {
    searchText: "",
    selectedRef: "",
    conflictsOnly: false,
  };
  private activeRevset = "";
  private readonly repoKeys = new Map<string, string>();
  private nextRepoKeyId = 1;
  private refreshSeq = 0;
  private refreshController?: AbortController;
  private inspectSeq = 0;
  private inspectController?: AbortController;
  private compareSeq = 0;
  private compareController?: AbortController;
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
    this.abortRefresh();
    this.abortInspect();
    this.abortCompare();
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
            this.abortRefresh();
            this.abortInspect();
            this.abortCompare();
            this.view = undefined;
          }
        })
      );
    }

    void this.refresh();
  }

  private getRepoKey(repoRoot?: string): string {
    if (!repoRoot) {
      return "";
    }
    let key = this.repoKeys.get(repoRoot);
    if (!key) {
      key = `repo-${this.nextRepoKeyId++}`;
      this.repoKeys.set(repoRoot, key);
    }
    return key;
  }

  private getFilterSnapshot(): {
    searchText: string;
    selectedRef: string;
    conflictsOnly: boolean;
    revset: string;
  } {
    return {
      searchText: this.activeFilter.searchText ?? "",
      selectedRef: this.activeFilter.selectedRef ?? "",
      conflictsOnly: Boolean(this.activeFilter.conflictsOnly),
      revset: this.activeRevset,
    };
  }

  private resetFilterAndPagination(): void {
    this.limit = INITIAL_LIMIT;
    this.activeRevset = "";
    this.activeFilter = {
      searchText: "",
      selectedRef: "",
      conflictsOnly: false,
    };
  }

  private abortRefresh(): void {
    if (this.refreshController) {
      this.refreshController.abort();
      this.refreshController = undefined;
    }
  }

  private abortInspect(): void {
    if (this.inspectController) {
      this.inspectController.abort();
      this.inspectController = undefined;
    }
  }

  private abortCompare(): void {
    if (this.compareController) {
      this.compareController.abort();
      this.compareController = undefined;
    }
  }

  public async refresh(): Promise<void> {
    if (!this.view) {
      return;
    }

    const seq = ++this.refreshSeq;
    this.abortRefresh();
    const view = this.view;

    if (!this.vscodeApi.workspace.isTrusted) {
      this.inspectSeq++;
      this.abortInspect();
      this.compareSeq++;
      this.abortCompare();
      this.cachedRevisions.clear();
      this.cachedRevisionList = [];
      this.lastHasMore = false;
      this.lastRepoRoot = undefined;
      this.resetFilterAndPagination();
      await view.webview.postMessage({
        type: "graphData",
        status: "untrusted",
        repoKey: "",
        filter: this.getFilterSnapshot(),
        message:
          "Ordinality is disabled in Restricted Mode because it executes the ord CLI.",
        rows: [],
        maxLanes: 1,
        hasMore: false,
        refs: [],
        totalCount: 0,
      });
      return;
    }

    const repoRoot = this.getActiveRoot();
    if (!repoRoot) {
      this.inspectSeq++;
      this.abortInspect();
      this.compareSeq++;
      this.abortCompare();
      this.cachedRevisions.clear();
      this.cachedRevisionList = [];
      this.lastHasMore = false;
      this.lastRepoRoot = undefined;
      this.resetFilterAndPagination();
      await view.webview.postMessage({
        type: "graphData",
        status: "no-repo",
        repoKey: "",
        filter: this.getFilterSnapshot(),
        message: "No Ordinality (.ord) repository is open in this workspace.",
        rows: [],
        maxLanes: 1,
        hasMore: false,
        refs: [],
        totalCount: 0,
      });
      return;
    }

    if (this.lastRepoRoot && this.lastRepoRoot !== repoRoot) {
      this.inspectSeq++;
      this.abortInspect();
      this.compareSeq++;
      this.abortCompare();
      this.resetFilterAndPagination();
    }
    this.lastRepoRoot = repoRoot;

    const client = this.getClient(repoRoot);
    if (!client) {
      return;
    }

    const controller = new AbortController();
    this.refreshController = controller;

    try {
      const log = await client.log(
        this.activeRevset
          ? {
              revision: this.activeRevset,
              limit: this.limit + 1,
              signal: controller.signal,
            }
          : {
              all: true,
              limit: this.limit + 1,
              signal: controller.signal,
            }
      );
      if (
        seq !== this.refreshSeq ||
        controller.signal.aborted ||
        this.view !== view
      ) {
        return;
      }
      const hasMore = log.revisions.length > this.limit;
      const visible = hasMore
        ? log.revisions.slice(0, this.limit)
        : log.revisions;
      this.cachedRevisionList = visible;
      this.cachedRevisions = new Map(visible.map((r) => [r.revision, r]));
      this.lastHasMore = hasMore;

      await this.postGraphData(repoRoot);
    } catch (err) {
      if (
        seq !== this.refreshSeq ||
        controller.signal.aborted ||
        this.view !== view ||
        (err instanceof OrdClientError && err.kind === "cancelled")
      ) {
        return;
      }
      const message =
        err instanceof OrdClientError
          ? err.formatForUser()
          : err instanceof Error
            ? err.message
            : String(err);
      await view.webview.postMessage({
        type: "graphData",
        status: "error",
        repoKey: this.getRepoKey(repoRoot),
        repoName: path.basename(repoRoot),
        filter: this.getFilterSnapshot(),
        message,
        rows: [],
        maxLanes: 1,
        hasMore: false,
        refs: [],
        totalCount: 0,
      });
    } finally {
      if (this.refreshController === controller) {
        this.refreshController = undefined;
      }
    }
  }

  private collectAllRefs(): string[] {
    const refs = new Set<string>();
    for (const r of this.cachedRevisionList) {
      for (const b of r.branches || []) refs.add(b);
      for (const rm of r.remotes || []) refs.add(rm);
      for (const t of r.tags || []) refs.add(t);
    }
    return Array.from(refs).sort();
  }

  private async postGraphData(repoRoot: string): Promise<void> {
    if (!this.view) {
      return;
    }
    const filtered = isFilterActive(this.activeFilter);
    const revisionsForLayout = filtered
      ? filterRevisionsForLayout(this.cachedRevisionList, this.activeFilter)
      : this.cachedRevisionList;
    const layout = computeGraphLayout(revisionsForLayout, {
      pruneMissingParents: Boolean(this.activeRevset) || filtered,
    });
    const nowMs = Date.now();
    const rows = layout.rows.map((row) => ({
      ...row,
      relativeTime: formatRelativeTime(
        row.revision.time,
        row.revision.timestamp,
        nowMs
      ),
    }));

    await this.view.webview.postMessage({
      type: "graphData",
      status: "ready",
      repoKey: this.getRepoKey(repoRoot),
      repoName: path.basename(repoRoot),
      filter: this.getFilterSnapshot(),
      rows,
      maxLanes: layout.maxLanes,
      hasMore: this.lastHasMore,
      refs: this.collectAllRefs(),
      totalCount: this.cachedRevisionList.length,
    });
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

    if (msg.type === "setRevset") {
      const nextRevset =
        typeof msg.revset === "string" ? msg.revset.trim() : "";
      if (nextRevset !== this.activeRevset) {
        this.activeRevset = nextRevset;
        this.limit = INITIAL_LIMIT;
      }
      await this.refresh();
      return;
    }

    if (msg.type === "filter") {
      this.activeFilter = {
        searchText: typeof msg.searchText === "string" ? msg.searchText : "",
        selectedRef: typeof msg.selectedRef === "string" ? msg.selectedRef : "",
        conflictsOnly: Boolean(msg.conflictsOnly),
      };
      await this.postGraphData(repoRoot);
      return;
    }

    if (msg.type === "compareRevisions" && msg.fromRev && msg.toRev) {
      const client = this.getClient(repoRoot);
      const view = this.view;
      if (!client || !view) {
        return;
      }
      this.inspectSeq++;
      this.abortInspect();
      const seq = ++this.compareSeq;
      this.abortCompare();
      const controller = new AbortController();
      this.compareController = controller;
      try {
        const diff = await client.diff(
          { from: msg.fromRev, to: msg.toRev, stat: true },
          { signal: controller.signal }
        );
        if (
          seq !== this.compareSeq ||
          controller.signal.aborted ||
          this.view !== view
        ) {
          return;
        }
        await view.webview.postMessage({
          type: "compareFiles",
          status: "ready",
          fromRev: diff.from ?? msg.fromRev,
          toRev: diff.to || msg.toRev,
          requestedFromRev: msg.fromRev,
          requestedToRev: msg.toRev,
          files: diff.files ?? [],
          summary: diff.summary ?? null,
        });
      } catch (err) {
        if (
          seq !== this.compareSeq ||
          controller.signal.aborted ||
          this.view !== view ||
          (err instanceof OrdClientError && err.kind === "cancelled")
        ) {
          return;
        }
        const errorMessage =
          err instanceof OrdClientError
            ? err.formatForUser()
            : err instanceof Error
              ? err.message
              : String(err);
        await view.webview.postMessage({
          type: "compareFiles",
          status: "error",
          fromRev: msg.fromRev,
          toRev: msg.toRev,
          requestedFromRev: msg.fromRev,
          requestedToRev: msg.toRev,
          errorMessage,
        });
      } finally {
        if (this.compareController === controller) {
          this.compareController = undefined;
        }
      }
      return;
    }

    if (msg.type === "inspectFiles" && msg.revision) {
      const client = this.getClient(repoRoot);
      const view = this.view;
      if (!client || !view) {
        return;
      }
      this.compareSeq++;
      this.abortCompare();
      const seq = ++this.inspectSeq;
      this.abortInspect();
      const controller = new AbortController();
      this.inspectController = controller;
      try {
        const shown = await client.show(
          msg.revision,
          { stat: true },
          { signal: controller.signal }
        );
        if (
          seq !== this.inspectSeq ||
          controller.signal.aborted ||
          this.view !== view
        ) {
          return;
        }
        await view.webview.postMessage({
          type: "revisionFiles",
          status: "ready",
          revision: msg.revision,
          fromRev: shown.from ?? undefined,
          files: shown.files ?? [],
        });
      } catch (err) {
        if (
          seq !== this.inspectSeq ||
          controller.signal.aborted ||
          this.view !== view ||
          (err instanceof OrdClientError && err.kind === "cancelled")
        ) {
          return;
        }
        const errorMessage =
          err instanceof OrdClientError
            ? err.formatForUser()
            : err instanceof Error
              ? err.message
              : String(err);
        await view.webview.postMessage({
          type: "revisionFiles",
          status: "error",
          revision: msg.revision,
          errorMessage,
        });
      } finally {
        if (this.inspectController === controller) {
          this.inspectController = undefined;
        }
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
      case "describe":
        await this.vscodeApi.commands.executeCommand(
          "ordinality.describe",
          treeItem ?? repoRoot
        );
        break;
      case "abandon":
        await this.vscodeApi.commands.executeCommand(
          "ordinality.abandon",
          treeItem ?? repoRoot
        );
        break;
      case "revert":
        await this.vscodeApi.commands.executeCommand(
          "ordinality.revert",
          treeItem ?? repoRoot
        );
        break;
      case "split":
        await this.vscodeApi.commands.executeCommand(
          "ordinality.split",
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
    this.refreshSeq++;
    this.inspectSeq++;
    this.compareSeq++;
    this.abortRefresh();
    this.abortInspect();
    this.abortCompare();
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables.length = 0;
  }
}

import * as path from "node:path";
import type * as vscode from "vscode";
import { OrdClient, OrdClientError } from "./ordClient";
import { REV_SCHEME } from "./providers";
import {
  OrdinalityScmHistoryProvider,
  type SourceControlWithHistory,
} from "./scmHistoryProvider";
import { StatusChange, StatusConflict, StatusData } from "./types";
import {
  getWatcherExcludeConfig,
  isTargetedOrdStatePath,
  shouldIgnoreWatcherPath,
} from "./watcherFilter";

function isWithinRepo(repoRoot: string, fsPath: string): boolean {
  const rel = path.relative(repoRoot, fsPath);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function toPosixRelPath(repoRoot: string, fsPath: string): string {
  return path.relative(repoRoot, fsPath).split(path.sep).join("/");
}

function isAbortError(err: unknown): boolean {
  if (err instanceof OrdClientError && err.kind === "cancelled") {
    return true;
  }
  if (err && typeof err === "object") {
    const candidate = err as { name?: unknown; code?: unknown };
    if (candidate.name === "AbortError" || candidate.code === "ABORT_ERR") {
      return true;
    }
  }
  return false;
}

function formatStatusErrorSummary(err: unknown): string {
  const raw =
    err instanceof OrdClientError
      ? err.formatForUser()
      : err instanceof Error
        ? err.message
        : String(err);
  const singleLine = raw.replace(/\s+/g, " ").trim();
  return singleLine || "Unknown error";
}

export class OrdinalityScmProvider
  implements vscode.QuickDiffProvider, vscode.Disposable
{
  public readonly repoRoot: string;
  public readonly sourceControl: vscode.SourceControl;
  public readonly changesGroup: vscode.SourceControlResourceGroup;
  public readonly conflictsGroup: vscode.SourceControlResourceGroup;
  public readonly historyProvider: OrdinalityScmHistoryProvider;

  private readonly vscodeApi: typeof vscode;
  private readonly getClient: () => OrdClient | undefined;
  private readonly onStatusUpdated?: (
    repoRoot: string,
    status: StatusData | undefined
  ) => void;
  private readonly disposables: vscode.Disposable[] = [];
  private readonly inflightControllers = new Set<AbortController>();
  private refreshSeq = 0;
  private refreshTimer?: NodeJS.Timeout;
  private pendingRepoStateChange = false;
  private disposed = false;

  constructor(
    vscodeApi: typeof vscode,
    repoRoot: string,
    label: string,
    getClient: () => OrdClient | undefined,
    onDidRefresh?: (repoRoot: string, repoStateChanged: boolean) => void,
    onStatusUpdated?: (repoRoot: string, status: StatusData | undefined) => void
  ) {
    this.vscodeApi = vscodeApi;
    this.repoRoot = repoRoot;
    this.getClient = getClient;
    this.onStatusUpdated = onStatusUpdated;

    this.sourceControl = vscodeApi.scm.createSourceControl(
      "ordinality",
      `Ordinality (${label})`,
      vscodeApi.Uri.file(repoRoot)
    );
    this.sourceControl.quickDiffProvider = this;
    this.historyProvider = new OrdinalityScmHistoryProvider(
      vscodeApi,
      repoRoot,
      getClient
    );
    (this.sourceControl as SourceControlWithHistory).historyProvider =
      this.historyProvider;
    this.sourceControl.inputBox.placeholder =
      "Message (Ctrl+Enter to save working copy)";
    this.sourceControl.acceptInputCommand = {
      command: "ordinality.save",
      title: "Save Working Copy",
      arguments: [this.repoRoot],
    };

    this.changesGroup = this.sourceControl.createResourceGroup(
      "changes",
      "Working Copy Changes"
    );
    this.changesGroup.hideWhenEmpty = false;

    this.conflictsGroup = this.sourceControl.createResourceGroup(
      "conflicts",
      "Conflicts"
    );
    this.conflictsGroup.hideWhenEmpty = true;

    this.disposables.push(
      this.changesGroup,
      this.conflictsGroup,
      this.historyProvider,
      this.sourceControl
    );

    if (typeof vscodeApi.workspace.createFileSystemWatcher === "function") {
      const pattern =
        typeof vscodeApi.RelativePattern === "function"
          ? new vscodeApi.RelativePattern(repoRoot, "**/*")
          : "**/*";
      const watcher = vscodeApi.workspace.createFileSystemWatcher(pattern);
      const schedule = (uri?: vscode.Uri): void => {
        if (uri?.fsPath) {
          const rel = path.relative(this.repoRoot, uri.fsPath);
          if (rel.startsWith("..") || path.isAbsolute(rel)) {
            return;
          }
          if (
            shouldIgnoreWatcherPath(
              uri.fsPath,
              [this.repoRoot],
              getWatcherExcludeConfig(this.vscodeApi, uri)
            )
          ) {
            return;
          }
          if (isTargetedOrdStatePath(toPosixRelPath(this.repoRoot, uri.fsPath))) {
            this.pendingRepoStateChange = true;
          }
        }
        if (this.refreshTimer) {
          clearTimeout(this.refreshTimer);
        }
        this.refreshTimer = setTimeout(() => {
          this.refreshTimer = undefined;
          const repoStateChanged = this.pendingRepoStateChange;
          this.pendingRepoStateChange = false;
          void this.refresh().then(() => {
            if (!this.disposed) {
              onDidRefresh?.(this.repoRoot, repoStateChanged);
            }
          });
        }, 400);
      };
      this.disposables.push(
        watcher,
        watcher.onDidChange(schedule),
        watcher.onDidCreate(schedule),
        watcher.onDidDelete(schedule)
      );
    }
  }

  public provideOriginalResource(uri: vscode.Uri): vscode.Uri | undefined {
    if (uri.scheme !== "file" || !isWithinRepo(this.repoRoot, uri.fsPath)) {
      return undefined;
    }
    const relPath = toPosixRelPath(this.repoRoot, uri.fsPath);
    if (
      relPath === ".ord" ||
      relPath.startsWith(".ord/") ||
      relPath === ".git" ||
      relPath.startsWith(".git/")
    ) {
      return undefined;
    }
    return this.vscodeApi.Uri.from({
      scheme: REV_SCHEME,
      path: `/${relPath}`,
      query: `rev=@-&repo=${encodeURIComponent(this.repoRoot)}`,
    });
  }

  public getInputBoxMessage(): string {
    return this.sourceControl.inputBox.value.trim();
  }

  public clearInputBox(): void {
    this.sourceControl.inputBox.value = "";
  }

  public async refresh(): Promise<void> {
    if (this.disposed) {
      return;
    }
    const seq = ++this.refreshSeq;
    this.abortInflightRefreshes();

    const client = this.getClient();
    if (!client) {
      this.changesGroup.resourceStates = [];
      this.conflictsGroup.resourceStates = [];
      this.sourceControl.count = 0;
      this.sourceControl.statusBarCommands = [];
      this.onStatusUpdated?.(this.repoRoot, undefined);
      return;
    }
    const controller = new AbortController();
    this.inflightControllers.add(controller);
    try {
      const status = await client.status({ signal: controller.signal });
      if (
        this.disposed ||
        controller.signal.aborted ||
        seq !== this.refreshSeq
      ) {
        return;
      }
      this.changesGroup.resourceStates = status.changes.map((c) =>
        this.toChangeState(c)
      );
      this.conflictsGroup.resourceStates = status.conflicts.map((c) =>
        this.toConflictState(c)
      );
      this.sourceControl.count =
        status.changes.length + status.conflicts.length;

      const changeLabel =
        status.working_copy_prefix || status.working_copy.slice(0, 8);
      const branchSuffix = status.git?.head?.branch
        ? ` (${status.git.head.branch})`
        : "";
      const statusBarCommands: vscode.Command[] = [
        {
          command: "ordinality.switch",
          title: `$(git-commit) @ ${changeLabel}${branchSuffix}`,
          tooltip: `Ordinality working copy ${status.working_copy} — click to switch branch or revision`,
          arguments: [this.repoRoot],
        },
        {
          command: "ordinality.remoteMenu",
          title: "$(sync) Git Sync",
          tooltip: "Ordinality: Sync with Git remote (Sync / Fetch / Pull / Push / Colocate)",
          arguments: [this.repoRoot],
        },
      ];
      if (status.conflicts.length > 0) {
        const count = status.conflicts.length;
        statusBarCommands.push({
          command: "ordinality.resolveConflict",
          title: `$(warning) ${count} Conflict${count === 1 ? "" : "s"}`,
          tooltip: `${count} unresolved conflict${count === 1 ? "" : "s"} — click to resolve`,
          arguments: [undefined, undefined, this.repoRoot],
        });
      }
      this.sourceControl.statusBarCommands = statusBarCommands;
      this.historyProvider.refresh();
      this.onStatusUpdated?.(this.repoRoot, status);
    } catch (err: unknown) {
      if (
        this.disposed ||
        controller.signal.aborted ||
        seq !== this.refreshSeq ||
        isAbortError(err)
      ) {
        return;
      }
      this.changesGroup.resourceStates = [];
      this.conflictsGroup.resourceStates = [];
      this.sourceControl.count = 0;
      this.sourceControl.statusBarCommands = [
        this.buildStatusErrorCommand(err),
      ];
      this.onStatusUpdated?.(this.repoRoot, undefined);
    } finally {
      this.inflightControllers.delete(controller);
    }
  }

  private abortInflightRefreshes(): void {
    for (const controller of this.inflightControllers) {
      controller.abort();
    }
    this.inflightControllers.clear();
  }

  private buildStatusErrorCommand(err: unknown): vscode.Command {
    const summary = formatStatusErrorSummary(err);
    return {
      command: "ordinality.refresh",
      title: "$(error) Ordinality: Error",
      tooltip: `Ordinality status failed: ${summary} — click to retry refresh`,
    };
  }

  private toChangeState(change: StatusChange): vscode.SourceControlResourceState {
    const absPath = path.join(this.repoRoot, change.path);
    const resourceUri = this.vscodeApi.Uri.file(absPath);
    return {
      resourceUri,
      decorations: {
        strikeThrough: change.kind === "deleted",
        tooltip: `${change.kind}: ${change.path}`,
      },
      command: {
        command: "ordinality.openDiff",
        title: "Open Diff",
        arguments: [absPath, change.path, this.repoRoot, change.kind],
      },
    };
  }

  private toConflictState(
    conflict: StatusConflict
  ): vscode.SourceControlResourceState {
    const absPath = path.join(this.repoRoot, conflict.path);
    const resourceUri = this.vscodeApi.Uri.file(absPath);
    return {
      resourceUri,
      decorations: {
        tooltip: `conflict (${conflict.kind}): ${conflict.path}`,
      },
      command: {
        command: "vscode.open",
        title: "Open Conflicted File",
        arguments: [resourceUri],
      },
    };
  }

  public dispose(): void {
    this.disposed = true;
    this.refreshSeq += 1;
    this.pendingRepoStateChange = false;
    this.abortInflightRefreshes();
    if (this.refreshTimer) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = undefined;
    }
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables.length = 0;
  }
}

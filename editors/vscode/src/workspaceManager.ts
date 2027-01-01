import * as fs from "node:fs";
import * as path from "node:path";
import type * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { OrdinalityScmProvider } from "./scmProvider";
import { StatusData } from "./types";

export interface ManagedOrdRepo {
  readonly root: string;
  readonly name: string;
  readonly scm?: OrdinalityScmProvider;
}

export type RepoResolutionResult =
  | { status: "ready"; repoRoot: string }
  | { status: "no-repo" }
  | { status: "cancelled" };

export interface RepoOwnedItem {
  readonly repoRoot?: string;
}

export type RepoTargetHint =
  | string
  | vscode.SourceControl
  | vscode.Uri
  | RepoOwnedItem;

export interface WorkspaceRefreshCallbacks {
  onWorkingCopyChanged?: (repoRoot: string) => void;
  onRepoStateChanged?: (repoRoot: string) => void;
  onActiveRepoChanged?: (repoRoot: string | undefined) => void;
  onWorkspaceFoldersChanged?: () => void;
  onStatusUpdated?: (repoRoot: string, status: StatusData | undefined) => void;
  onRepoRemoved?: (repoRoot: string) => void;
}

export function findOrdRepoRoot(startDir: string): string | undefined {
  let current = path.resolve(startDir);
  while (true) {
    try {
      if (fs.existsSync(path.join(current, ".ord"))) {
        return current;
      }
    } catch {
      return undefined;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return undefined;
    }
    current = parent;
  }
}

export function findGitRepoRoot(startDir: string): string | undefined {
  let current = path.resolve(startDir);
  while (true) {
    try {
      if (fs.existsSync(path.join(current, ".git"))) {
        return current;
      }
    } catch {
      return undefined;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return undefined;
    }
    current = parent;
  }
}

export class WorkspaceManager implements vscode.Disposable {
  private readonly vscodeApi: typeof vscode;
  private readonly createClientImpl: (repoDir: string) => OrdClient | undefined;
  private readonly refreshCallbacks: WorkspaceRefreshCallbacks;
  private readonly repos = new Map<string, ManagedOrdRepo>();
  private readonly ordWatchers = new Map<string, vscode.Disposable[]>();
  private readonly disposables: vscode.Disposable[] = [];
  private activeRepoRoot?: string;
  private lastHasRepo?: boolean;

  constructor(
    vscodeApi: typeof vscode,
    createClientImpl: (repoDir: string) => OrdClient | undefined,
    onRefresh: WorkspaceRefreshCallbacks | (() => void)
  ) {
    this.vscodeApi = vscodeApi;
    this.createClientImpl = createClientImpl;
    this.refreshCallbacks =
      typeof onRefresh === "function"
        ? {
            onWorkingCopyChanged: () => onRefresh(),
            onRepoStateChanged: () => onRefresh(),
            onActiveRepoChanged: () => onRefresh(),
            onWorkspaceFoldersChanged: () => onRefresh(),
          }
        : onRefresh;

    this.syncWorkspaceFolders();

    if (typeof vscodeApi.workspace.onDidChangeWorkspaceFolders === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidChangeWorkspaceFolders(() => {
          this.syncWorkspaceFolders();
          this.refreshCallbacks.onWorkspaceFoldersChanged?.();
        })
      );
    }

    if (typeof vscodeApi.window.onDidChangeActiveTextEditor === "function") {
      this.disposables.push(
        vscodeApi.window.onDidChangeActiveTextEditor((editor) => {
          if (!editor) {
            return;
          }
          const matched = this.getRepoRootForUri(editor.document.uri);
          if (matched && matched !== this.activeRepoRoot) {
            this.activeRepoRoot = matched;
            this.refreshCallbacks.onActiveRepoChanged?.(matched);
          }
        })
      );
    }
  }

  public syncWorkspaceFolders(): boolean {
    const folders = this.vscodeApi.workspace.workspaceFolders ?? [];
    const discovered = new Map<string, string>();
    for (const folder of folders) {
      const folderPath = folder.uri.fsPath;
      const repoRoot = findOrdRepoRoot(folderPath);
      if (repoRoot && !discovered.has(repoRoot)) {
        discovered.set(repoRoot, folder.name || path.basename(repoRoot));
      }
    }

    let changed = false;

    // Dispose providers for removed workspace folders.
    for (const [root, managed] of this.repos.entries()) {
      if (!discovered.has(root)) {
        managed.scm?.dispose();
        this.repos.delete(root);
        changed = true;
        this.refreshCallbacks.onRepoRemoved?.(root);
      }
    }

    // Register providers for newly discovered .ord repositories.
    const hasScmApi =
      typeof this.vscodeApi.scm?.createSourceControl === "function";
    for (const [root, name] of discovered.entries()) {
      if (!this.repos.has(root)) {
        const scm = hasScmApi
          ? new OrdinalityScmProvider(
              this.vscodeApi,
              root,
              name,
              () => this.createClient(root),
              (changedRoot, repoStateChanged) => {
                if (repoStateChanged) {
                  if (this.refreshCallbacks.onRepoStateChanged) {
                    this.refreshCallbacks.onRepoStateChanged(changedRoot);
                  } else {
                    this.refreshCallbacks.onWorkingCopyChanged?.(changedRoot);
                  }
                } else {
                  this.refreshCallbacks.onWorkingCopyChanged?.(changedRoot);
                }
              },
              (statusRoot, status) => {
                this.refreshCallbacks.onStatusUpdated?.(statusRoot, status);
              }
            )
          : undefined;
        this.repos.set(root, { root, name, scm });
        changed = true;
        void scm?.refresh();
      }
    }

    if (this.activeRepoRoot && !this.repos.has(this.activeRepoRoot)) {
      this.activeRepoRoot = undefined;
    }
    if (!this.activeRepoRoot) {
      const first = this.repos.keys().next();
      if (!first.done) {
        this.activeRepoRoot = first.value;
      }
    }

    const hasRepo = this.repos.size > 0;
    if (
      hasRepo !== this.lastHasRepo &&
      typeof this.vscodeApi.commands?.executeCommand === "function"
    ) {
      this.lastHasRepo = hasRepo;
      void this.vscodeApi.commands.executeCommand(
        "setContext",
        "ordinality.hasRepo",
        hasRepo
      );
    }

    this.syncOrdDiscoveryWatchers(folders);
    return changed;
  }

  private syncOrdDiscoveryWatchers(
    folders: readonly vscode.WorkspaceFolder[]
  ): void {
    const uninitializedPaths = new Set<string>();
    for (const folder of folders) {
      const folderPath = folder.uri?.fsPath;
      if (folderPath && !findOrdRepoRoot(folderPath)) {
        uninitializedPaths.add(path.resolve(folderPath));
      }
    }

    for (const [watchedPath, subs] of this.ordWatchers.entries()) {
      if (!uninitializedPaths.has(watchedPath)) {
        for (const sub of subs) {
          sub.dispose();
        }
        this.ordWatchers.delete(watchedPath);
      }
    }

    if (typeof this.vscodeApi.workspace.createFileSystemWatcher !== "function") {
      return;
    }

    for (const folderPath of uninitializedPaths) {
      if (this.ordWatchers.has(folderPath)) {
        continue;
      }
      const pattern =
        typeof this.vscodeApi.RelativePattern === "function"
          ? new this.vscodeApi.RelativePattern(folderPath, ".ord")
          : ".ord";
      const watcher = this.vscodeApi.workspace.createFileSystemWatcher(pattern);
      const handleChange = (): void => {
        if (this.syncWorkspaceFolders()) {
          this.refreshCallbacks.onWorkspaceFoldersChanged?.();
        }
      };
      this.ordWatchers.set(folderPath, [
        watcher,
        watcher.onDidCreate(handleChange),
        watcher.onDidDelete(handleChange),
        watcher.onDidChange(handleChange),
      ]);
    }
  }

  public getManagedRepos(): ManagedOrdRepo[] {
    return Array.from(this.repos.values());
  }

  public getScmProvider(repoRoot: string): OrdinalityScmProvider | undefined {
    return this.repos.get(path.resolve(repoRoot))?.scm;
  }

  public getActiveRepoRoot(): string | undefined {
    const activeEditorUri = this.vscodeApi.window.activeTextEditor?.document.uri;
    if (activeEditorUri) {
      const editorRepo = this.getRepoRootForUri(activeEditorUri);
      if (editorRepo) {
        this.activeRepoRoot = editorRepo;
        return editorRepo;
      }
    }
    if (this.activeRepoRoot && this.repos.has(this.activeRepoRoot)) {
      return this.activeRepoRoot;
    }
    const first = this.repos.keys().next();
    if (!first.done) {
      return first.value;
    }
    return undefined;
  }

  public getRepoRootForUri(uri?: vscode.Uri): string | undefined {
    if (!uri?.fsPath) {
      return undefined;
    }
    const target = path.resolve(uri.fsPath);
    let best: string | undefined;
    for (const root of this.repos.keys()) {
      const rel = path.relative(root, target);
      if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
        if (!best || root.length > best.length) {
          best = root;
        }
      }
    }
    if (best) {
      return best;
    }
    if (typeof this.vscodeApi.workspace.getWorkspaceFolder === "function") {
      const folder = this.vscodeApi.workspace.getWorkspaceFolder(uri);
      if (folder?.uri?.fsPath) {
        const found = findOrdRepoRoot(folder.uri.fsPath);
        if (found) {
          const rel = path.relative(found, target);
          if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
            return found;
          }
        }
      }
    }
    return undefined;
  }

  public async resolveTargetRepoRootDetailed(
    hint?: RepoTargetHint
  ): Promise<RepoResolutionResult> {
    if (typeof hint === "string" && hint.trim().length > 0) {
      const resolved = path.resolve(hint);
      return {
        status: "ready",
        repoRoot: this.repos.has(resolved) ? resolved : hint,
      };
    }
    if (hint && typeof hint === "object") {
      if (
        "repoRoot" in hint &&
        typeof hint.repoRoot === "string" &&
        hint.repoRoot.trim().length > 0
      ) {
        const resolved = path.resolve(hint.repoRoot);
        return {
          status: "ready",
          repoRoot: this.repos.has(resolved) ? resolved : hint.repoRoot,
        };
      }
      if ("rootUri" in hint && hint.rootUri?.fsPath) {
        return { status: "ready", repoRoot: path.resolve(hint.rootUri.fsPath) };
      }
      if ("fsPath" in hint && typeof hint.fsPath === "string") {
        const found = this.getRepoRootForUri(hint) ?? this.getActiveRepoRoot();
        return found
          ? { status: "ready", repoRoot: found }
          : { status: "no-repo" };
      }
    }

    const managed = this.getManagedRepos();
    if (managed.length === 0) {
      return { status: "no-repo" };
    }
    if (managed.length === 1) {
      return { status: "ready", repoRoot: managed[0].root };
    }

    const active = this.getActiveRepoRoot();
    if (typeof this.vscodeApi.window.showQuickPick === "function") {
      const picked = await this.vscodeApi.window.showQuickPick(
        managed.map((r) => ({
          label: r.name,
          description: r.root === active ? "(active)" : r.root,
          detail: r.root,
          root: r.root,
        })),
        { placeHolder: "Select Ordinality repository" }
      );
      return picked
        ? { status: "ready", repoRoot: picked.root }
        : { status: "cancelled" };
    }
    return active
      ? { status: "ready", repoRoot: active }
      : { status: "no-repo" };
  }

  public async resolveTargetRepoRoot(
    hint?: RepoTargetHint
  ): Promise<string | undefined> {
    const result = await this.resolveTargetRepoRootDetailed(hint);
    return result.status === "ready" ? result.repoRoot : undefined;
  }

  public createClient(repoRoot?: string): OrdClient | undefined {
    const targetRoot = repoRoot ?? this.getActiveRepoRoot();
    if (!targetRoot) {
      return undefined;
    }
    return this.createClientImpl(targetRoot);
  }

  public async refreshScm(repoRoot?: string): Promise<void> {
    if (repoRoot) {
      await this.getScmProvider(repoRoot)?.refresh();
      return;
    }
    await this.refreshAllScm();
  }

  public async refreshAllScm(): Promise<void> {
    await Promise.all(
      Array.from(this.repos.values()).map((r) => r.scm?.refresh())
    );
  }

  public dispose(): void {
    for (const managed of this.repos.values()) {
      managed.scm?.dispose();
    }
    this.repos.clear();
    for (const subs of this.ordWatchers.values()) {
      for (const sub of subs) {
        sub.dispose();
      }
    }
    this.ordWatchers.clear();
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables.length = 0;
  }
}

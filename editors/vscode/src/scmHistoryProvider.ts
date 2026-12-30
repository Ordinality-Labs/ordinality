import type * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { REV_SCHEME } from "./providers";
import { LogRevision } from "./types";

const DEFAULT_HISTORY_LIMIT = 50;

function shortId(id: string, len = 8): string {
  const colonIdx = id.indexOf(":");
  const body = colonIdx >= 0 ? id.slice(colonIdx + 1) : id;
  return body.length > len ? body.slice(0, len) : body;
}

function normalizeTimestampMs(epochTime?: number | null, fallbackIso?: string): number {
  if (typeof epochTime === "number" && Number.isFinite(epochTime) && epochTime > 0) {
    return epochTime >= 1_000_000_000 && epochTime < 100_000_000_000
      ? epochTime * 1000
      : epochTime;
  }
  if (fallbackIso) {
    const parsed = Date.parse(fallbackIso);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return 0;
}

export interface SourceControlHistoryItemRef {
  readonly id: string;
  readonly name: string;
  readonly revision?: string;
  readonly description?: string;
  readonly icon?: vscode.ThemeIcon;
  readonly color?: vscode.ThemeColor;
}

export interface SourceControlHistoryItem {
  readonly id: string;
  readonly parentIds: string[];
  readonly subject: string;
  readonly message: string;
  readonly displayId: string;
  readonly author?: string;
  readonly timestamp?: number;
  readonly icon?: vscode.ThemeIcon;
  readonly references?: SourceControlHistoryItemRef[];
  readonly tooltip?: string;
}

export interface SourceControlHistoryItemChange {
  readonly uri: vscode.Uri;
  readonly originalUri?: vscode.Uri;
  readonly modifiedUri?: vscode.Uri;
  readonly renameUri?: vscode.Uri;
}

export interface SourceControlHistoryOptions {
  readonly cursor?: string;
  readonly limit?: number | { id?: string };
  readonly historyItemRefs?: string[];
}

export interface SourceControlHistoryProvider {
  readonly onDidChangeCurrentHistoryItemRefs: vscode.Event<void>;
  readonly onDidChangeHistoryItemRefs: vscode.Event<{
    readonly added: readonly SourceControlHistoryItemRef[];
    readonly modified: readonly SourceControlHistoryItemRef[];
    readonly removed: readonly SourceControlHistoryItemRef[];
  }>;
  readonly currentHistoryItemRef?: SourceControlHistoryItemRef;
  provideHistoryItemRefs(
    historyItemRefs?: string[],
    token?: vscode.CancellationToken
  ): Promise<SourceControlHistoryItemRef[]>;
  provideHistoryItems(
    options: SourceControlHistoryOptions,
    token?: vscode.CancellationToken
  ): Promise<SourceControlHistoryItem[]>;
  provideHistoryItemChanges(
    historyItemId: string,
    historyItemParentId?: string
  ): Promise<SourceControlHistoryItemChange[]>;
}

export type SourceControlWithHistory = vscode.SourceControl & {
  historyProvider?: SourceControlHistoryProvider;
};

export class OrdinalityScmHistoryProvider
  implements SourceControlHistoryProvider, vscode.Disposable
{
  private readonly vscodeApi: typeof vscode;
  private readonly repoRoot: string;
  private readonly getClient: () => OrdClient | undefined;
  private readonly onDidChangeCurrentEmitter: vscode.EventEmitter<void>;
  private readonly onDidChangeRefsEmitter: vscode.EventEmitter<{
    readonly added: readonly SourceControlHistoryItemRef[];
    readonly modified: readonly SourceControlHistoryItemRef[];
    readonly removed: readonly SourceControlHistoryItemRef[];
  }>;
  public readonly onDidChangeCurrentHistoryItemRefs: vscode.Event<void>;
  public readonly onDidChangeHistoryItemRefs: vscode.Event<{
    readonly added: readonly SourceControlHistoryItemRef[];
    readonly modified: readonly SourceControlHistoryItemRef[];
    readonly removed: readonly SourceControlHistoryItemRef[];
  }>;
  public currentHistoryItemRef?: SourceControlHistoryItemRef;
  private lastRefs = new Map<string, SourceControlHistoryItemRef>();

  constructor(
    vscodeApi: typeof vscode,
    repoRoot: string,
    getClient: () => OrdClient | undefined
  ) {
    this.vscodeApi = vscodeApi;
    this.repoRoot = repoRoot;
    this.getClient = getClient;
    this.onDidChangeCurrentEmitter = new vscodeApi.EventEmitter<void>();
    this.onDidChangeRefsEmitter = new vscodeApi.EventEmitter<{
      readonly added: readonly SourceControlHistoryItemRef[];
      readonly modified: readonly SourceControlHistoryItemRef[];
      readonly removed: readonly SourceControlHistoryItemRef[];
    }>();
    this.onDidChangeCurrentHistoryItemRefs =
      this.onDidChangeCurrentEmitter.event;
    this.onDidChangeHistoryItemRefs = this.onDidChangeRefsEmitter.event;
  }

  public refresh(): void {
    this.onDidChangeCurrentEmitter.fire();
    const modified = Array.from(this.lastRefs.values());
    this.onDidChangeRefsEmitter.fire({ added: [], modified, removed: [] });
  }

  public async provideHistoryItemRefs(
    historyItemRefs?: string[],
    token?: vscode.CancellationToken
  ): Promise<SourceControlHistoryItemRef[]> {
    if (!this.vscodeApi.workspace.isTrusted) {
      return [];
    }
    const client = this.getClient();
    if (!client) {
      return [];
    }
    const controller = new AbortController();
    const cancelSub = token?.onCancellationRequested?.(() => controller.abort());
    try {
      const log = await client.log({
        all: true,
        limit: DEFAULT_HISTORY_LIMIT,
        signal: controller.signal,
      });
      if (token?.isCancellationRequested) {
        return [];
      }

      const refs: SourceControlHistoryItemRef[] = [];
      const seen = new Set<string>();
      const pushRef = (ref: SourceControlHistoryItemRef): void => {
        if (!seen.has(ref.id)) {
          seen.add(ref.id);
          refs.push(ref);
        }
      };

      const makeIcon = (id: string): vscode.ThemeIcon | undefined =>
        typeof this.vscodeApi.ThemeIcon === "function"
          ? new this.vscodeApi.ThemeIcon(id)
          : undefined;

      for (const rev of log.revisions) {
        if (rev.working_copy) {
          const wcRef: SourceControlHistoryItemRef = {
            id: "refs/ordinality/working-copy",
            name: rev.branches[0] ? `@ (${rev.branches[0]})` : "@",
            revision: rev.revision,
            description: shortId(rev.change_id, 8),
            icon: makeIcon("target"),
          };
          this.currentHistoryItemRef = wcRef;
          pushRef(wcRef);
        }
        for (const branch of rev.branches) {
          pushRef({
            id: `refs/heads/${branch}`,
            name: branch,
            revision: rev.revision,
            description: shortId(rev.change_id, 8),
            icon: makeIcon("git-branch"),
          });
        }
        for (const remote of rev.remotes) {
          pushRef({
            id: `refs/remotes/${remote}`,
            name: remote,
            revision: rev.revision,
            description: shortId(rev.change_id, 8),
            icon: makeIcon("cloud"),
          });
        }
        for (const tag of rev.tags) {
          pushRef({
            id: `refs/tags/${tag}`,
            name: tag,
            revision: rev.revision,
            description: shortId(rev.change_id, 8),
            icon: makeIcon("tag"),
          });
        }
      }

      this.lastRefs = new Map(refs.map((r) => [r.id, r]));
      if (historyItemRefs && historyItemRefs.length > 0) {
        const filterSet = new Set(historyItemRefs);
        return refs.filter((r) => filterSet.has(r.id) || filterSet.has(r.name));
      }
      return refs;
    } catch {
      return [];
    } finally {
      cancelSub?.dispose?.();
    }
  }

  public async provideHistoryItems(
    options: SourceControlHistoryOptions,
    token?: vscode.CancellationToken
  ): Promise<SourceControlHistoryItem[]> {
    if (!this.vscodeApi.workspace.isTrusted) {
      return [];
    }
    const client = this.getClient();
    if (!client) {
      return [];
    }

    const limit =
      typeof options?.limit === "number" && options.limit > 0
        ? options.limit
        : DEFAULT_HISTORY_LIMIT;
    const cursor = options?.cursor;
    const controller = new AbortController();
    const cancelSub = token?.onCancellationRequested?.(() => controller.abort());
    try {
      const log = await client.log({
        all: !cursor,
        revision: cursor ? `::${cursor}-` : undefined,
        limit,
        signal: controller.signal,
      });
      if (token?.isCancellationRequested) {
        return [];
      }
      return log.revisions.map((rev) => this.toHistoryItem(rev));
    } catch {
      return [];
    } finally {
      cancelSub?.dispose?.();
    }
  }

  public async provideHistoryItemChanges(
    historyItemId: string,
    historyItemParentId?: string
  ): Promise<SourceControlHistoryItemChange[]> {
    if (!this.vscodeApi.workspace.isTrusted) {
      return [];
    }
    const client = this.getClient();
    if (!client) {
      return [];
    }
    try {
      const shown = await client.show(historyItemId, { stat: true });
      const fromRev = historyItemParentId ?? shown.from ?? undefined;
      const toRev = shown.to || historyItemId;
      const repoParam = `&repo=${encodeURIComponent(this.repoRoot)}`;

      return (shown.files ?? []).map((file) => {
        const isAdded = file.change === "added" || !fromRev;
        const isDeleted = file.change === "deleted";
        const leftPath = file.old_path ?? file.path;

        const originalUri = isAdded
          ? this.vscodeApi.Uri.from({
              scheme: REV_SCHEME,
              path: `/${leftPath}`,
              query: `empty=1${repoParam}`,
            })
          : this.vscodeApi.Uri.from({
              scheme: REV_SCHEME,
              path: `/${leftPath}`,
              query: `rev=${encodeURIComponent(fromRev)}${repoParam}`,
            });

        const modifiedUri = isDeleted
          ? this.vscodeApi.Uri.from({
              scheme: REV_SCHEME,
              path: `/${file.path}`,
              query: `empty=1${repoParam}`,
            })
          : this.vscodeApi.Uri.from({
              scheme: REV_SCHEME,
              path: `/${file.path}`,
              query: `rev=${encodeURIComponent(toRev)}${repoParam}`,
            });

        const renameUri = file.old_path
          ? this.vscodeApi.Uri.from({
              scheme: REV_SCHEME,
              path: `/${file.old_path}`,
              query: fromRev
                ? `rev=${encodeURIComponent(fromRev)}${repoParam}`
                : `empty=1${repoParam}`,
            })
          : undefined;

        return {
          uri: modifiedUri,
          originalUri,
          modifiedUri,
          renameUri,
        };
      });
    } catch {
      return [];
    }
  }

  private toHistoryItem(revision: LogRevision): SourceControlHistoryItem {
    const firstLine =
      revision.description.split(/\r?\n/)[0]?.trim() || "(no description)";
    const parentIds =
      revision.effective_parents && revision.effective_parents.length > 0
        ? [...revision.effective_parents]
        : [...revision.parents];
    const makeIcon = (id: string): vscode.ThemeIcon | undefined =>
      typeof this.vscodeApi.ThemeIcon === "function"
        ? new this.vscodeApi.ThemeIcon(id)
        : undefined;

    const references: SourceControlHistoryItemRef[] = [];
    if (revision.working_copy) {
      references.push({
        id: "refs/ordinality/working-copy",
        name: "@",
        revision: revision.revision,
        icon: makeIcon("target"),
      });
    }
    for (const branch of revision.branches) {
      references.push({
        id: `refs/heads/${branch}`,
        name: branch,
        revision: revision.revision,
        icon: makeIcon("git-branch"),
      });
    }
    for (const remote of revision.remotes) {
      references.push({
        id: `refs/remotes/${remote}`,
        name: remote,
        revision: revision.revision,
        icon: makeIcon("cloud"),
      });
    }
    for (const tag of revision.tags) {
      references.push({
        id: `refs/tags/${tag}`,
        name: tag,
        revision: revision.revision,
        icon: makeIcon("tag"),
      });
    }
    if (revision.has_conflict) {
      references.push({
        id: `refs/ordinality/conflict/${revision.revision}`,
        name: "conflict",
        revision: revision.revision,
        icon: makeIcon("warning"),
      });
    }

    return {
      id: revision.revision,
      parentIds,
      subject: firstLine,
      message: revision.description || "(no description)",
      displayId: shortId(revision.change_id, 8),
      author: revision.signer,
      timestamp: normalizeTimestampMs(revision.time, revision.timestamp),
      icon: makeIcon(
        revision.has_conflict
          ? "error"
          : revision.working_copy
            ? "target"
            : "git-commit"
      ),
      references: references.length > 0 ? references : undefined,
      tooltip: [
        `Change ID: ${revision.change_id}`,
        `Revision:  ${revision.revision}`,
        `Signer:    ${revision.signer}`,
        `Time:      ${revision.timestamp}`,
        revision.agent_run ? `Agent Run: ${revision.agent_run}` : "",
        "",
        revision.description || "(no description)",
      ]
        .filter(Boolean)
        .join("\n"),
    };
  }

  public dispose(): void {
    this.onDidChangeCurrentEmitter.dispose();
    this.onDidChangeRefsEmitter.dispose();
  }
}

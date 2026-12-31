import * as path from "node:path";
import type * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { LogRevision } from "./types";

const DEFAULT_TIMELINE_PAGE_SIZE = 25;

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

function toPosixRelPath(repoRoot: string, fsPath: string): string | undefined {
  const rel = path.relative(repoRoot, fsPath);
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
    return undefined;
  }
  const posix = rel.split(path.sep).join("/");
  if (
    posix === ".ord" ||
    posix.startsWith(".ord/") ||
    posix === ".git" ||
    posix.startsWith(".git/")
  ) {
    return undefined;
  }
  return posix;
}

export class OrdinalityTimelineProvider
  implements vscode.TimelineProvider, vscode.Disposable
{
  private readonly vscodeApi: typeof vscode;
  private readonly getRepoRootForUri: (uri: vscode.Uri) => string | undefined;
  private readonly getClient: (repoRoot?: string) => OrdClient | undefined;
  private readonly onDidChangeEmitter: vscode.EventEmitter<
    vscode.Uri | vscode.Uri[] | undefined
  >;
  public readonly onDidChangeTimeline: vscode.Event<
    vscode.Uri | vscode.Uri[] | undefined
  >;

  constructor(
    vscodeApi: typeof vscode,
    getRepoRootForUri: (uri: vscode.Uri) => string | undefined,
    getClient: (repoRoot?: string) => OrdClient | undefined
  ) {
    this.vscodeApi = vscodeApi;
    this.getRepoRootForUri = getRepoRootForUri;
    this.getClient = getClient;
    this.onDidChangeEmitter = new vscodeApi.EventEmitter<
      vscode.Uri | vscode.Uri[] | undefined
    >();
    this.onDidChangeTimeline = this.onDidChangeEmitter.event;
  }

  public refresh(uri?: vscode.Uri | vscode.Uri[]): void {
    this.onDidChangeEmitter.fire(uri);
  }

  public async provideTimeline(
    uri: vscode.Uri,
    options: vscode.TimelineOptions,
    token?: vscode.CancellationToken
  ): Promise<vscode.Timeline> {
    if (!this.vscodeApi.workspace.isTrusted) {
      return { items: [] };
    }
    if (!uri || uri.scheme !== "file" || !uri.fsPath) {
      return { items: [] };
    }
    const repoRoot = this.getRepoRootForUri(uri);
    if (!repoRoot) {
      return { items: [] };
    }
    const relPath = toPosixRelPath(repoRoot, uri.fsPath);
    if (!relPath) {
      return { items: [] };
    }
    const client = this.getClient(repoRoot);
    if (!client) {
      return { items: [] };
    }

    const pageSize =
      typeof options?.limit === "number" && options.limit > 0
        ? options.limit
        : DEFAULT_TIMELINE_PAGE_SIZE;
    const cursor = options?.cursor;
    const controller = new AbortController();
    const cancelSub = token?.onCancellationRequested?.(() => {
      controller.abort();
    });

    try {
      const log = await client.log({
        paths: [relPath],
        follow: true,
        all: !cursor,
        revision: cursor ? `::${cursor}-` : undefined,
        limit: pageSize + 1,
        signal: controller.signal,
      });

      if (token?.isCancellationRequested) {
        return { items: [] };
      }

      const hasMore = log.revisions.length > pageSize;
      const pageRevisions = hasMore
        ? log.revisions.slice(0, pageSize)
        : log.revisions;
      const items = pageRevisions.map((rev) =>
        this.toTimelineItem(rev, repoRoot, relPath)
      );
      const nextCursor =
        hasMore && pageRevisions.length > 0
          ? pageRevisions[pageRevisions.length - 1].revision
          : undefined;
      return nextCursor ? { items, cursor: nextCursor } : { items };
    } catch {
      return { items: [] };
    } finally {
      cancelSub?.dispose?.();
    }
  }

  private toTimelineItem(
    revision: LogRevision,
    repoRoot: string,
    relPath: string
  ): vscode.TimelineItem {
    const firstLine =
      revision.description.split(/\r?\n/)[0]?.trim() || "(no description)";
    const timestamp = normalizeTimestampMs(revision.time, revision.timestamp);
    const TimelineItemCtor = this.vscodeApi.TimelineItem;
    const item: vscode.TimelineItem =
      typeof TimelineItemCtor === "function"
        ? new TimelineItemCtor(firstLine, timestamp)
        : ({
            label: firstLine,
            timestamp,
          } as vscode.TimelineItem);

    const changeShort = shortId(revision.change_id, 8);
    const refs = [...revision.branches, ...revision.tags];
    const refPart = refs.length > 0 ? ` [${refs.join(", ")}]` : "";
    const conflictPart = revision.has_conflict ? " [conflict]" : "";

    item.id = revision.revision;
    item.description = `${changeShort} · ${revision.signer}${refPart}${conflictPart}`;
    item.contextValue = "ordinalityTimelineItem";
    item.tooltip = [
      `Change ID: ${revision.change_id}`,
      `Revision:  ${revision.revision}`,
      `Signer:    ${revision.signer}`,
      `Time:      ${revision.timestamp}`,
      revision.agent_run ? `Agent Run: ${revision.agent_run}` : "",
      refs.length > 0 ? `Refs:      ${refs.join(", ")}` : "",
      "",
      revision.description || "(no description)",
    ]
      .filter(Boolean)
      .join("\n");

    if (typeof this.vscodeApi.ThemeIcon === "function") {
      item.iconPath = new this.vscodeApi.ThemeIcon(
        revision.has_conflict
          ? "error"
          : revision.working_copy
            ? "target"
            : "git-commit"
      );
    }

    const fromRev = revision.parents[0];
    item.command = {
      command: "ordinality.openRevisionFileDiff",
      title: "Open Revision File Diff",
      arguments: [repoRoot, fromRev, revision.revision, relPath],
    };
    return item;
  }

  public dispose(): void {
    this.onDidChangeEmitter.dispose();
  }
}

import * as path from "node:path";
import type * as vscode from "vscode";
import { StatusChange, StatusConflict, StatusData } from "./types";

interface DecorationRecord {
  readonly fsPath: string;
  readonly badge: string;
  readonly tooltip: string;
  readonly colorId: string;
  readonly propagate: boolean;
}

const CHANGE_KIND_DECORATIONS: Record<
  string,
  { badge: string; label: string; colorId: string }
> = {
  added: {
    badge: "A",
    label: "Added",
    colorId: "gitDecoration.addedResourceForeground",
  },
  modified: {
    badge: "M",
    label: "Modified",
    colorId: "gitDecoration.modifiedResourceForeground",
  },
  deleted: {
    badge: "D",
    label: "Deleted",
    colorId: "gitDecoration.deletedResourceForeground",
  },
  kind_changed: {
    badge: "T",
    label: "Type Changed",
    colorId: "gitDecoration.modifiedResourceForeground",
  },
};

const CONFLICT_BADGE = "!";
const CONFLICT_COLOR_ID = "gitDecoration.conflictingResourceForeground";

function normalizePathKey(fsPath: string): string {
  const resolved = path.resolve(fsPath);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function isWithinRoot(normalizedRoot: string, normalizedTarget: string): boolean {
  const rel = path.relative(normalizedRoot, normalizedTarget);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function recordsEqual(
  a: DecorationRecord | undefined,
  b: DecorationRecord | undefined
): boolean {
  if (a === b) {
    return true;
  }
  if (!a || !b) {
    return false;
  }
  return (
    a.badge === b.badge &&
    a.tooltip === b.tooltip &&
    a.colorId === b.colorId &&
    a.propagate === b.propagate
  );
}

function mapChangeToRecord(
  repoRoot: string,
  change: StatusChange
): { key: string; record: DecorationRecord } | undefined {
  if (!change.path) {
    return undefined;
  }
  const spec = CHANGE_KIND_DECORATIONS[change.kind];
  if (!spec) {
    return undefined;
  }
  const fsPath = path.resolve(repoRoot, change.path);
  return {
    key: normalizePathKey(fsPath),
    record: {
      fsPath,
      badge: spec.badge,
      tooltip: `Ordinality: ${spec.label}`,
      colorId: spec.colorId,
      propagate: true,
    },
  };
}

function mapConflictToRecord(
  repoRoot: string,
  conflict: StatusConflict
): { key: string; record: DecorationRecord } | undefined {
  if (!conflict.path) {
    return undefined;
  }
  const fsPath = path.resolve(repoRoot, conflict.path);
  const tooltip = conflict.kind
    ? `Ordinality: Conflict (${conflict.kind})`
    : "Ordinality: Conflict";
  return {
    key: normalizePathKey(fsPath),
    record: {
      fsPath,
      badge: CONFLICT_BADGE,
      tooltip,
      colorId: CONFLICT_COLOR_ID,
      propagate: true,
    },
  };
}

export class OrdinalityFileDecorationProvider
  implements vscode.FileDecorationProvider, vscode.Disposable
{
  private readonly vscodeApi: typeof vscode;
  private readonly onDidChangeEmitter: vscode.EventEmitter<
    vscode.Uri | vscode.Uri[] | undefined
  >;
  public readonly onDidChangeFileDecorations: vscode.Event<
    vscode.Uri | vscode.Uri[] | undefined
  >;
  private readonly repoDecorations = new Map<
    string,
    Map<string, DecorationRecord>
  >();
  private enabled: boolean;
  private disposed = false;

  constructor(vscodeApi: typeof vscode, enabled = true) {
    this.vscodeApi = vscodeApi;
    this.enabled = enabled;
    this.onDidChangeEmitter = new vscodeApi.EventEmitter<
      vscode.Uri | vscode.Uri[] | undefined
    >();
    this.onDidChangeFileDecorations = this.onDidChangeEmitter.event;
  }

  public isEnabled(): boolean {
    return this.enabled;
  }

  public setEnabled(enabled: boolean): void {
    if (this.disposed || this.enabled === enabled) {
      return;
    }
    this.enabled = enabled;
    const allUris = this.collectAllTrackedUris();
    if (allUris.length > 0) {
      this.onDidChangeEmitter.fire(allUris);
    }
  }

  public updateRepoStatus(
    repoRoot: string,
    status: StatusData | undefined
  ): void {
    if (this.disposed) {
      return;
    }
    const resolvedRoot = path.resolve(repoRoot);
    const repoKey = normalizePathKey(resolvedRoot);
    const previous =
      this.repoDecorations.get(repoKey) ?? new Map<string, DecorationRecord>();
    const next = new Map<string, DecorationRecord>();

    if (status) {
      for (const change of status.changes) {
        const mapped = mapChangeToRecord(resolvedRoot, change);
        if (mapped) {
          next.set(mapped.key, mapped.record);
        }
      }
      // Conflicts take precedence over working-copy changes for the same path.
      for (const conflict of status.conflicts) {
        const mapped = mapConflictToRecord(resolvedRoot, conflict);
        if (mapped) {
          next.set(mapped.key, mapped.record);
        }
      }
    }

    if (next.size > 0) {
      this.repoDecorations.set(repoKey, next);
    } else {
      this.repoDecorations.delete(repoKey);
    }

    if (!this.enabled) {
      return;
    }

    const changedUris = this.diffDecorationMaps(previous, next);
    if (changedUris.length > 0) {
      this.onDidChangeEmitter.fire(changedUris);
    }
  }

  public removeRepo(repoRoot: string): void {
    if (this.disposed) {
      return;
    }
    const repoKey = normalizePathKey(repoRoot);
    const previous = this.repoDecorations.get(repoKey);
    if (!previous) {
      return;
    }
    this.repoDecorations.delete(repoKey);
    if (!this.enabled || previous.size === 0) {
      return;
    }
    const removedUris = Array.from(previous.values()).map((entry) =>
      this.vscodeApi.Uri.file(entry.fsPath)
    );
    this.onDidChangeEmitter.fire(removedUris);
  }

  public provideFileDecoration(
    uri: vscode.Uri
  ): vscode.FileDecoration | undefined {
    if (this.disposed || !this.enabled) {
      return undefined;
    }
    if (uri.scheme !== "file" || !uri.fsPath) {
      return undefined;
    }
    const normalizedTarget = normalizePathKey(uri.fsPath);
    let bestRoot: string | undefined;
    let bestMap: Map<string, DecorationRecord> | undefined;
    for (const [repoKey, entries] of this.repoDecorations.entries()) {
      if (isWithinRoot(repoKey, normalizedTarget)) {
        if (!bestRoot || repoKey.length > bestRoot.length) {
          bestRoot = repoKey;
          bestMap = entries;
        }
      }
    }
    const record = bestMap?.get(normalizedTarget);
    if (!record) {
      return undefined;
    }
    const color =
      typeof this.vscodeApi.ThemeColor === "function"
        ? new this.vscodeApi.ThemeColor(record.colorId)
        : undefined;
    return {
      badge: record.badge,
      tooltip: record.tooltip,
      color,
      propagate: record.propagate,
    };
  }

  private diffDecorationMaps(
    previous: Map<string, DecorationRecord>,
    next: Map<string, DecorationRecord>
  ): vscode.Uri[] {
    const changed: vscode.Uri[] = [];
    for (const [key, prevRecord] of previous.entries()) {
      const nextRecord = next.get(key);
      if (!recordsEqual(prevRecord, nextRecord)) {
        changed.push(this.vscodeApi.Uri.file(prevRecord.fsPath));
      }
    }
    for (const [key, nextRecord] of next.entries()) {
      if (!previous.has(key)) {
        changed.push(this.vscodeApi.Uri.file(nextRecord.fsPath));
      }
    }
    return changed;
  }

  private collectAllTrackedUris(): vscode.Uri[] {
    const uris: vscode.Uri[] = [];
    for (const entries of this.repoDecorations.values()) {
      for (const record of entries.values()) {
        uris.push(this.vscodeApi.Uri.file(record.fsPath));
      }
    }
    return uris;
  }

  public dispose(): void {
    this.disposed = true;
    this.repoDecorations.clear();
    this.onDidChangeEmitter.dispose();
  }
}

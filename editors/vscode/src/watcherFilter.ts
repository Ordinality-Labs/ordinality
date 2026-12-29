import * as path from "node:path";
import type * as vscode from "vscode";

export const DEFAULT_IGNORED_DIRS: readonly string[] = [
  ".ord",
  ".git",
  "target",
  "node_modules",
];

function escapeRegexChar(ch: string): string {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function globToRegExp(pattern: string): RegExp {
  const normalized = pattern.replace(/\\/g, "/");
  let regex = "^";
  let i = 0;

  while (i < normalized.length) {
    if (normalized.startsWith("**/", i)) {
      regex += "(?:.*/)?";
      i += 3;
      continue;
    }
    if (normalized.startsWith("/**", i)) {
      regex += "(?:/.*)?";
      i += 3;
      continue;
    }
    if (normalized.startsWith("**", i)) {
      regex += ".*";
      i += 2;
      continue;
    }

    const ch = normalized[i];
    if (ch === "*") {
      regex += "[^/]*";
      i += 1;
    } else if (ch === "?") {
      regex += "[^/]";
      i += 1;
    } else if (ch === "{") {
      const closeIdx = normalized.indexOf("}", i + 1);
      if (closeIdx > i + 1) {
        const alternatives = normalized
          .slice(i + 1, closeIdx)
          .split(",")
          .map((alt) =>
            alt
              .split("")
              .map((c) => escapeRegexChar(c))
              .join("")
          );
        regex += `(?:${alternatives.join("|")})`;
        i = closeIdx + 1;
      } else {
        regex += escapeRegexChar(ch);
        i += 1;
      }
    } else {
      regex += escapeRegexChar(ch);
      i += 1;
    }
  }

  regex += "$";
  return new RegExp(regex);
}

function toRelativePosixPath(
  fsPath: string,
  workspaceRoots: readonly string[]
): string {
  const normalizedFs = fsPath.replace(/\\/g, "/");
  let bestRel: string | undefined;
  let bestRootLen = -1;

  for (const root of workspaceRoots) {
    if (!root) {
      continue;
    }
    const normalizedRoot = root.replace(/\\/g, "/").replace(/\/+$/, "");
    if (
      normalizedFs === normalizedRoot ||
      normalizedFs.startsWith(`${normalizedRoot}/`)
    ) {
      if (normalizedRoot.length > bestRootLen) {
        bestRootLen = normalizedRoot.length;
        bestRel =
          normalizedFs === normalizedRoot
            ? ""
            : normalizedFs.slice(normalizedRoot.length + 1);
      }
      continue;
    }

    const rel = path.relative(root, fsPath);
    if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
      if (root.length > bestRootLen) {
        bestRootLen = root.length;
        bestRel = rel.split(path.sep).join("/");
      }
    }
  }

  if (bestRel !== undefined) {
    return bestRel;
  }
  return normalizedFs.replace(/^\/+/, "");
}

export function isTargetedOrdStatePath(relPosix: string): boolean {
  const segments = relPosix.split("/").filter(Boolean);
  const ordIdx = segments.indexOf(".ord");
  if (ordIdx === -1) {
    return false;
  }
  for (let i = 0; i < ordIdx; i += 1) {
    if (DEFAULT_IGNORED_DIRS.includes(segments[i])) {
      return false;
    }
  }
  const rest = segments.slice(ordIdx + 1);
  if (rest.length === 1 && rest[0] === "oplog") {
    return true;
  }
  if (rest.length >= 2 && rest[0] === "runs") {
    const leaf = rest[rest.length - 1];
    if (
      leaf.endsWith(".lock") ||
      leaf.includes(".tmp") ||
      leaf.endsWith(".info")
    ) {
      return false;
    }
    return true;
  }
  return false;
}

export function shouldIgnoreWatcherPath(
  fsPath: string,
  workspaceRoots: readonly string[],
  watcherExclude?: Record<string, boolean>
): boolean {
  if (!fsPath) {
    return true;
  }

  const relPosix = toRelativePosixPath(fsPath, workspaceRoots);
  if (isTargetedOrdStatePath(relPosix)) {
    return false;
  }

  const segments = relPosix.split("/").filter(Boolean);
  for (const segment of segments) {
    if (DEFAULT_IGNORED_DIRS.includes(segment)) {
      return true;
    }
  }

  if (watcherExclude) {
    for (const [pattern, enabled] of Object.entries(watcherExclude)) {
      if (enabled !== true || !pattern.trim()) {
        continue;
      }
      const matcher = globToRegExp(pattern.trim());
      if (matcher.test(relPosix)) {
        return true;
      }
    }
  }

  return false;
}

export function getWatcherExcludeConfig(
  vscodeApi: typeof vscode,
  uri?: vscode.Uri
): Record<string, boolean> | undefined {
  if (typeof vscodeApi.workspace?.getConfiguration !== "function") {
    return undefined;
  }
  const filesConfig = vscodeApi.workspace.getConfiguration("files", uri);
  const excluded = filesConfig?.get?.<Record<string, boolean>>(
    "watcherExclude",
    {}
  );
  if (!excluded || typeof excluded !== "object") {
    return undefined;
  }
  return excluded;
}

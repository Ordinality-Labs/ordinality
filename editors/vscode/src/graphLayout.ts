import { LogRevision } from "./types";

export interface GraphEdge {
  readonly fromLane: number;
  readonly toLane: number;
  readonly colorIndex: number;
  readonly isMerge: boolean;
  readonly isEffective: boolean;
}

export interface GraphRow {
  readonly revision: LogRevision;
  readonly index: number;
  readonly lane: number;
  readonly colorIndex: number;
  /** Lanes occupied by vertical pass-through lines above this row. */
  readonly incomingLanes: readonly { lane: number; colorIndex: number }[];
  /** Edges connecting this row downward toward parent lanes in the next row. */
  readonly edges: readonly GraphEdge[];
  /** True when this revision has no parents (repository root / orphan). */
  readonly isRoot: boolean;
  /** True when this revision has multiple parents (merge commit). */
  readonly isMerge: boolean;
}

export interface GraphLayout {
  readonly rows: readonly GraphRow[];
  readonly maxLanes: number;
}

export interface GraphLayoutOptions {
  /**
   * When true (e.g. for a filtered subset of revisions), omit parents that are
   * not in `revisions` and prefer `effective_parents` whenever any direct
   * parent is missing so hidden commits never leave dangling pass-through lanes.
   */
  readonly pruneMissingParents?: boolean;
}

export interface CommitGraphFilter {
  readonly searchText?: string;
  readonly selectedRef?: string;
  readonly conflictsOnly?: boolean;
}

export function isFilterActive(filter?: CommitGraphFilter): boolean {
  if (!filter) {
    return false;
  }
  return Boolean(
    filter.conflictsOnly ||
      (filter.selectedRef && filter.selectedRef.length > 0) ||
      (filter.searchText && filter.searchText.trim().length > 0)
  );
}

function revisionHasRef(rev: LogRevision, refName: string): boolean {
  return (
    (rev.branches || []).includes(refName) ||
    (rev.remotes || []).includes(refName) ||
    (rev.tags || []).includes(refName)
  );
}

function collectReachableRevisionsForRef(
  allRevisions: readonly LogRevision[],
  byRev: ReadonlyMap<string, LogRevision>,
  selectedRef: string
): Set<string> {
  const reachable = new Set<string>();
  const queue: string[] = [];

  for (const rev of allRevisions) {
    if (revisionHasRef(rev, selectedRef) && !reachable.has(rev.revision)) {
      reachable.add(rev.revision);
      queue.push(rev.revision);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const revId = queue[head++];
    const rev = byRev.get(revId);
    if (!rev) {
      continue;
    }
    const nextParents =
      rev.parents && rev.parents.length > 0
        ? rev.parents
        : rev.effective_parents ?? [];
    for (const parentId of nextParents) {
      if (!reachable.has(parentId) && byRev.has(parentId)) {
        reachable.add(parentId);
        queue.push(parentId);
      }
    }
  }

  return reachable;
}

export function matchesCommitGraphFilter(
  rev: LogRevision,
  filter?: CommitGraphFilter,
  reachableRefRevisions?: ReadonlySet<string>
): boolean {
  if (!filter) {
    return true;
  }
  if (filter.conflictsOnly && !rev.has_conflict) {
    return false;
  }
  if (filter.selectedRef) {
    if (reachableRefRevisions !== undefined) {
      if (!reachableRefRevisions.has(rev.revision)) {
        return false;
      }
    } else if (!revisionHasRef(rev, filter.selectedRef)) {
      return false;
    }
  }
  const query = (filter.searchText ?? "").trim().toLowerCase();
  if (query) {
    const haystack = [
      rev.change_id,
      rev.revision,
      rev.description,
      rev.signer,
      ...(rev.branches || []),
      ...(rev.remotes || []),
      ...(rev.tags || []),
    ]
      .join(" ")
      .toLowerCase();
    if (!haystack.includes(query)) {
      return false;
    }
  }
  return true;
}

/**
 * Filters `allRevisions` (newest-first) according to `filter` and computes
 * `effective_parents` over the full cached DAG so intermediate hidden commits
 * are bridged cleanly without mutating the cached `LogRevision` objects.
 */
export function filterRevisionsForLayout(
  allRevisions: readonly LogRevision[],
  filter?: CommitGraphFilter
): LogRevision[] {
  if (!isFilterActive(filter)) {
    return [...allRevisions];
  }

  const byRev = new Map<string, LogRevision>(
    allRevisions.map((r) => [r.revision, r])
  );
  const reachableRefRevisions = filter?.selectedRef
    ? collectReachableRevisionsForRef(allRevisions, byRev, filter.selectedRef)
    : undefined;

  const matched = allRevisions.filter((rev) =>
    matchesCommitGraphFilter(rev, filter, reachableRefRevisions)
  );
  if (matched.length === 0) {
    return [];
  }

  const matchedSet = new Set(matched.map((r) => r.revision));

  const findNearestVisibleAncestors = (startParents: readonly string[]): string[] => {
    const result: string[] = [];
    const seenResult = new Set<string>();
    const visited = new Set<string>();
    const queue: string[] = [...startParents];

    let head = 0;
    while (head < queue.length) {
      const candidate = queue[head++];
      if (visited.has(candidate)) {
        continue;
      }
      visited.add(candidate);

      if (matchedSet.has(candidate)) {
        if (!seenResult.has(candidate)) {
          seenResult.add(candidate);
          result.push(candidate);
        }
        continue;
      }

      const hiddenRev = byRev.get(candidate);
      if (hiddenRev) {
        const nextParents =
          hiddenRev.parents && hiddenRev.parents.length > 0
            ? hiddenRev.parents
            : hiddenRev.effective_parents ?? [];
        for (const p of nextParents) {
          if (!visited.has(p)) {
            queue.push(p);
          }
        }
      }
    }

    return result;
  };

  return matched.map((rev) => {
    const directParents = rev.parents ?? [];
    const seedParents =
      directParents.length > 0 ? directParents : rev.effective_parents ?? [];
    const allDirectVisible =
      directParents.length > 0
        ? directParents.every((p) => matchedSet.has(p))
        : seedParents.every((p) => matchedSet.has(p));
    if (allDirectVisible) {
      return rev;
    }
    const effective = findNearestVisibleAncestors(seedParents);
    return {
      ...rev,
      effective_parents: effective,
    };
  });
}

interface ActiveLane {
  expectedRev: string;
  colorIndex: number;
}

/**
 * Computes a deterministic, top-down DAG lane layout from `LogRevision[]`
 * (newest-first as returned by `ord log --json`).
 *
 * Uses `parents` when present in the loaded set, falling back to
 * `effective_parents` when filtering or truncation elides intermediate commits.
 * Handles linear chains, branch forks, multi-parent merges, and multiple roots.
 */
export function computeGraphLayout(
  revisions: readonly LogRevision[],
  options?: GraphLayoutOptions
): GraphLayout {
  if (revisions.length === 0) {
    return { rows: [], maxLanes: 1 };
  }

  const pruneMissingParents = Boolean(options?.pruneMissingParents);
  const presentSet = new Set(revisions.map((r) => r.revision));
  const lanes: Array<ActiveLane | undefined> = [];
  let nextColor = 0;
  let maxLanes = 1;
  const rows: GraphRow[] = [];

  const allocateLane = (expectedRev: string, colorIndex?: number): number => {
    const color = colorIndex !== undefined ? colorIndex : nextColor++;
    const emptyIdx = lanes.findIndex((slot) => slot === undefined);
    if (emptyIdx >= 0) {
      lanes[emptyIdx] = { expectedRev, colorIndex: color };
      return emptyIdx;
    }
    lanes.push({ expectedRev, colorIndex: color });
    return lanes.length - 1;
  };

  for (let index = 0; index < revisions.length; index++) {
    const rev = revisions[index];

    // Snapshot incoming active lanes before placing this node.
    const incomingLanes: Array<{ lane: number; colorIndex: number }> = [];
    const matchingLaneIndices: number[] = [];
    for (let i = 0; i < lanes.length; i++) {
      const slot = lanes[i];
      if (slot) {
        incomingLanes.push({ lane: i, colorIndex: slot.colorIndex });
        if (slot.expectedRev === rev.revision) {
          matchingLaneIndices.push(i);
        }
      }
    }

    let nodeLane: number;
    let nodeColor: number;
    if (matchingLaneIndices.length > 0) {
      nodeLane = matchingLaneIndices[0];
      nodeColor = lanes[nodeLane]!.colorIndex;
    } else {
      nodeColor = nextColor++;
      nodeLane = allocateLane(rev.revision, nodeColor);
    }

    const edges: GraphEdge[] = [];

    // Collapse any duplicate lanes converging on this revision into nodeLane.
    for (let k = 1; k < matchingLaneIndices.length; k++) {
      const dupLane = matchingLaneIndices[k];
      const dupSlot = lanes[dupLane]!;
      edges.push({
        fromLane: dupLane,
        toLane: nodeLane,
        colorIndex: dupSlot.colorIndex,
        isMerge: true,
        isEffective: false,
      });
      lanes[dupLane] = undefined;
    }

    // Choose parent list: prefer direct parents if present in window,
    // otherwise fall back to effective_parents (e.g. filtered logs).
    const directParents = rev.parents ?? [];
    const directParentSet = new Set(directParents);
    const effectiveParents = rev.effective_parents ?? [];
    let resolvedParents: readonly string[];
    let useEffective = false;

    if (pruneMissingParents) {
      const allDirectVisible = directParents.every((p) => presentSet.has(p));
      if (allDirectVisible) {
        resolvedParents = directParents;
      } else if (effectiveParents.length > 0) {
        resolvedParents = effectiveParents.filter((p) => presentSet.has(p));
        useEffective = true;
      } else {
        resolvedParents = directParents.filter((p) => presentSet.has(p));
      }
    } else {
      const hasVisibleDirect = directParents.some((p) => presentSet.has(p));
      useEffective =
        !hasVisibleDirect &&
        effectiveParents.length > 0 &&
        (directParents.length === 0 ||
          effectiveParents.some((p) => presentSet.has(p)));
      resolvedParents = useEffective ? effectiveParents : directParents;
    }

    const isRoot = directParents.length === 0 && effectiveParents.length === 0;
    const isMerge = resolvedParents.length > 1;
    const isParentEffective = (parentRev: string): boolean =>
      useEffective && !directParentSet.has(parentRev);

    // Pass-through edges for unrelated active lanes.
    for (let i = 0; i < lanes.length; i++) {
      if (i === nodeLane) {
        continue;
      }
      const slot = lanes[i];
      if (slot) {
        edges.push({
          fromLane: i,
          toLane: i,
          colorIndex: slot.colorIndex,
          isMerge: false,
          isEffective: false,
        });
      }
    }

    if (resolvedParents.length === 0) {
      // Root commit (or pruned leaf in filtered view): terminate this lane.
      lanes[nodeLane] = undefined;
    } else {
      // First parent continues down nodeLane (unless another lane already expects it).
      const firstParent = resolvedParents[0];
      const existingFirstLane = lanes.findIndex(
        (slot, idx) => idx !== nodeLane && slot?.expectedRev === firstParent
      );
      if (existingFirstLane >= 0) {
        edges.push({
          fromLane: nodeLane,
          toLane: existingFirstLane,
          colorIndex: nodeColor,
          isMerge: false,
          isEffective: isParentEffective(firstParent),
        });
        lanes[nodeLane] = undefined;
      } else {
        lanes[nodeLane] = { expectedRev: firstParent, colorIndex: nodeColor };
        edges.push({
          fromLane: nodeLane,
          toLane: nodeLane,
          colorIndex: nodeColor,
          isMerge: false,
          isEffective: isParentEffective(firstParent),
        });
      }

      // Additional parents (merges) branch out to existing or newly allocated lanes.
      for (let pIdx = 1; pIdx < resolvedParents.length; pIdx++) {
        const parentRev = resolvedParents[pIdx];
        const existingLane = lanes.findIndex(
          (slot) => slot?.expectedRev === parentRev
        );
        if (existingLane >= 0) {
          edges.push({
            fromLane: nodeLane,
            toLane: existingLane,
            colorIndex: lanes[existingLane]!.colorIndex,
            isMerge: true,
            isEffective: isParentEffective(parentRev),
          });
        } else {
          const newLane = allocateLane(parentRev);
          edges.push({
            fromLane: nodeLane,
            toLane: newLane,
            colorIndex: lanes[newLane]!.colorIndex,
            isMerge: true,
            isEffective: isParentEffective(parentRev),
          });
        }
      }
    }

    // Trim trailing undefined slots so maxLanes stays compact.
    while (lanes.length > 0 && lanes[lanes.length - 1] === undefined) {
      lanes.pop();
    }

    const rowMaxLane = Math.max(
      nodeLane + 1,
      lanes.length,
      ...incomingLanes.map((l) => l.lane + 1),
      ...edges.map((e) => Math.max(e.fromLane, e.toLane) + 1)
    );
    if (rowMaxLane > maxLanes) {
      maxLanes = rowMaxLane;
    }

    rows.push({
      revision: rev,
      index,
      lane: nodeLane,
      colorIndex: nodeColor,
      incomingLanes,
      edges,
      isRoot,
      isMerge,
    });
  }

  return { rows, maxLanes };
}

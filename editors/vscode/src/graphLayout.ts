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
  revisions: readonly LogRevision[]
): GraphLayout {
  if (revisions.length === 0) {
    return { rows: [], maxLanes: 1 };
  }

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

    // Choose parent list: prefer direct parents if any are present in window,
    // otherwise fall back to effective_parents (e.g. path-filtered logs).
    const directParents = rev.parents ?? [];
    const effectiveParents = rev.effective_parents ?? [];
    const hasVisibleDirect = directParents.some((p) => presentSet.has(p));
    const useEffective =
      !hasVisibleDirect &&
      effectiveParents.length > 0 &&
      (directParents.length === 0 ||
        effectiveParents.some((p) => presentSet.has(p)));
    const resolvedParents = useEffective ? effectiveParents : directParents;
    const isRoot = directParents.length === 0 && effectiveParents.length === 0;
    const isMerge = resolvedParents.length > 1;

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
      // Root commit: terminate this lane.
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
          isEffective: useEffective,
        });
        lanes[nodeLane] = undefined;
      } else {
        lanes[nodeLane] = { expectedRev: firstParent, colorIndex: nodeColor };
        edges.push({
          fromLane: nodeLane,
          toLane: nodeLane,
          colorIndex: nodeColor,
          isMerge: false,
          isEffective: useEffective,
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
            isEffective: useEffective,
          });
        } else {
          const newLane = allocateLane(parentRev);
          edges.push({
            fromLane: nodeLane,
            toLane: newLane,
            colorIndex: lanes[newLane]!.colorIndex,
            isMerge: true,
            isEffective: useEffective,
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

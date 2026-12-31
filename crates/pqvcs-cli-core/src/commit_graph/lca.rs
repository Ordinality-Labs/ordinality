//! Generation-ordered lowest common ancestor (LCA) lookup on [`CommitGraphCache`].

use std::collections::{BinaryHeap, HashMap};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::CommitGraphCache;
use crate::error::CliError;

const FLAG_PARENT1: u8 = 0b0001;
const FLAG_PARENT2: u8 = 0b0010;
const FLAG_COMMON: u8 = FLAG_PARENT1 | FLAG_PARENT2;
const FLAG_STALE: u8 = 0b0100;
const FLAG_QUEUED: u8 = 0b1000;
const FLAG_PROP_MASK: u8 = FLAG_PARENT1 | FLAG_PARENT2 | FLAG_STALE;

impl CommitGraphCache {
    /// Computes all lowest common ancestors (maximal common ancestors) of `a`
    /// and `b`, sorted deterministically by digest bytes.
    ///
    /// Returns `[a]` immediately in `O(1)` when `a == b`.
    ///
    /// Incrementally ingests only unindexed revisions via
    /// [`Self::ingest_revisions`] and traverses the DAG using a max-heap
    /// ordered by topological generation number. Because every parent has a
    /// strictly smaller generation number than its children, each node's flags
    /// are final when popped. Common non-stale nodes are recorded as LCAs and
    /// propagate `STALE` to their ancestors; traversal stops as soon as no
    /// non-stale nodes remain in the priority queue.
    pub fn find_lcas(
        &mut self,
        store: &dyn ObjectStore,
        a: &ObjectId,
        b: &ObjectId,
        changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<Vec<ObjectId>, CliError> {
        if a == b {
            return Ok(vec![a.clone()]);
        }

        self.ingest_revisions(store, [a, b], changes)?;

        let &idx_a = self
            .index
            .get(a)
            .ok_or_else(|| KernelError::NotFound(a.clone()))?;
        let &idx_b = self
            .index
            .get(b)
            .ok_or_else(|| KernelError::NotFound(b.clone()))?;

        let gen_a = self
            .node(idx_a)
            .ok_or_else(|| KernelError::NotFound(a.clone()))?
            .generation;
        let gen_b = self
            .node(idx_b)
            .ok_or_else(|| KernelError::NotFound(b.clone()))?
            .generation;

        let mut flags: HashMap<u32, u8> = HashMap::new();
        let mut heap: BinaryHeap<(u64, u32)> = BinaryHeap::new();

        flags.insert(idx_a, FLAG_PARENT1 | FLAG_QUEUED);
        flags.insert(idx_b, FLAG_PARENT2 | FLAG_QUEUED);
        heap.push((gen_a, idx_a));
        heap.push((gen_b, idx_b));
        let mut non_stale_in_queue: usize = 2;

        let mut lca_indices: Vec<u32> = Vec::new();

        while non_stale_in_queue > 0 {
            let Some((_gen, cur_idx)) = heap.pop() else {
                break;
            };
            let cur_flags = flags.get(&cur_idx).copied().unwrap_or(0);
            let is_stale = (cur_flags & FLAG_STALE) != 0;
            if !is_stale {
                non_stale_in_queue = non_stale_in_queue.saturating_sub(1);
            }

            let is_common = (cur_flags & FLAG_COMMON) == FLAG_COMMON;
            let prop_flags = if is_common && !is_stale {
                lca_indices.push(cur_idx);
                (cur_flags & FLAG_PROP_MASK) | FLAG_STALE
            } else {
                cur_flags & FLAG_PROP_MASK
            };

            let Some(parents) = self.parent_indices(cur_idx) else {
                continue;
            };
            for &parent_idx in parents {
                let old = flags.get(&parent_idx).copied().unwrap_or(0);
                let new_prop = (old & FLAG_PROP_MASK) | prop_flags;
                if (old & FLAG_QUEUED) == 0 {
                    let Some(parent_node) = self.node(parent_idx) else {
                        continue;
                    };
                    flags.insert(parent_idx, new_prop | FLAG_QUEUED);
                    heap.push((parent_node.generation, parent_idx));
                    if (new_prop & FLAG_STALE) == 0 {
                        non_stale_in_queue = non_stale_in_queue.saturating_add(1);
                    }
                } else {
                    if (old & FLAG_STALE) == 0 && (new_prop & FLAG_STALE) != 0 {
                        non_stale_in_queue = non_stale_in_queue.saturating_sub(1);
                    }
                    flags.insert(parent_idx, new_prop | FLAG_QUEUED);
                }
            }
        }

        let mut lcas: Vec<ObjectId> = Vec::with_capacity(lca_indices.len());
        for idx in lca_indices {
            if let Some(node) = self.node(idx) {
                lcas.push(node.id.clone());
            }
        }
        lcas.sort_by(|x, y| x.digest().cmp(y.digest()));
        Ok(lcas)
    }
}

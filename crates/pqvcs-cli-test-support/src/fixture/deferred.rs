//! Deferred-checkpoint and batched setup helpers for [`super::Hist`].

use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::{record_batch_coalesced, CheckpointPolicy, PendingOp};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{Hist, Item};

struct StagedOp {
    op_type: u64,
    view: View,
    created: Vec<ObjectId>,
}

/// Builder for staging consecutive non-undo [`Hist`] setup operations into a
/// single store batch before committing them with [`CheckpointPolicy::Defer`].
pub struct DeferredBatch<'a> {
    hist: &'a Hist,
    store: &'a dyn ObjectStore,
    view: View,
    wc: Change,
    ops: Vec<StagedOp>,
}

impl DeferredBatch<'_> {
    /// Stages a snapshot (or, with `t`, a restore) giving the Tree of `items`.
    pub fn snapshot_as(&mut self, t: u64, items: &[(Vec<u8>, Item)]) {
        let tree = self.hist.tree_in(self.store, items);
        let next_wc = Change {
            predecessors: vec![self.view.working_copy.clone()],
            tree,
            time: SystemClock.now(),
            ..self.wc.clone()
        };
        let rev = Hist::put_in(self.store, &next_wc);
        let next_view = Hist::with_wc(&self.view, rev.clone());
        Hist::put_in(self.store, &next_view);
        self.view = next_view.clone();
        self.wc = next_wc;
        self.ops.push(StagedOp {
            op_type: t,
            view: next_view,
            created: vec![rev],
        });
    }

    /// Stages a snapshot giving the Tree of `items`.
    pub fn snapshot(&mut self, items: &[(Vec<u8>, Item)]) {
        self.snapshot_as(op_type::SNAPSHOT, items);
    }

    /// Stages a save: the described Revision and a new Working_Copy_Change.
    pub fn save(&mut self, message: &[u8]) {
        let tree = self.wc.tree.clone();
        let described_change = Change {
            predecessors: vec![self.view.working_copy.clone()],
            description: message.to_vec(),
            ..self.wc.clone()
        };
        let described = Hist::put_in(self.store, &described_change);
        let next_wc = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![described.clone()],
            predecessors: vec![],
            tree,
            description: vec![],
            time: 0,
        };
        let next = Hist::put_in(self.store, &next_wc);
        let next_view =
            View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
        Hist::put_in(self.store, &next_view);
        self.view = next_view.clone();
        self.wc = next_wc;
        self.ops.push(StagedOp {
            op_type: op_type::SAVE,
            view: next_view,
            created: vec![described, next],
        });
    }

    /// Stages a rescue: the View unchanged and a Rescue_Revision of `content`.
    pub fn rescue(&mut self, content: &[u8]) {
        let tree = self.hist.tree_in(
            self.store,
            &[(b"rescued".to_vec(), Item::File(content.to_vec()))],
        );
        let rev = Hist::put_in(
            self.store,
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![self.view.working_copy.clone()],
                predecessors: vec![],
                tree,
                description: b"rescued".to_vec(),
                time: 0,
            },
        );
        self.ops.push(StagedOp {
            op_type: op_type::RESCUE,
            view: self.view.clone(),
            created: vec![rev],
        });
    }
}

impl Hist {
    /// Records a batch of operations using [`CheckpointPolicy::Defer`] so
    /// intermediate `.ord/opindex.cache` and `.ord/commit-graph.cache` writes
    /// are skipped during test setup.
    pub fn record_batch_deferred(
        &mut self,
        signer: Option<&Signer>,
        ops: &[PendingOp<'_>],
    ) -> Result<Vec<ObjectId>, CliError> {
        let signer = signer.unwrap_or(&self.device);
        let repo = self.repo.as_ref().unwrap();
        record_batch_coalesced(
            repo,
            self.idx.as_mut().unwrap(),
            signer,
            ops,
            None,
            false,
            CheckpointPolicy::Defer,
        )
    }

    /// Records a single operation using [`CheckpointPolicy::Defer`].
    pub fn record_deferred(
        &mut self,
        signer: Option<&Signer>,
        t: u64,
        view: &View,
        created: &[ObjectId],
        second: Option<&ObjectId>,
    ) -> Result<ObjectId, CliError> {
        let op = PendingOp {
            op_type: t,
            view,
            created,
            second_input: second,
        };
        let mut ids = self.record_batch_deferred(signer, std::slice::from_ref(&op))?;
        Ok(ids.pop().unwrap())
    }

    /// Stages consecutive non-undo setup operations in a single store batch and
    /// commits them in one `record_batch_coalesced` call with
    /// [`CheckpointPolicy::Defer`].
    pub fn run_deferred_batch(&mut self, f: impl FnOnce(&mut DeferredBatch<'_>)) -> Vec<ObjectId> {
        let view = self.view();
        let wc: Change = self.get(&view.working_copy);
        let ops = self
            .repo()
            .with_store_batch(|batch| {
                let mut deferred = DeferredBatch {
                    hist: self,
                    store: batch,
                    view,
                    wc,
                    ops: Vec::new(),
                };
                f(&mut deferred);
                Ok(deferred.ops)
            })
            .unwrap();
        if ops.is_empty() {
            return Vec::new();
        }
        let pending: Vec<PendingOp<'_>> = ops
            .iter()
            .map(|op| PendingOp {
                op_type: op.op_type,
                view: &op.view,
                created: &op.created,
                second_input: None,
            })
            .collect();
        self.record_batch_deferred(None, &pending).unwrap()
    }

    /// Like [`Hist::undo`], using [`CheckpointPolicy::Defer`].
    pub fn undo_deferred(&mut self) -> Option<ObjectId> {
        let target = self.idx().undo_target()?.op_id.clone();
        Some(self.undo_op_deferred(&target))
    }

    /// Like [`Hist::undo_op`], using [`CheckpointPolicy::Defer`].
    pub fn undo_op_deferred(&mut self, target: &ObjectId) -> ObjectId {
        let before = self
            .idx()
            .by_id(target)
            .unwrap()
            .input_view
            .clone()
            .unwrap();
        let view: View = self.get(&before);
        self.record_deferred(None, op_type::UNDO, &view, &[], Some(target))
            .unwrap()
    }
}

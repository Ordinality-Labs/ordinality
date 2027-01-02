//! Bounded pool of cleared chunk encoding buffers.

use crate::chunk::MAX_BATCH_CHUNKS;

/// Maximum number of recycled chunk buffers retained on the calling thread.
pub(super) const MAX_RECYCLED_BUFFERS: usize = MAX_BATCH_CHUNKS;

/// Maximum capacity of a single recycled chunk buffer (4 MiB + header slack)
/// so one oversized chunk does not pin excess memory.
pub(super) const MAX_RECYCLED_BUFFER_CAP: usize = (4 << 20) + 64;

/// Maximum aggregate capacity retained in [`ChunkBufferPool`].
pub(super) const MAX_RECYCLED_POOL_BYTES: usize = 16 << 20;

/// Calling-thread-only bounded pool of cleared chunk encoding buffers.
#[derive(Default)]
pub(super) struct ChunkBufferPool {
    buffers: Vec<Vec<u8>>,
    total_capacity: usize,
}

impl ChunkBufferPool {
    pub(super) fn take(&mut self) -> Vec<u8> {
        match self.buffers.pop() {
            Some(mut buf) => {
                self.total_capacity = self.total_capacity.saturating_sub(buf.capacity());
                buf.clear();
                buf
            }
            None => Vec::new(),
        }
    }

    pub(super) fn recycle(&mut self, mut buf: Vec<u8>) {
        let cap = buf.capacity();
        if cap == 0
            || cap > MAX_RECYCLED_BUFFER_CAP
            || self.buffers.len() >= MAX_RECYCLED_BUFFERS
            || self.total_capacity.saturating_add(cap) > MAX_RECYCLED_POOL_BYTES
        {
            return;
        }
        buf.clear();
        self.total_capacity = self.total_capacity.saturating_add(cap);
        self.buffers.push(buf);
    }

    pub(super) fn recycle_all(&mut self, buffers: Vec<Vec<u8>>) {
        for buf in buffers {
            self.recycle(buf);
        }
    }
}

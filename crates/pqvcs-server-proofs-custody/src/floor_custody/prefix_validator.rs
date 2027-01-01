//! Streaming zero-based floor deny-entry prefix validator.

use pqvcs_server_identity::identity_replay::NativeDigest;

use crate::floor_custody::digest::{deny_entry_digest_into_buf, MAX_NATIVE_DIGEST_WIDTH};
use crate::floor_custody::{tuple_shape, FloorCustodyError, FloorQuorum};
use crate::intake_fence::{DenyEntry, VerifyError};

/// Streaming validator for an exact zero-based floor deny-entry prefix.
///
/// Validates entries one at a time in `O(1)` memory using one reused canonical
/// encoding buffer and one 64-byte stack digest buffer. Besides hash
/// continuity, every entry must belong to the pinned domain and its old-HWM
/// tuple must have the exact storage-role/hash shape of task 1.65.
#[derive(Debug)]
pub struct FloorPrefixValidator<'a> {
    quorum: &'a FloorQuorum,
    next_fence: u64,
    encode_buf: Vec<u8>,
    expected_prev_hash: [u8; MAX_NATIVE_DIGEST_WIDTH],
    expected_prev_hash_len: usize,
}

impl<'a> FloorPrefixValidator<'a> {
    /// Creates a new streaming prefix validator after validating `quorum`.
    pub fn new(quorum: &'a FloorQuorum) -> Result<Self, FloorCustodyError> {
        quorum.check()?;
        Ok(Self {
            quorum,
            next_fence: 0,
            encode_buf: Vec::with_capacity(256),
            expected_prev_hash: [0u8; MAX_NATIVE_DIGEST_WIDTH],
            expected_prev_hash_len: 0,
        })
    }

    /// Returns the number of entries validated so far.
    pub fn len(&self) -> u64 {
        self.next_fence
    }

    /// Returns `true` when no entries have been validated yet.
    pub fn is_empty(&self) -> bool {
        self.next_fence == 0
    }

    /// Returns the native digest of the most recently pushed entry, if any.
    pub fn last_digest(&self) -> Option<&[u8]> {
        if self.expected_prev_hash_len == 0 {
            None
        } else {
            self.expected_prev_hash.get(..self.expected_prev_hash_len)
        }
    }

    fn validate_entry(&self, entry: &DenyEntry) -> Result<(), FloorCustodyError> {
        if entry.fence != self.next_fence
            || entry.domain != self.quorum.domain
            || !tuple_shape(entry, self.quorum)
        {
            return Err(FloorCustodyError::IncompleteChain {
                fence: self.next_fence,
            });
        }
        if self.next_fence == 0 {
            if !entry.prev_hash.is_empty() {
                return Err(FloorCustodyError::IncompleteChain { fence: 0 });
            }
        } else {
            let expected_hash = self
                .expected_prev_hash
                .get(..self.expected_prev_hash_len)
                .ok_or(VerifyError::HasherUnavailable)?;
            if entry.prev_hash.as_slice() != expected_hash {
                return Err(FloorCustodyError::IncompleteChain {
                    fence: self.next_fence,
                });
            }
        }
        Ok(())
    }

    /// Validates the next entry in the zero-based prefix and records its native
    /// digest as the expected `prev_hash` for the subsequent entry.
    pub fn push<D: NativeDigest + ?Sized>(
        &mut self,
        entry: &DenyEntry,
        digester: &D,
    ) -> Result<(), FloorCustodyError> {
        self.validate_entry(entry)?;
        self.expected_prev_hash_len = deny_entry_digest_into_buf(
            digester,
            self.quorum.native_hash,
            entry,
            &mut self.encode_buf,
            &mut self.expected_prev_hash,
        )?;
        self.next_fence = self
            .next_fence
            .checked_add(1)
            .ok_or(FloorCustodyError::Internal)?;
        Ok(())
    }

    pub(super) fn push_final(&mut self, entry: &DenyEntry) -> Result<(), FloorCustodyError> {
        self.validate_entry(entry)?;
        self.next_fence = self
            .next_fence
            .checked_add(1)
            .ok_or(FloorCustodyError::Internal)?;
        Ok(())
    }

    /// Finishes prefix validation, rejecting empty chains.
    pub fn finish(self) -> Result<(), FloorCustodyError> {
        if self.next_fence == 0 {
            return Err(FloorCustodyError::IncompleteChain { fence: 0 });
        }
        Ok(())
    }
}

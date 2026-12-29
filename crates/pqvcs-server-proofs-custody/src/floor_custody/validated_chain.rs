//! Validated zero-based deny-entry chain with `O(1)` fence lookup.

use pqvcs_server_identity::identity_replay::NativeDigest;

use crate::floor_custody::{
    pin_for_statement, validate_exact_prefix, validate_next_entry, verify_package_signature,
    FloorCustodyError, FloorQuorum, FloorSignatureVerifier,
};
use crate::intake_fence::{check_floor_entry, DenyEntry, FloorStatement, Signed};

/// Returns the entry at `fence` in a validated zero-based prefix slice in `O(1)`.
pub(super) fn indexed_entry(entries: &[DenyEntry], fence: u64) -> Option<&DenyEntry> {
    usize::try_from(fence)
        .ok()
        .and_then(|index| entries.get(index))
}

/// Returns the entry preceding `fence` in a validated zero-based prefix slice in `O(1)`.
pub(super) fn indexed_previous(entries: &[DenyEntry], fence: u64) -> Option<&DenyEntry> {
    fence
        .checked_sub(1)
        .and_then(|previous| indexed_entry(entries, previous))
}

/// Verifies a signed floor statement against an already-validated zero-based prefix slice.
pub(super) fn verify_signed_floor_on_validated_slice<D, V>(
    signed: &Signed<FloorStatement>,
    entries: &[DenyEntry],
    quorum: &FloorQuorum,
    digester: &D,
    verifier: &V,
) -> Result<(), FloorCustodyError>
where
    D: NativeDigest + ?Sized,
    V: FloorSignatureVerifier + ?Sized,
{
    let pin = pin_for_statement(quorum, &signed.payload.operator)?;
    if signed.algorithm != signed.payload.header.algorithm {
        return Err(FloorCustodyError::MalformedInput("signature algorithm"));
    }
    let entry =
        indexed_entry(entries, signed.payload.fence).ok_or(FloorCustodyError::MissingEntry {
            fence: signed.payload.fence,
        })?;
    check_floor_entry(
        &signed.payload,
        entry,
        indexed_previous(entries, signed.payload.fence),
        &quorum.pins_for(pin)?,
        digester,
    )?;
    verify_package_signature(signed, verifier)
}

/// A deny-entry prefix whose exact zero-based continuity has been validated.
///
/// Construction from existing entries runs [`validate_exact_prefix`], and every
/// incremental append runs `validate_next_entry`. Because the inner vector is
/// private and every index equals its `DenyEntry::fence`, lookups by fence run
/// in `O(1)` time and statement verification does not rehash earlier entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDenyChain {
    entries: Vec<DenyEntry>,
}

impl ValidatedDenyChain {
    /// Constructs an empty validated chain representing the pre-floor state.
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Validates `entries` as an exact zero-based prefix and wraps them.
    pub fn from_entries<D: NativeDigest + ?Sized>(
        entries: Vec<DenyEntry>,
        quorum: &FloorQuorum,
        digester: &D,
    ) -> Result<Self, FloorCustodyError> {
        validate_exact_prefix(&entries, quorum, digester)?;
        Ok(Self { entries })
    }

    /// Validates and appends the exact next deny entry at `fence == self.len()`.
    pub fn push<D: NativeDigest + ?Sized>(
        &mut self,
        entry: DenyEntry,
        quorum: &FloorQuorum,
        digester: &D,
    ) -> Result<(), FloorCustodyError> {
        quorum.check()?;
        validate_next_entry(&self.entries, &entry, quorum, digester)?;
        self.entries.push(entry);
        Ok(())
    }

    /// Returns the validated entries as an immutable slice.
    pub fn as_slice(&self) -> &[DenyEntry] {
        &self.entries
    }

    /// Returns the number of validated entries in the chain.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the chain has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the tip entry, if the chain is non-empty.
    pub fn last(&self) -> Option<&DenyEntry> {
        self.entries.last()
    }

    /// Returns the entry at `fence` in `O(1)` time.
    pub fn entry_at(&self, fence: u64) -> Option<&DenyEntry> {
        indexed_entry(&self.entries, fence)
    }

    /// Returns the entry immediately preceding `fence` in `O(1)` time.
    pub fn previous_at(&self, fence: u64) -> Option<&DenyEntry> {
        indexed_previous(&self.entries, fence)
    }

    /// Verifies a signed floor statement against this validated chain without
    /// re-running [`validate_exact_prefix`].
    pub fn verify_signed_floor<D, V>(
        &self,
        signed: &Signed<FloorStatement>,
        quorum: &FloorQuorum,
        digester: &D,
        verifier: &V,
    ) -> Result<(), FloorCustodyError>
    where
        D: NativeDigest + ?Sized,
        V: FloorSignatureVerifier + ?Sized,
    {
        quorum.check()?;
        if self.entries.is_empty() {
            return Err(FloorCustodyError::IncompleteChain { fence: 0 });
        }
        verify_signed_floor_on_validated_slice(signed, &self.entries, quorum, digester, verifier)
    }

    /// Binds a floor statement to its indexed entry and predecessor in `O(1)` lookup time.
    pub(super) fn bind_statement<D: NativeDigest + ?Sized>(
        &self,
        statement: &FloorStatement,
        quorum: &FloorQuorum,
        digester: &D,
    ) -> Result<(), FloorCustodyError> {
        let pin = pin_for_statement(quorum, &statement.operator)?;
        let entry = self
            .entry_at(statement.fence)
            .ok_or(FloorCustodyError::MissingEntry {
                fence: statement.fence,
            })?;
        check_floor_entry(
            statement,
            entry,
            self.previous_at(statement.fence),
            &quorum.pins_for(pin)?,
            digester,
        )
        .map_err(|_| FloorCustodyError::IncompleteChain {
            fence: statement.fence,
        })
    }

    /// Consumes the validated chain and returns its owned entries.
    pub(super) fn into_entries(self) -> Vec<DenyEntry> {
        self.entries
    }
}

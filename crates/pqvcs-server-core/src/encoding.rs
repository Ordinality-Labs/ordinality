//! Small deterministic encoders for signing inputs and stored effect results.
//!
//! These bytes are boundary artifacts for simulation and adapter tests. They
//! are not a wire-format freeze and intentionally use no general serialization
//! framework.

use crate::error::{DomainError, RefusalReason};

pub(crate) fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), DomainError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| DomainError::refused(RefusalReason::BoundExceeded))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn canonical_bytes(
    tag: &'static [u8],
    fields: &[&[u8]],
) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    out.extend_from_slice(tag);
    out.push(0);
    for field in fields {
        push_len_prefixed(&mut out, field)?;
    }
    Ok(out)
}

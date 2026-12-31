//! Deferred Git partial-clone promisor object (`pqvcs/gitpromisor/v1`).

use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::git::{invalid, GitId, ObjectFormat};

/// An object (`pqvcs/gitpromisor/v1`) referencing a deferred Git promisor blob.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GitPromisorRef {
    /// The omitted Git blob's format and Git_ID.
    pub id: GitId,
    /// Optional partial-clone filter spec metadata (for example `b"blob:none"`).
    pub filter: Option<Vec<u8>>,
}

impl Canonical for GitPromisorRef {
    const TAG: DomainTag = DomainTag::GIT_PROMISOR;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.u64(self.id.format().code());
        e.bytes(self.id.bytes());
        e.bytes(self.filter.as_deref().unwrap_or(b""));
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for an undefined object format or a
    /// Git_ID of the wrong length.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let format = ObjectFormat::from_code(d.u64()?).ok_or(invalid("object format"))?;
        let raw_id = d.bytes()?;
        let id = GitId::new(format, raw_id).map_err(|_| invalid("git id"))?;
        let raw_filter = d.bytes()?;
        let filter = (!raw_filter.is_empty()).then(|| raw_filter.to_vec());
        d.finish()?;
        Ok(Self { id, filter })
    }
}

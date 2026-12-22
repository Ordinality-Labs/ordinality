//! Re-exports of `pqvcs_wire::wire`.

pub use pqvcs_wire::wire::{
    profile_from_id, profile_id, Reader, SignedHeader, WireError, WireErrorKind,
    ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT, MAX_LIST_ITEMS, PROFILE_DEFAULT_ID,
    PROFILE_STRICT_ID,
};

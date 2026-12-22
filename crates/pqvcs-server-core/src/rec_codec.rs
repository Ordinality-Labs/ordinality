//! Re-exports of `pqvcs_wire::rec_codec` plus crate-internal test encoding helpers.

pub use pqvcs_wire::rec_codec::{
    check_record_size, put_b, put_id, put_id_list, put_n, put_u64, Ctx, HashAlg, Reader,
    RecordError, RecordErrorKind, SignedHeader, Span, TypedId, MAX_LIST_ITEMS, MAX_RECORD_BYTES,
    PROFILE_DEFAULT, PROFILE_STRICT,
};

#[cfg(test)]
pub(crate) use pqvcs_wire_test_support::rec_codec as testenc;

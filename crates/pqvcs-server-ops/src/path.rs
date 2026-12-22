#![allow(missing_docs)]
//! Re-exports of shared exact repository-relative path validation from `pqvcs-wire`.

#[allow(unused_imports)]
pub use pqvcs_wire::path::{
    valid_exact_path, valid_wire_path, MAX_PATH_BYTES, MAX_PATH_SEGMENT_BYTES,
};

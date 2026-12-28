//! Shared unit-test builders for `pqvcs-kernel`.

use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::record::SignedHeader;

pub(crate) fn strict_header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        alg: SigAlgorithm::MlDsa87,
        component_key_ids: vec![KeyId([2; 48])],
    }
}

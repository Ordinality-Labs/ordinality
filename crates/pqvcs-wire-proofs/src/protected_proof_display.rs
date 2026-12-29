//! Plain-language [`std::fmt::Display`] implementation for [`ProtectedEvidenceError`].

use std::fmt;

use crate::protected_proof::ProtectedEvidenceError;

impl fmt::Display for ProtectedEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MalformedDescriptor => {
                "witness evidence descriptor is malformed or non-canonical"
            }
            Self::MissingObject => "required external witness evidence object is missing",
            Self::ObjectDigestMismatch => {
                "witness evidence object does not match its content digest"
            }
            Self::MissingEvidence => "required witness evidence entry is missing",
            Self::MalformedEvidence => "witness evidence data is structurally malformed",
            Self::WitnessMismatch => "witness evidence contradicts a pinned fact",
            Self::PolicyChainMismatch => {
                "authenticated policy chain does not satisfy the active minimum"
            }
            Self::TransitionMismatch => "authorized roster transition chain is inconsistent",
            Self::QuorumMismatch => "replayed witness quorum does not satisfy the active roster",
            Self::MissingTrustAnchors => "witness trust anchors were not supplied",
            Self::UntrustedAnchor => "witness trust anchor does not match the pinned anchor",
            Self::InvalidSignature => "witness evidence signature is invalid or untrusted",
        })
    }
}

impl std::error::Error for ProtectedEvidenceError {}

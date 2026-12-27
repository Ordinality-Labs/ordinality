use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use rustls::pki_types::CertificateDer;

use super::{cert_digest, PeerPin};
use crate::{PeerRole, TransportError};

/// Pre-indexed SHA-384 leaf digest lookup table shared between handshake
/// verification and post-handshake leaf resolution.
#[derive(Debug)]
pub(super) struct LeafDigestIndex {
    by_digest: HashMap<[u8; 48], (String, PeerRole)>,
    revoked: HashSet<[u8; 48]>,
}

impl LeafDigestIndex {
    pub(super) fn from_pins(
        pins: &BTreeMap<String, PeerPin>,
        revoked: &BTreeSet<[u8; 48]>,
    ) -> Result<Self, TransportError> {
        let total_digests: usize = pins.values().map(|pin| pin.leaf_digests.len()).sum();
        let mut by_digest = HashMap::with_capacity(total_digests);
        for (identity, pin) in pins {
            for &digest in &pin.leaf_digests {
                if by_digest
                    .insert(digest, (identity.clone(), pin.role))
                    .is_some()
                {
                    return Err(TransportError::AuthenticationFailed);
                }
            }
        }
        let revoked = revoked.iter().copied().collect();
        Ok(Self { by_digest, revoked })
    }

    pub(super) fn is_enrolled_digest(&self, digest: &[u8; 48]) -> bool {
        !self.revoked.contains(digest) && self.by_digest.contains_key(digest)
    }

    pub(super) fn lookup_digest(&self, digest: &[u8; 48]) -> Option<(&str, PeerRole)> {
        if self.revoked.contains(digest) {
            return None;
        }
        self.by_digest
            .get(digest)
            .map(|(identity, role)| (identity.as_str(), *role))
    }

    pub(super) fn leaf_status(
        &self,
        leaf: &[u8],
    ) -> Result<(String, PeerRole, [u8; 48]), TransportError> {
        let digest = cert_digest(leaf);
        let (identity, role) = self
            .lookup_digest(&digest)
            .ok_or(TransportError::AuthenticationFailed)?;
        Ok((identity.to_owned(), role, digest))
    }
}

/// Client certificate verifier that first applies webpki chain, name and
/// validity verification and then enforces the pinned-identity enrollment and
/// revocation list inside the handshake. Rejection here means the peer never
/// reaches a completed handshake, so no application bytes can flow.
#[derive(Debug)]
pub(super) struct PinningClientVerifier {
    pub(super) inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    pub(super) digest_index: Arc<LeafDigestIndex>,
}

impl PinningClientVerifier {
    pub(super) fn new(
        roots: Arc<rustls::RootCertStore>,
        crypto: Arc<rustls::crypto::CryptoProvider>,
        digest_index: Arc<LeafDigestIndex>,
    ) -> Result<Arc<Self>, TransportError> {
        let inner = rustls::server::WebPkiClientVerifier::builder_with_provider(roots, crypto)
            .build()
            .map_err(|_| TransportError::AuthenticationFailed)?;
        Ok(Arc::new(Self {
            inner,
            digest_index,
        }))
    }
}

impl rustls::server::danger::ClientCertVerifier for PinningClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }
    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let digest = cert_digest(end_entity.as_ref());
        if !self.digest_index.is_enrolled_digest(&digest) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

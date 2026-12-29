use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, RwLock};

use rustls::pki_types::CertificateDer;

use super::{cert_digest, PeerPin};
use crate::{PeerCredential, PeerRole, ServiceConfig, TransportError};

pub(crate) fn validate_service_peers(
    service_identity: &str,
    peers: &[PeerCredential],
) -> Result<(), TransportError> {
    if peers.is_empty() {
        return Err(TransportError::MalformedFrame("peerCredential"));
    }
    let mut identities = BTreeSet::new();
    for peer in peers {
        if peer.identity.is_empty()
            || peer.identity.len() > 128
            || !peer.identity.is_ascii()
            || peer.identity == service_identity
            || peer.secret.len() < 32
            || !identities.insert(peer.identity.as_str())
        {
            return Err(TransportError::MalformedFrame("peerCredential"));
        }
    }
    Ok(())
}

pub(crate) enum PeerConfigSource<'a> {
    Static(&'a ServiceConfig),
    Shared(&'a SharedTlsPeers, [u8; 48]),
}

pub(crate) enum ActivePeerConfig<'a> {
    Static(&'a ServiceConfig),
    Shared(Arc<TlsPeerSnapshot>),
}

impl ActivePeerConfig<'_> {
    pub(crate) fn config(&self) -> &ServiceConfig {
        match self {
            Self::Static(cfg) => cfg,
            Self::Shared(snap) => &snap.framed_config,
        }
    }

    pub(crate) fn peer(&self, identity: &str) -> Option<&PeerCredential> {
        match self {
            Self::Static(cfg) => cfg.peers.iter().find(|p| p.identity == identity),
            Self::Shared(snap) => snap.peer(identity),
        }
    }
}

impl<'a> PeerConfigSource<'a> {
    pub(crate) fn resolve(&self) -> Result<ActivePeerConfig<'a>, TransportError> {
        match self {
            Self::Static(cfg) => Ok(ActivePeerConfig::Static(cfg)),
            Self::Shared(shared, leaf_digest) => {
                let snap = shared.load()?;
                if !snap.digest_index.is_enrolled_digest(leaf_digest) {
                    return Err(TransportError::AuthenticationFailed);
                }
                Ok(ActivePeerConfig::Shared(snap))
            }
        }
    }

    pub(crate) fn verify_active(&self) -> Result<(), TransportError> {
        if let Self::Shared(shared, leaf_digest) = self
            && !shared.is_enrolled_digest(leaf_digest)
        {
            return Err(TransportError::AuthenticationFailed);
        }
        Ok(())
    }
}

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

/// Immutable point-in-time snapshot of TLS peer leaf pins, revocations, and
/// framed peer credentials. Swapped atomically via [`SharedTlsPeers`].
#[derive(Debug)]
pub(crate) struct TlsPeerSnapshot {
    pub(super) digest_index: LeafDigestIndex,
    pub(crate) framed_config: ServiceConfig,
    peer_index: HashMap<String, usize>,
}

impl TlsPeerSnapshot {
    pub(super) fn new(
        pins: &BTreeMap<String, PeerPin>,
        revoked: &BTreeSet<[u8; 48]>,
        framed_config: ServiceConfig,
    ) -> Result<Self, TransportError> {
        validate_service_peers(&framed_config.service_identity, &framed_config.peers)?;
        let digest_index = LeafDigestIndex::from_pins(pins, revoked)?;
        let mut peer_index = HashMap::with_capacity(framed_config.peers.len());
        for (idx, peer) in framed_config.peers.iter().enumerate() {
            match pins.get(&peer.identity) {
                Some(pin) if pin.role == peer.role => {}
                _ => return Err(TransportError::AuthenticationFailed),
            }
            peer_index.insert(peer.identity.clone(), idx);
        }
        Ok(Self {
            digest_index,
            framed_config,
            peer_index,
        })
    }

    pub(crate) fn peer(&self, identity: &str) -> Option<&PeerCredential> {
        self.peer_index
            .get(identity)
            .and_then(|&idx| self.framed_config.peers.get(idx))
    }
}

/// Shared `RwLock`-protected peer trust and framed-credential snapshot.
#[derive(Clone, Debug)]
pub(crate) struct SharedTlsPeers {
    inner: Arc<RwLock<Arc<TlsPeerSnapshot>>>,
}

impl SharedTlsPeers {
    pub(super) fn new(snapshot: TlsPeerSnapshot) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(snapshot))),
        }
    }

    pub(crate) fn load(&self) -> Result<Arc<TlsPeerSnapshot>, TransportError> {
        self.inner
            .read()
            .map(|guard| Arc::clone(&guard))
            .map_err(|_| TransportError::AuthenticationFailed)
    }

    pub(crate) fn is_enrolled_digest(&self, digest: &[u8; 48]) -> bool {
        self.inner
            .read()
            .map(|guard| guard.digest_index.is_enrolled_digest(digest))
            .unwrap_or(false)
    }

    pub(super) fn reload(
        &self,
        pins: &BTreeMap<String, PeerPin>,
        revoked_leaf_digests: &BTreeSet<[u8; 48]>,
        peers: Vec<PeerCredential>,
    ) -> Result<(), TransportError> {
        let current = self.load()?;
        let next_framed = ServiceConfig {
            bind: current.framed_config.bind,
            challenge_lifetime: current.framed_config.challenge_lifetime,
            service_identity: current.framed_config.service_identity.clone(),
            peers,
        };
        let next = Arc::new(TlsPeerSnapshot::new(
            pins,
            revoked_leaf_digests,
            next_framed,
        )?);
        let mut guard = self
            .inner
            .write()
            .map_err(|_| TransportError::AuthenticationFailed)?;
        *guard = next;
        Ok(())
    }
}

/// Cloneable handle for atomically reloading TLS peer pins, revocations, and
/// framed peer credentials on a running [`super::TlsServiceListener`].
#[derive(Clone, Debug)]
pub struct TlsPeerReloadHandle {
    peers: SharedTlsPeers,
}

impl TlsPeerReloadHandle {
    pub(super) fn new(peers: SharedTlsPeers) -> Self {
        Self { peers }
    }

    /// Validates `pins`, `revoked_leaf_digests`, and `peers` completely and
    /// atomically swaps the active peer snapshot without dropping listeners.
    pub fn reload(
        &self,
        pins: &BTreeMap<String, PeerPin>,
        revoked_leaf_digests: &BTreeSet<[u8; 48]>,
        peers: Vec<PeerCredential>,
    ) -> Result<(), TransportError> {
        self.peers.reload(pins, revoked_leaf_digests, peers)
    }
}

/// Client certificate verifier that first applies webpki chain, name and
/// validity verification and then enforces the pinned-identity enrollment and
/// revocation list inside the handshake. Rejection here means the peer never
/// reaches a completed handshake, so no application bytes can flow.
#[derive(Debug)]
pub(super) struct PinningClientVerifier {
    pub(super) inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    pub(super) peers: SharedTlsPeers,
}

impl PinningClientVerifier {
    pub(super) fn new(
        roots: Arc<rustls::RootCertStore>,
        crypto: Arc<rustls::crypto::CryptoProvider>,
        peers: SharedTlsPeers,
    ) -> Result<Arc<Self>, TransportError> {
        let inner = rustls::server::WebPkiClientVerifier::builder_with_provider(roots, crypto)
            .build()
            .map_err(|_| TransportError::AuthenticationFailed)?;
        Ok(Arc::new(Self { inner, peers }))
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
        if !self.peers.is_enrolled_digest(&digest) {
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

//! Transport negotiation (task 4.8, requirements 3.4, 14.1, 14.2).
//!
//! Transport only: this module checks what a peer negotiated against the pinned
//! transport policy and refuses a downgrade before any routing, authentication
//! or lookup. Those belong to tasks 4.35 and 4.36. It does no I/O; an adapter
//! reports what the TLS handshake produced as a [`Handshake`].
//!
//! Checks run in a fixed order and the first failure wins: early data (0-RTT),
//! TLS version, key-exchange group, transport profile, certificate pin, monotonic
//! floor, then application protocol. Every refusal maps to HTTP `426`.

/// The TLS 1.3 wire version.
pub const TLS_1_3: u16 = 0x0304;
/// The `X25519MLKEM768` named group.
pub const GROUP_X25519_MLKEM768: u16 = 0x11EC;
/// ALPN identifier for HTTP/2.
pub const ALPN_H2: &[u8] = b"h2";
/// ALPN identifier for HTTP/1.1.
pub const ALPN_HTTP11: &[u8] = b"http/1.1";
/// HTTP status for every transport refusal.
pub const DOWNGRADE_STATUS: u16 = 426;

/// The pinned transport policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportPolicy {
    /// Pinned transport profile.
    pub profile: u64,
    /// Policy version bound into session tickets.
    pub policy_version: u64,
    /// Pinned certificate digest.
    pub cert: [u8; 48],
    /// Monotonic floor: the lowest peer floor accepted.
    pub floor: u64,
}

/// What the handshake produced, as reported by the adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    /// Negotiated TLS version.
    pub tls_version: u16,
    /// Negotiated key-exchange group.
    pub group: u16,
    /// True when the peer sent early data (0-RTT) or resumed with it.
    pub early_data: bool,
    /// Transport profile the peer advertised.
    pub profile: u64,
    /// Certificate digest the peer presented.
    pub cert: [u8; 48],
    /// Floor the peer advertised.
    pub floor: u64,
    /// ALPN identifiers the peer offered, in its order.
    pub alpn: Vec<Vec<u8>>,
}

/// Application protocol selected after a successful negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// HTTP/2.
    Http2,
    /// HTTP/1.1.
    Http11,
}

/// A refused negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportRefusal {
    /// Early data (0-RTT) was used.
    EarlyData,
    /// The TLS version is not 1.3.
    TlsVersion,
    /// The group is not `X25519MLKEM768`.
    UnsupportedGroup,
    /// The profile differs from the pin.
    Profile,
    /// The certificate differs from the pin.
    CertificatePin,
    /// The peer floor is below the pinned floor.
    FloorDowngrade,
    /// No offered application protocol is supported.
    Alpn,
    /// A resumed session was bound to other transport parameters.
    TicketBinding,
}

impl TransportRefusal {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::EarlyData => "ERR_TRANSPORT_EARLY_DATA",
            Self::TlsVersion => "ERR_TRANSPORT_TLS_VERSION",
            Self::UnsupportedGroup => "ERR_TRANSPORT_GROUP",
            Self::Profile => "ERR_TRANSPORT_PROFILE",
            Self::CertificatePin => "ERR_TRANSPORT_CERT_PIN",
            Self::FloorDowngrade => "ERR_TRANSPORT_FLOOR",
            Self::Alpn => "ERR_TRANSPORT_ALPN",
            Self::TicketBinding => "ERR_TRANSPORT_TICKET",
        }
    }

    /// HTTP status; always `426`.
    pub const fn http_status(self) -> u16 {
        DOWNGRADE_STATUS
    }
}

/// The parameters a session ticket is bound to (requirement 14.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketBinding {
    /// Negotiated group.
    pub group: u16,
    /// Transport profile.
    pub profile: u64,
    /// Certificate digest.
    pub cert: [u8; 48],
    /// Crypto provider name.
    pub provider: &'static str,
    /// Policy version.
    pub policy_version: u64,
}

/// A successful negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// Selected application protocol.
    pub protocol: Protocol,
    /// The peer floor to pin from now on; never lower than before.
    pub floor: u64,
    /// What a session ticket for this session must be bound to.
    pub binding: TicketBinding,
}

/// The only provider the policy allows.
pub const PROVIDER: &str = "aws-lc-rs";

/// Checks a handshake against the pinned policy. Pure: a refusal changes nothing.
pub fn negotiate(policy: &TransportPolicy, hs: &Handshake) -> Result<Negotiated, TransportRefusal> {
    if hs.early_data {
        return Err(TransportRefusal::EarlyData);
    }
    if hs.tls_version != TLS_1_3 {
        return Err(TransportRefusal::TlsVersion);
    }
    if hs.group != GROUP_X25519_MLKEM768 {
        return Err(TransportRefusal::UnsupportedGroup);
    }
    if hs.profile != policy.profile {
        return Err(TransportRefusal::Profile);
    }
    if hs.cert != policy.cert {
        return Err(TransportRefusal::CertificatePin);
    }
    if hs.floor < policy.floor {
        return Err(TransportRefusal::FloorDowngrade);
    }
    let protocol = if hs.alpn.iter().any(|a| a.as_slice() == ALPN_H2) {
        Protocol::Http2
    } else if hs.alpn.iter().any(|a| a.as_slice() == ALPN_HTTP11) {
        Protocol::Http11
    } else {
        return Err(TransportRefusal::Alpn);
    };
    Ok(Negotiated {
        protocol,
        floor: hs.floor,
        binding: TicketBinding {
            group: hs.group,
            profile: hs.profile,
            cert: hs.cert,
            provider: PROVIDER,
            policy_version: policy.policy_version,
        },
    })
}

/// A resumed session is accepted only when its ticket binding equals the
/// binding the current policy and handshake would produce.
pub fn check_resume(ticket: &TicketBinding, current: &Negotiated) -> Result<(), TransportRefusal> {
    if *ticket == current.binding {
        Ok(())
    } else {
        Err(TransportRefusal::TicketBinding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Feature: m4-server-core, Property AT-04/AT-C08: transport negotiation positive and downgrade mutants

    fn policy() -> TransportPolicy {
        TransportPolicy {
            profile: 7,
            policy_version: 3,
            cert: [9; 48],
            floor: 5,
        }
    }
    type Mutant = (fn(&mut Handshake), TransportRefusal);\n\n    fn hs() -> Handshake {
        Handshake {
            tls_version: TLS_1_3,
            group: GROUP_X25519_MLKEM768,
            early_data: false,
            profile: 7,
            cert: [9; 48],
            floor: 5,
            alpn: vec![ALPN_HTTP11.to_vec(), ALPN_H2.to_vec()],
        }
    }

    #[test]
    fn valid_peer_succeeds_and_prefers_h2() {
        let n = negotiate(&policy(), &hs()).unwrap();
        assert_eq!(n.protocol, Protocol::Http2);
        assert_eq!(n.floor, 5);
        assert_eq!(n.binding.provider, PROVIDER);
        let mut h = hs();
        h.alpn = vec![ALPN_HTTP11.to_vec()];
        h.floor = 8;
        let n = negotiate(&policy(), &h).unwrap();
        assert_eq!((n.protocol, n.floor), (Protocol::Http11, 8));
    }

    #[test]
    fn each_downgrade_is_refused_with_426_and_its_own_code() {
        let cases: [Mutant; 7] = [
            (|h| h.early_data = true, TransportRefusal::EarlyData),
            (|h| h.tls_version = 0x0303, TransportRefusal::TlsVersion),
            (|h| h.group = 0x001D, TransportRefusal::UnsupportedGroup),
            (|h| h.profile = 8, TransportRefusal::Profile),
            (|h| h.cert = [1; 48], TransportRefusal::CertificatePin),
            (|h| h.floor = 4, TransportRefusal::FloorDowngrade),
            (
                |h| h.alpn = vec![b"spdy/3".to_vec()],
                TransportRefusal::Alpn,
            ),
        ];
        for (mutate, want) in cases {
            let mut h = hs();
            mutate(&mut h);
            let got = negotiate(&policy(), &h).unwrap_err();
            assert_eq!(got, want);
            assert_eq!(got.http_status(), 426);
        }
    }

    #[test]
    fn early_data_is_refused_before_any_other_check() {
        let mut h = hs();
        h.early_data = true;
        h.tls_version = 0x0303;
        h.group = 1;
        assert_eq!(negotiate(&policy(), &h), Err(TransportRefusal::EarlyData));
    }

    #[test]
    fn resumption_needs_the_same_binding() {
        let n = negotiate(&policy(), &hs()).unwrap();
        assert_eq!(check_resume(&n.binding, &n), Ok(()));
        let mut old = n.binding.clone();
        old.policy_version = 2;
        assert_eq!(check_resume(&old, &n), Err(TransportRefusal::TicketBinding));
        let mut old = n.binding.clone();
        old.group = 0x001D;
        assert_eq!(check_resume(&old, &n), Err(TransportRefusal::TicketBinding));
    }
}

//! Adjacent native-anchor/dependent publication pairs (M4 task 4.1).
//!
//! One private authority domain publishes one isolated checkpoint leaf chain.
//! Every fresh dependent leaf is preceded by its identity anchor at the
//! immediately preceding position. The exact pair reservation is compare-and-
//! published before either leaf append; after a restart only the byte- and
//! hash-identical pair may be finished. Leaf objects are immutable exact-position
//! objects. Every interior RFC 9162 node formed while appending is also written
//! as an immutable exact-range object, giving proof serving a bounded authenticated
//! source for already-published prefixes. The advertised head is published only
//! after both leaves, those subtree objects and the ready-to-advertise reservation
//! are durable. An exact completed retry is a
//! duplicate, never a fresh head.
//!
//! This module validates checkpoint/v2 shape, pins, cut equality and native
//! monotonicity. Signatures, witness quorum validation, authentication of the
//! private serving endpoint, and the network adapter that exports these objects
//! belong to their owning tasks. Hashing is injected; the module performs no I/O
//! beyond the typed storage boundary and reads no wall clock.

mod io;
mod publisher;
mod state_codec;
mod types;

pub use publisher::PublicationPairPublisher;
pub use state_codec::{
    PublicationClockPins, PublicationHead, PublicationHeadRecovery, PublicationLeafRecovery,
    PublicationOutcome, PublicationRecoveryReport, PublicationRecoveryStatus, PublicationReport,
    PublicationReservationStage, PublicationReservedRecovery,
};
pub use types::{
    PublicationCadence, PublicationCause, PublicationCut, PublicationPairError,
    PublicationPairInput, PublicationPaths, PublicationPins, DEFAULT_COVERAGE_DELTA_MS,
    MAX_FRONTIER_HASHES, MAX_PUBLICATION_HEAD_BYTES, MAX_PUBLICATION_LEAF_BYTES,
    MAX_PUBLICATION_STATE_BYTES,
};

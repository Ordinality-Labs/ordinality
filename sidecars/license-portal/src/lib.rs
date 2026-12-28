//! External self-serve licensing web portal and isolated ML-DSA-87 signing
//! service for self-hosted Ordinality governance appliances.
//!
//! Architecture & security boundaries:
//! - Runs strictly **externally** (outside customer appliances); self-hosted
//!   appliances remain 100% offline with zero outbound calls or phone-home
//!   telemetry to this portal.
//! - Isolates the ML-DSA-87 vendor signing key behind the [`signing_enclave::SigningEnclave`]
//!   boundary so the web portal and payment handlers never hold raw private key
//!   material.
//! - Enforces sliding-window rate limits on instant 30-day Pilot trials and
//!   requires verified payment webhooks before minting paid Team licenses or
//!   seat-expansion renewals.

#![forbid(unsafe_code)]

pub mod billing;
pub mod server;
pub mod signing_enclave;
pub mod ui;

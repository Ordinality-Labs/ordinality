//! The working copy: scanning, ignore rules, portability, the WC_State cache,
//! checkout and conflict files (Requirements 8, 9, 10).

pub mod checkout;
pub mod conflict;
pub mod ignore;
pub mod portable;
pub mod scan;
pub mod state;
pub(crate) mod tree;

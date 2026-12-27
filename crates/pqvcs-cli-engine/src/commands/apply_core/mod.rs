//! Shared pure-Rust patch parsing, binary patch decoding, path validation,
//! and exact zero-fuzz hunk application primitives used by `ord apply`,
//! `ord save -p`, `ord split -i`, and `ord squash -i`.

pub mod binary;
pub mod hunk;
#[cfg(test)]
mod hunk_tests;
pub mod parser;
pub mod path;

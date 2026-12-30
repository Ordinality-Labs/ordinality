//! Standalone MCP stdio sidecar for Ordinality over the `ordinality.cli.v1` JSON contract.

pub mod client;
#[cfg(test)]
mod client_tests;
pub mod protocol;
pub mod server;
pub mod tools;
mod tools_context;
#[cfg(test)]
mod tools_tests;

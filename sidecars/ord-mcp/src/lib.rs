//! Standalone MCP stdio sidecar for Ordinality over the `ordinality.cli.v1` JSON contract.

pub mod client;
mod client_serde;
#[cfg(test)]
mod client_tests;
pub mod prompts;
#[cfg(test)]
mod prompts_tests;
pub mod protocol;
mod protocol_serde;
mod protocol_serde_catalog;
#[cfg(test)]
mod protocol_tests;
pub mod resources;
#[cfg(test)]
mod resources_tests;
pub mod server;
pub mod tools;
mod tools_context;
#[cfg(test)]
mod tools_evolution_tests;
#[cfg(test)]
mod tools_new_tests;
#[cfg(test)]
mod tools_tests;
pub mod toolsets;
#[cfg(test)]
mod toolsets_tests;
pub mod workspace;
#[cfg(test)]
mod workspace_tests;

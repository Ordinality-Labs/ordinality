use std::fmt;

use zeroize::Zeroizing;

#[cfg(doc)]
use super::{AGENT_KEY_VAR, AGENT_RUN_VAR};

/// Explicit agent-credential override for in-process command execution.
///
/// Secret key text is stored in a [`Zeroizing`] buffer and redacted in
/// [`fmt::Debug`] output (Requirement 7.9).
#[derive(Clone, PartialEq, Eq)]
pub enum AgentCredentials {
    /// Explicitly sign as the device key, ignoring process-global
    /// [`AGENT_RUN_VAR`] and [`AGENT_KEY_VAR`] environment variables.
    DeviceOnly,
    /// Explicitly sign as an agent with the supplied [`AGENT_RUN_VAR`] and
    /// [`AGENT_KEY_VAR`] values.
    Agent {
        /// The `ORD_AGENT_RUN` value (32-digit hex `Run_ID`).
        run: String,
        /// The `ORD_AGENT_KEY` value (`Secret_Key_Text`), zeroized on drop and
        /// never printed in [`fmt::Debug`] output.
        key: Zeroizing<String>,
    },
}

impl AgentCredentials {
    /// Creates explicit agent credentials from a `Run_ID` hex string and a
    /// zeroizing `Secret_Key_Text` buffer.
    pub fn new(run: impl Into<String>, key: Zeroizing<String>) -> Self {
        Self::Agent {
            run: run.into(),
            key,
        }
    }

    /// Creates explicit agent credentials from string slices, immediately
    /// storing `key` in a [`Zeroizing`] buffer.
    pub fn from_str_pair(run: impl Into<String>, key: &str) -> Self {
        Self::new(run, Zeroizing::new(key.to_owned()))
    }

    /// Explicitly selects the device signer and ignores process-global
    /// `ORD_AGENT_*` environment variables.
    pub const fn device_only() -> Self {
        Self::DeviceOnly
    }

    /// Returns the explicit `Run_ID` string when configured for an agent run.
    pub fn run(&self) -> Option<&str> {
        match self {
            Self::DeviceOnly => None,
            Self::Agent { run, .. } => Some(run.as_str()),
        }
    }

    /// Returns whether these explicit credentials represent an active agent run.
    pub fn has_agent_credentials(&self) -> bool {
        match self {
            Self::DeviceOnly => false,
            Self::Agent { run, key } => !run.is_empty() || !key.is_empty(),
        }
    }
}

impl fmt::Debug for AgentCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceOnly => f.write_str("AgentCredentials::DeviceOnly"),
            Self::Agent { run, key: _ } => f
                .debug_struct("AgentCredentials::Agent")
                .field("run", run)
                .field("key", &"<redacted>")
                .finish(),
        }
    }
}

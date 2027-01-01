//! Platform-aware non-shell command tokenization.
//!
//! Splits configured command lines (editors, external diff/merge tools,
//! formatters, command aliases, and pagers) into argument tokens without
//! invoking a system shell.
//!
//! - In [`CommandTokenizerMode::Windows`], whitespace splits unquoted tokens,
//!   single (`'...'`) and double (`"..."`) quotes group characters, and every
//!   backslash (`\`) is kept literal both outside and inside quotes. This
//!   preserves Windows UNC paths (`\\server\share\tool.exe`), extended-length
//!   paths (`\\?\C:\tools\tool.exe`), and quoted directory arguments with a
//!   trailing backslash (`"C:\foo\"`). To embed a literal double quote on
//!   Windows, wrap the argument in single quotes (for example, `'say "hi"'`)
//!   instead of writing `\"`.
//! - In [`CommandTokenizerMode::Posix`], single quotes keep all characters
//!   literal, double quotes unescape `\"` and `\\`, and unquoted backslashes
//!   escape whitespace, `"`, `'`, and `\`.

use std::error::Error;
use std::fmt;

/// Quoting and backslash handling rules for [`tokenize_command_with_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandTokenizerMode {
    /// Windows command tokenization: split on whitespace with single and double
    /// quotes while treating every backslash as a literal character.
    ///
    /// To embed a literal double quote in Windows mode, wrap the argument in
    /// single quotes (e.g. `'say "hi"'`) instead of writing `\"`.
    Windows,
    /// POSIX-style command tokenization: single quotes keep all characters
    /// literal, double quotes unescape `\"` and `\\`, and unquoted backslashes
    /// escape whitespace, `"`, `'`, and `\`.
    Posix,
}

impl CommandTokenizerMode {
    /// Returns the default tokenization mode for the current target OS
    /// ([`Self::Windows`] on Windows, [`Self::Posix`] elsewhere).
    #[must_use]
    pub const fn host_default() -> Self {
        #[cfg(windows)]
        {
            Self::Windows
        }
        #[cfg(not(windows))]
        {
            Self::Posix
        }
    }
}

impl Default for CommandTokenizerMode {
    fn default() -> Self {
        Self::host_default()
    }
}

/// Error returned when a command string contains an unclosed quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandTokenizeError {
    /// A single-quoted segment (`'...'`) was not closed before the end of input.
    UnterminatedSingleQuote,
    /// A double-quoted segment (`"..."`) was not closed before the end of input.
    UnterminatedDoubleQuote,
}

impl fmt::Display for CommandTokenizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnterminatedSingleQuote => f.write_str("unterminated single quote"),
            Self::UnterminatedDoubleQuote => f.write_str("unterminated double quote"),
        }
    }
}

impl Error for CommandTokenizeError {}

/// Splits `input` into command tokens using the current target OS's default
/// [`CommandTokenizerMode`] without invoking a shell.
///
/// On Windows, backslashes are always literal; wrap an argument in single
/// quotes to embed a literal double quote instead of writing `\"`.
pub fn tokenize_command(input: &str) -> Result<Vec<String>, CommandTokenizeError> {
    tokenize_command_with_mode(input, CommandTokenizerMode::host_default())
}

/// Splits `input` into command tokens using the explicit `mode` without
/// invoking a shell.
///
/// In [`CommandTokenizerMode::Windows`], every backslash is preserved literally
/// both inside and outside quotes; wrap an argument in single quotes to embed a
/// literal double quote instead of writing `\"`.
pub fn tokenize_command_with_mode(
    input: &str,
    mode: CommandTokenizerMode,
) -> Result<Vec<String>, CommandTokenizeError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' if mode == CommandTokenizerMode::Posix => match chars.peek().copied() {
                    Some('"' | '\\') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                },
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' if mode == CommandTokenizerMode::Posix => {
                in_token = true;
                match chars.peek().copied() {
                    Some(next) if next.is_whitespace() || matches!(next, '"' | '\'' | '\\') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                current.push(ch);
            }
        }
    }

    if in_single {
        return Err(CommandTokenizeError::UnterminatedSingleQuote);
    }
    if in_double {
        return Err(CommandTokenizeError::UnterminatedDoubleQuote);
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests;

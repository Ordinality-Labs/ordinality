//! Incremental, single-pass HTTP/1.1 chunked transfer-coding decoder.
//!
//! Consumes arbitrary wire byte slices in O(N) time without re-scanning
//! previously processed bytes, enforces both decoded body (`max_bytes`) and
//! total wire-byte (`total_budget`) bounds on every step, and reports whether
//! unconsumed trailing bytes remain after the final chunk terminator so
//! callers can preserve exact HTTP/1.1 keep-alive reuse semantics.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![warn(missing_docs, missing_debug_implementations)]

use std::fmt;

/// Errors produced while incrementally decoding an HTTP/1.1 chunked body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkedError {
    /// Decoded body bytes would exceed the configured `max_bytes` limit.
    BodyTooLarge,
    /// Total wire bytes processed would exceed the configured `total_budget` limit.
    WireBudgetExceeded,
    /// A chunk size header line was not valid UTF-8.
    InvalidSizeHeader,
    /// A chunk size header line contained an empty hexadecimal length.
    EmptyChunkSize,
    /// A chunk size header line contained an invalid or overflowing hexadecimal length.
    InvalidHexLength,
    /// Chunk payload was not followed by a valid `\r\n` terminator.
    MalformedFraming,
    /// The stream ended before the terminating zero-length chunk and trailer terminator.
    Truncated,
}

impl fmt::Display for ChunkedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BodyTooLarge => f.write_str("chunked response exceeded maximum allowed size"),
            Self::WireBudgetExceeded => {
                f.write_str("chunked response exceeded total wire-byte budget")
            }
            Self::InvalidSizeHeader => f.write_str("invalid chunked size header"),
            Self::EmptyChunkSize => f.write_str("empty chunked hex length"),
            Self::InvalidHexLength => f.write_str("invalid chunked hex length"),
            Self::MalformedFraming => f.write_str("malformed chunked framing"),
            Self::Truncated => f.write_str("truncated chunked HTTP body"),
        }
    }
}

impl std::error::Error for ChunkedError {}

/// Outcome of feeding a slice of wire bytes into [`ChunkedDecoder::push`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkedStep {
    /// More wire bytes are required before the chunked body is complete.
    NeedMore,
    /// The terminating `0\r\n` chunk and final empty trailer line were decoded.
    Complete {
        /// Number of bytes consumed from the slice passed to `push`.
        consumed: usize,
        /// Number of unconsumed bytes remaining in the slice after the chunked body terminator.
        trailing_bytes: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodeState {
    SizeLine,
    ChunkData { remaining: usize },
    ChunkTrailingCr,
    ChunkTrailingLf,
    TrailerLine,
    Done,
    Failed,
}

enum LineStep {
    NeedMore,
    Complete { advance: usize, from_buf: bool },
}

/// Incremental, bounded HTTP/1.1 chunked transfer-coding decoder.
#[derive(Debug)]
pub struct ChunkedDecoder {
    max_bytes: usize,
    total_budget: usize,
    wire_bytes: usize,
    trailing_bytes: usize,
    state: DecodeState,
    line_buf: Vec<u8>,
    body: Vec<u8>,
}

impl ChunkedDecoder {
    /// Creates a new incremental chunked decoder enforcing `max_bytes` on the
    /// decoded payload and `total_budget` on the total wire bytes processed.
    pub fn new(max_bytes: usize, total_budget: usize) -> Self {
        Self {
            max_bytes,
            total_budget,
            wire_bytes: 0,
            trailing_bytes: 0,
            state: DecodeState::SizeLine,
            line_buf: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Returns `true` once the terminating `0\r\n` chunk and final empty
    /// trailer line have been completely decoded.
    pub const fn is_complete(&self) -> bool {
        matches!(self.state, DecodeState::Done)
    }

    /// Returns the number of decoded payload bytes accumulated so far.
    pub fn decoded_len(&self) -> usize {
        self.body.len()
    }

    /// Returns the number of chunked wire bytes processed so far.
    pub const fn wire_bytes(&self) -> usize {
        self.wire_bytes
    }

    /// Returns `true` if unconsumed bytes remained after the final chunk terminator.
    pub const fn has_trailing_bytes(&self) -> bool {
        self.trailing_bytes > 0
    }

    /// Feeds the next slice of wire bytes into the decoder in a single forward pass.
    pub fn push(&mut self, input: &[u8]) -> Result<ChunkedStep, ChunkedError> {
        let mut cursor = 0usize;
        loop {
            if matches!(self.state, DecodeState::Done) {
                let trailing = input.len().saturating_sub(cursor);
                self.trailing_bytes = self.trailing_bytes.saturating_add(trailing);
                return Ok(ChunkedStep::Complete {
                    consumed: cursor,
                    trailing_bytes: trailing,
                });
            }
            if matches!(self.state, DecodeState::Failed) {
                return Err(ChunkedError::MalformedFraming);
            }
            let Some(rest) = input.get(cursor..) else {
                return Ok(ChunkedStep::NeedMore);
            };
            if rest.is_empty() {
                return Ok(ChunkedStep::NeedMore);
            }

            match self.state {
                DecodeState::SizeLine => match self.read_line_step(rest)? {
                    LineStep::NeedMore => return Ok(ChunkedStep::NeedMore),
                    LineStep::Complete { advance, from_buf } => {
                        let chunk_len = if from_buf {
                            let parsed = parse_chunk_size_line(&self.line_buf);
                            self.line_buf.clear();
                            parsed
                        } else {
                            let line_end = advance.saturating_sub(2);
                            let Some(line_slice) = rest.get(..line_end) else {
                                return self.fail(ChunkedError::MalformedFraming);
                            };
                            parse_chunk_size_line(line_slice)
                        };
                        let chunk_len = match chunk_len {
                            Ok(len) => len,
                            Err(err) => return self.fail(err),
                        };
                        let Some(next_cursor) = cursor.checked_add(advance) else {
                            return self.fail(ChunkedError::WireBudgetExceeded);
                        };
                        cursor = next_cursor;

                        if chunk_len == 0 {
                            self.state = DecodeState::TrailerLine;
                        } else {
                            let Some(next_body_len) = self.body.len().checked_add(chunk_len) else {
                                return self.fail(ChunkedError::BodyTooLarge);
                            };
                            if next_body_len > self.max_bytes {
                                return self.fail(ChunkedError::BodyTooLarge);
                            }
                            let Some(projected_wire) = self
                                .wire_bytes
                                .checked_add(chunk_len)
                                .and_then(|v| v.checked_add(2))
                            else {
                                return self.fail(ChunkedError::WireBudgetExceeded);
                            };
                            if projected_wire > self.total_budget {
                                return self.fail(ChunkedError::WireBudgetExceeded);
                            }
                            self.state = DecodeState::ChunkData {
                                remaining: chunk_len,
                            };
                        }
                    }
                },
                DecodeState::ChunkData { remaining } => {
                    let take = remaining.min(rest.len());
                    let Some(slice) = rest.get(..take) else {
                        return self.fail(ChunkedError::MalformedFraming);
                    };
                    self.charge_wire_bytes(take)?;
                    self.body.extend_from_slice(slice);
                    let Some(next_cursor) = cursor.checked_add(take) else {
                        return self.fail(ChunkedError::WireBudgetExceeded);
                    };
                    cursor = next_cursor;
                    let next_remaining = remaining.saturating_sub(take);
                    if next_remaining == 0 {
                        self.state = DecodeState::ChunkTrailingCr;
                    } else {
                        self.state = DecodeState::ChunkData {
                            remaining: next_remaining,
                        };
                    }
                }
                DecodeState::ChunkTrailingCr => {
                    let Some(&byte) = rest.first() else {
                        return Ok(ChunkedStep::NeedMore);
                    };
                    self.charge_wire_bytes(1)?;
                    let Some(next_cursor) = cursor.checked_add(1) else {
                        return self.fail(ChunkedError::WireBudgetExceeded);
                    };
                    cursor = next_cursor;
                    if byte != b'\r' {
                        return self.fail(ChunkedError::MalformedFraming);
                    }
                    self.state = DecodeState::ChunkTrailingLf;
                }
                DecodeState::ChunkTrailingLf => {
                    let Some(&byte) = rest.first() else {
                        return Ok(ChunkedStep::NeedMore);
                    };
                    self.charge_wire_bytes(1)?;
                    let Some(next_cursor) = cursor.checked_add(1) else {
                        return self.fail(ChunkedError::WireBudgetExceeded);
                    };
                    cursor = next_cursor;
                    if byte != b'\n' {
                        return self.fail(ChunkedError::MalformedFraming);
                    }
                    self.state = DecodeState::SizeLine;
                }
                DecodeState::TrailerLine => match self.read_line_step(rest)? {
                    LineStep::NeedMore => return Ok(ChunkedStep::NeedMore),
                    LineStep::Complete { advance, from_buf } => {
                        let is_empty = if from_buf {
                            let empty = self.line_buf.is_empty();
                            self.line_buf.clear();
                            empty
                        } else {
                            advance == 2
                        };
                        let Some(next_cursor) = cursor.checked_add(advance) else {
                            return self.fail(ChunkedError::WireBudgetExceeded);
                        };
                        cursor = next_cursor;
                        if is_empty {
                            self.state = DecodeState::Done;
                            let trailing = input.len().saturating_sub(cursor);
                            self.trailing_bytes = self.trailing_bytes.saturating_add(trailing);
                            return Ok(ChunkedStep::Complete {
                                consumed: cursor,
                                trailing_bytes: trailing,
                            });
                        }
                    }
                },
                DecodeState::Done | DecodeState::Failed => {}
            }
        }
    }

    /// Consumes the decoder and returns the decoded body if decoding reached
    /// the terminating `0\r\n` chunk and final empty trailer line.
    pub fn finish(self) -> Result<Vec<u8>, ChunkedError> {
        match self.state {
            DecodeState::Done => Ok(self.body),
            DecodeState::Failed => Err(ChunkedError::MalformedFraming),
            DecodeState::SizeLine
            | DecodeState::ChunkData { .. }
            | DecodeState::ChunkTrailingCr
            | DecodeState::ChunkTrailingLf
            | DecodeState::TrailerLine => Err(ChunkedError::Truncated),
        }
    }

    fn fail<T>(&mut self, err: ChunkedError) -> Result<T, ChunkedError> {
        self.state = DecodeState::Failed;
        Err(err)
    }

    fn charge_wire_bytes(&mut self, count: usize) -> Result<(), ChunkedError> {
        let Some(next) = self.wire_bytes.checked_add(count) else {
            return self.fail(ChunkedError::WireBudgetExceeded);
        };
        if next > self.total_budget {
            return self.fail(ChunkedError::WireBudgetExceeded);
        }
        self.wire_bytes = next;
        Ok(())
    }

    fn read_line_step(&mut self, rest: &[u8]) -> Result<LineStep, ChunkedError> {
        if self.line_buf.is_empty() {
            if let Some(rel_crlf) = find_crlf(rest) {
                let Some(advance) = rel_crlf.checked_add(2) else {
                    return self.fail(ChunkedError::WireBudgetExceeded);
                };
                self.charge_wire_bytes(advance)?;
                return Ok(LineStep::Complete {
                    advance,
                    from_buf: false,
                });
            }
            self.charge_wire_bytes(rest.len())?;
            self.line_buf.extend_from_slice(rest);
            return Ok(LineStep::NeedMore);
        }

        if self.line_buf.last() == Some(&b'\r') && rest.first() == Some(&b'\n') {
            self.charge_wire_bytes(1)?;
            let _ = self.line_buf.pop();
            return Ok(LineStep::Complete {
                advance: 1,
                from_buf: true,
            });
        }

        if let Some(rel_crlf) = find_crlf(rest) {
            let Some(advance) = rel_crlf.checked_add(2) else {
                return self.fail(ChunkedError::WireBudgetExceeded);
            };
            self.charge_wire_bytes(advance)?;
            let Some(prefix) = rest.get(..rel_crlf) else {
                return self.fail(ChunkedError::MalformedFraming);
            };
            self.line_buf.extend_from_slice(prefix);
            return Ok(LineStep::Complete {
                advance,
                from_buf: true,
            });
        }

        self.charge_wire_bytes(rest.len())?;
        self.line_buf.extend_from_slice(rest);
        Ok(LineStep::NeedMore)
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|window| window == b"\r\n")
}

fn parse_chunk_size_line(line_bytes: &[u8]) -> Result<usize, ChunkedError> {
    let size_line = std::str::from_utf8(line_bytes).map_err(|_| ChunkedError::InvalidSizeHeader)?;
    let size_part = size_line
        .split_once(';')
        .map_or(size_line, |(head, _)| head)
        .trim_matches(|c| c == ' ' || c == '\t');
    if size_part.is_empty() {
        return Err(ChunkedError::EmptyChunkSize);
    }
    if !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ChunkedError::InvalidHexLength);
    }
    usize::from_str_radix(size_part, 16).map_err(|_| ChunkedError::InvalidHexLength)
}

#[cfg(test)]
#[path = "chunked_tests.rs"]
mod tests;

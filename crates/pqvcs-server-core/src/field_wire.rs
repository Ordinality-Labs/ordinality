//! Shared field-tagged wire codec primitives for `pqvcs-server-core` protocol
//! formats (`delegation_revocation`, `delegation_v2`, `http_request`,
//! `merge_record`, `merge_resolution`, and `repo_binding`).

use std::fmt;

use crate::rec_codec::{MAX_LIST_ITEMS, MAX_RECORD_BYTES};

/// Machine-readable refusal code for a protocol-specific wire error label.
pub trait ErrorLabelCode: Copy {
    /// Stable machine-readable refusal code.
    fn code(self) -> &'static str;
}

/// Core refusal labels emitted by shared wire readers and writers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreWireLabel {
    UnknownRecord,
    Truncated,
    TrailingBytes,
    Malformed,
}

/// Maps shared [`CoreWireLabel`] values onto a protocol module's `ErrorLabel`.
pub(crate) trait FromCoreWireLabel: ErrorLabelCode {
    fn from_core(label: CoreWireLabel) -> Self;
}

/// A wire refusal with the table field name and decisive byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldWireError<L> {
    /// Refusal label.
    pub label: L,
    /// Field path using the names in the wire table.
    pub field: &'static str,
    /// Zero-based byte offset prescribed by table section 3.1/3.1a.
    pub offset: usize,
}

impl<L> FieldWireError<L> {
    pub(crate) const fn new(label: L, field: &'static str, offset: usize) -> Self {
        Self {
            label,
            field,
            offset,
        }
    }

    pub(crate) fn core(label: CoreWireLabel, field: &'static str, offset: usize) -> Self
    where
        L: FromCoreWireLabel,
    {
        Self::new(L::from_core(label), field, offset)
    }
}

impl<L: ErrorLabelCode> fmt::Display for FieldWireError<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.label.code(),
            self.field,
            self.offset
        )
    }
}

impl<L: ErrorLabelCode + fmt::Debug> std::error::Error for FieldWireError<L> {}

pub(crate) fn put_u(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_n<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    len: usize,
    field: &'static str,
) -> Result<(), FieldWireError<L>> {
    let at = out.len();
    let len = u32::try_from(len)
        .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, at))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

pub(crate) fn put_b<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    bytes: &[u8],
    field: &'static str,
) -> Result<usize, FieldWireError<L>> {
    put_n(out, bytes.len(), field)?;
    let content = out.len();
    out.extend_from_slice(bytes);
    Ok(content)
}

fn ensure_record_room<L: FromCoreWireLabel>(
    out: &[u8],
    additional: usize,
    field: &'static str,
) -> Result<(), FieldWireError<L>> {
    out.len()
        .checked_add(additional)
        .filter(|end| *end <= MAX_RECORD_BYTES)
        .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, out.len()))?;
    Ok(())
}

pub(crate) fn put_u_bounded<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    value: u64,
) -> Result<(), FieldWireError<L>> {
    ensure_record_room(out, 8, "record")?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

pub(crate) fn put_list_count<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    count: usize,
    field: &'static str,
) -> Result<(), FieldWireError<L>> {
    if count > MAX_LIST_ITEMS {
        return Err(FieldWireError::core(
            CoreWireLabel::Malformed,
            field,
            out.len(),
        ));
    }
    put_n_bounded(out, count, field)
}

pub(crate) fn put_n_bounded<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    len: usize,
    field: &'static str,
) -> Result<(), FieldWireError<L>> {
    let at = out.len();
    ensure_record_room(out, 4, field)?;
    let len = u32::try_from(len)
        .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, at))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

pub(crate) fn put_b_bounded<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    bytes: &[u8],
    field: &'static str,
) -> Result<usize, FieldWireError<L>> {
    ensure_record_room(out, 4, field)?;
    let end = out
        .len()
        .checked_add(4)
        .and_then(|end| end.checked_add(bytes.len()))
        .filter(|end| *end <= MAX_RECORD_BYTES)
        .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, out.len()))?;
    let _ = end;
    put_n_bounded(out, bytes.len(), field)?;
    let content = out.len();
    out.extend_from_slice(bytes);
    Ok(content)
}

/// A byte-string span and the positions needed by table section 3.1a.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Span<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) prefix: usize,
    pub(crate) content: usize,
}

/// Forward-only input cursor. All multi-byte arithmetic is checked before use.
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    pub(crate) fn take<L: FromCoreWireLabel>(
        &mut self,
        len: usize,
        field: &'static str,
    ) -> Result<&'a [u8], FieldWireError<L>> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.input.len());
        let Some(end) = end else {
            return Err(FieldWireError::core(
                CoreWireLabel::Truncated,
                field,
                self.input.len(),
            ));
        };
        let bytes = self.input.get(self.pos..end).ok_or_else(|| {
            FieldWireError::core(CoreWireLabel::Truncated, field, self.input.len())
        })?;
        self.pos = end;
        Ok(bytes)
    }

    pub(crate) fn tag<L: FromCoreWireLabel>(
        &mut self,
        tag: &[u8],
    ) -> Result<(), FieldWireError<L>> {
        if self.input.len() < tag.len() {
            if tag.starts_with(self.input) {
                return Err(FieldWireError::core(
                    CoreWireLabel::Truncated,
                    "tag",
                    self.input.len(),
                ));
            }
            return Err(FieldWireError::core(CoreWireLabel::UnknownRecord, "tag", 0));
        }
        if self.input.get(..tag.len()) == Some(tag) {
            self.pos = tag.len();
            Ok(())
        } else {
            Err(FieldWireError::core(CoreWireLabel::UnknownRecord, "tag", 0))
        }
    }

    pub(crate) fn u<L: FromCoreWireLabel>(
        &mut self,
        field: &'static str,
    ) -> Result<(u64, usize), FieldWireError<L>> {
        let start = self.pos;
        let bytes = self.take(8, field)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        Ok((u64::from_be_bytes(raw), start.saturating_add(7)))
    }

    pub(crate) fn n<L: FromCoreWireLabel>(
        &mut self,
        field: &'static str,
    ) -> Result<(u32, usize), FieldWireError<L>> {
        let prefix = self.pos;
        let bytes = self.take(4, field)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        Ok((u32::from_be_bytes(raw), prefix))
    }

    pub(crate) fn b<L: FromCoreWireLabel>(
        &mut self,
        field: &'static str,
    ) -> Result<Span<'a>, FieldWireError<L>> {
        let (len32, prefix) = self.n(field)?;
        let len = usize::try_from(len32)
            .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, prefix))?;
        if len > self.remaining() {
            return Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                prefix,
            ));
        }
        let content = self.pos;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, prefix))?;
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, prefix))?;
        self.pos = end;
        Ok(Span {
            bytes,
            prefix,
            content,
        })
    }

    pub(crate) fn b_max<L: FromCoreWireLabel>(
        &mut self,
        max: usize,
        field: &'static str,
    ) -> Result<Span<'a>, FieldWireError<L>> {
        let span = self.b(field)?;
        if span.bytes.len() <= max {
            Ok(span)
        } else {
            Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                span.prefix,
            ))
        }
    }

    pub(crate) fn fixed_b<L: FromCoreWireLabel>(
        &mut self,
        width: usize,
        field: &'static str,
    ) -> Result<Span<'a>, FieldWireError<L>> {
        let span = self.b(field)?;
        if span.bytes.len() == width {
            Ok(span)
        } else {
            Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                span.prefix,
            ))
        }
    }

    pub(crate) fn count<L: FromCoreWireLabel>(
        &mut self,
        min_item_len: usize,
        field: &'static str,
    ) -> Result<(usize, usize), FieldWireError<L>> {
        let (count32, count_at) = self.n(field)?;
        let count = usize::try_from(count32)
            .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, count_at))?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, count_at))?;
        if needed > self.remaining() {
            return Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                count_at,
            ));
        }
        Ok((count, count_at))
    }

    pub(crate) fn count_bounded<L: FromCoreWireLabel>(
        &mut self,
        min_item_len: usize,
        field: &'static str,
    ) -> Result<(usize, usize), FieldWireError<L>> {
        let (count32, count_at) = self.n(field)?;
        let count = usize::try_from(count32)
            .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, count_at))?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, count_at))?;
        if count > MAX_LIST_ITEMS || needed > self.remaining() {
            return Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                count_at,
            ));
        }
        Ok((count, count_at))
    }

    pub(crate) fn finish<L: FromCoreWireLabel>(&self) -> Result<(), FieldWireError<L>> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(FieldWireError::core(
                CoreWireLabel::TrailingBytes,
                "trailing",
                self.pos,
            ))
        }
    }
}

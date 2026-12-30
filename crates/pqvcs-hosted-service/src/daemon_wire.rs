//! Shared wire-frame codec helpers for hosted daemon modules.

use pqvcs_hosted_net::TransportError;
use pqvcs_server_foundation::rec_codec::{put_b, Reader};

pub(crate) fn malformed(field: &'static str) -> TransportError {
    TransportError::MalformedFrame(field)
}

pub fn rejected(code: &'static str) -> TransportError {
    TransportError::Rejected(code.to_owned())
}

pub(crate) fn pb(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TransportError> {
    put_b(out, bytes).map_err(|_| malformed("bytes"))
}

pub(crate) fn rb(reader: &mut Reader<'_>, field: &'static str) -> Result<Vec<u8>, TransportError> {
    Ok(reader.b().map_err(|_| malformed(field))?.bytes.to_vec())
}

pub(crate) fn ru(reader: &mut Reader<'_>, field: &'static str) -> Result<u64, TransportError> {
    reader.u64().map_err(|_| malformed(field))
}

pub(crate) fn rk(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 48], TransportError> {
    reader.k().map_err(|_| malformed(field))
}

pub(crate) fn rd(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 16], TransportError> {
    reader.d().map_err(|_| malformed(field))
}

pub(crate) fn finish(reader: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if reader.pos() == len {
        Ok(())
    } else {
        Err(malformed("trailing"))
    }
}

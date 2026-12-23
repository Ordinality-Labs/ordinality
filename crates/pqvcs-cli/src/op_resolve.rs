//! Shared `Op_ID` selector resolution for `ord undo --op`, `ord op show`,
//! and `ord op diff`.

use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::{IndexedOp, OpIndex};

/// The Operation named by an Op_ID digest prefix: lowercase hex, at least six
/// digits, optionally after the Repository's hash name and a colon.
pub(crate) fn resolve_op(idx: &OpIndex, prefix: &str) -> Result<IndexedOp, CliError> {
    let unknown = || CliError::Kernel(KernelError::InvalidParams("unknown operation"));
    let digits = match prefix.split_once(':') {
        Some((name, digits)) => {
            let matches = idx
                .ops()
                .first()
                .is_some_and(|op| op.op_id.alg().name() == name);
            if !matches {
                return Err(unknown());
            }
            digits
        }
        None => prefix,
    };
    let hex_digits = digits
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if digits.len() < 6 || !hex_digits {
        return Err(unknown());
    }
    let matches: Vec<&IndexedOp> = idx
        .ops()
        .iter()
        .filter(|op| hex::encode(op.op_id.digest()).starts_with(digits))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(unknown()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous operation",
        ))),
    }
}

/// Resolves `@` to the latest Operation in the log, or delegates any other
/// selector to [`resolve_op`].
pub(crate) fn resolve_op_or_latest(idx: &OpIndex, spec: &str) -> Result<IndexedOp, CliError> {
    if spec == "@" {
        return idx
            .ops()
            .last()
            .cloned()
            .ok_or(CliError::Kernel(KernelError::InvalidParams(
                "unknown operation",
            )));
    }
    resolve_op(idx, spec)
}

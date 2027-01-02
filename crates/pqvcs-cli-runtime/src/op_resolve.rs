//! Shared `Op_ID` selector resolution for `ord undo --op`, `ord op show`,
//! and `ord op diff`.

use crate::error::CliError;
use crate::ops::{IndexedOp, OpIndex};

/// The Operation named by an Op_ID digest prefix: lowercase hex, at least six
/// digits, optionally after the Repository's hash name and a colon.
pub fn resolve_op(idx: &OpIndex, prefix: &str) -> Result<IndexedOp, CliError> {
    let unknown = || CliError::UnknownOperation(prefix.to_owned());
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
        _ => {
            let candidates = matches
                .iter()
                .take(5)
                .map(|op| {
                    let short: String = hex::encode(op.op_id.digest()).chars().take(12).collect();
                    format!("{}:{short}", op.op_id.alg().name())
                })
                .collect();
            Err(CliError::AmbiguousOperation {
                prefix: prefix.to_owned(),
                candidates,
            })
        }
    }
}

/// Resolves `@` to the latest Operation in the log, or delegates any other
/// selector to [`resolve_op`].
pub fn resolve_op_or_latest(idx: &OpIndex, spec: &str) -> Result<IndexedOp, CliError> {
    if spec == "@" {
        return idx
            .recent_ops(1)
            .into_iter()
            .next()
            .ok_or_else(|| CliError::UnknownOperation(spec.to_owned()));
    }
    resolve_op(idx, spec)
}

#[cfg(test)]
mod tests {
    use super::{resolve_op, CliError};

    #[test]
    fn resolve_op_returns_unknown_operation_for_bad_or_missing_prefix() {
        let f = crate::ops::test_support::fixture();
        let err = resolve_op(&f.idx, "deadbeef").unwrap_err();
        assert!(
            matches!(err, CliError::UnknownOperation(ref s) if s == "deadbeef"),
            "expected UnknownOperation, got {err:?}"
        );
        assert_eq!(err.stable_kind(), "unknown_operation");

        let short = resolve_op(&f.idx, "abc").unwrap_err();
        assert!(matches!(short, CliError::UnknownOperation(ref s) if s == "abc"));

        let bad_alg = resolve_op(&f.idx, "md5:deadbeef").unwrap_err();
        assert!(matches!(
            bad_alg,
            CliError::UnknownOperation(ref s) if s == "md5:deadbeef"
        ));
    }
}

//! Streaming SHA-384 input digest helpers for archive intake and export idempotency.

use std::collections::BTreeSet;

use aws_lc_rs::digest;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, RecordError, RecordErrorKind};
use pqvcs_wire::hosted_enrollment::HostedScope;
use pqvcs_wire::sha384;

use super::types::{HostedArchiveError, ProofSetInput};
use super::{EXPORT_INPUT_TAG, INTAKE_INPUT_TAG};

pub(super) fn update_u64(ctx: &mut digest::Context, v: u64) {
    ctx.update(&v.to_be_bytes());
}

#[doc(hidden)]
pub fn update_n(ctx: &mut digest::Context, v: usize) -> Result<(), RecordError> {
    let n = u32::try_from(v).map_err(|_| RecordError::new(RecordErrorKind::Malformed, 0))?;
    ctx.update(&n.to_be_bytes());
    Ok(())
}

pub(super) fn update_b(ctx: &mut digest::Context, bytes: &[u8]) -> Result<(), RecordError> {
    update_n(ctx, bytes.len())?;
    ctx.update(bytes);
    Ok(())
}

#[doc(hidden)]
pub fn intake_input_digest(input: &ProofSetInput) -> Result<[u8; 48], HostedArchiveError> {
    let mut ctx = digest::Context::new(&digest::SHA384);
    ctx.update(INTAKE_INPUT_TAG);
    let mut scope_bytes = Vec::new();
    input.scope.encode(&mut scope_bytes)?;
    ctx.update(&scope_bytes);
    update_b(&mut ctx, &input.target)?;
    update_b(&mut ctx, input.proof_name.as_bytes())?;
    update_b(&mut ctx, &input.proof_bytes)?;
    update_n(&mut ctx, input.objects.len())?;
    for object in &input.objects {
        update_b(&mut ctx, object.name.as_bytes())?;
        update_u64(&mut ctx, object.kind.code());
        update_u64(&mut ctx, object.class.code());
        update_b(&mut ctx, &object.object_id)?;
        update_b(&mut ctx, &object.bytes)?;
        update_u64(&mut ctx, object.in_declared_closure as u64);
    }
    update_u64(&mut ctx, input.evaluation_time_ms.is_some() as u64);
    update_u64(&mut ctx, input.evaluation_time_ms.unwrap_or(0));
    update_n(&mut ctx, input.object_roots.len())?;
    for root in &input.object_roots {
        update_b(&mut ctx, root.as_bytes())?;
    }
    let digest = ctx.finish();
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

pub(super) fn export_input_digest(
    scope: &HostedScope,
    proof_ids: &BTreeSet<[u8; 48]>,
) -> Result<[u8; 48], HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(EXPORT_INPUT_TAG);
    scope.encode(&mut out)?;
    put_n(&mut out, proof_ids.len())?;
    for proof_id in proof_ids {
        put_b(&mut out, proof_id)?;
    }
    Ok(sha384(&out))
}

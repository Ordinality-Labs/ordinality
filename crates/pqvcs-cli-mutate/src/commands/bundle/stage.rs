use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;

pub(super) fn stage_verified_objects(
    batch: &dyn ObjectStore,
    objects: &[(ObjectId, Vec<u8>)],
) -> Result<u64, CliError> {
    let expected_objects = u64::try_from(objects.len()).unwrap_or(u64::MAX);
    let expected_bytes = objects.iter().fold(0u64, |acc, (_, raw)| {
        acc.saturating_add(u64::try_from(raw.len()).unwrap_or(u64::MAX))
    });
    batch.hint_expected_size(expected_objects, expected_bytes);

    let raw_slices: Vec<&[u8]> = objects.iter().map(|(_, raw)| raw.as_slice()).collect();
    let written_ids = batch.put_batch(&raw_slices)?;
    if written_ids.len() != objects.len() {
        return Err(CliError::Bundle(format!(
            "staged object count mismatch: expected {}, got {}",
            objects.len(),
            written_ids.len()
        )));
    }

    let mut stored_objects: u64 = 0;
    for ((expected_id, _), written_id) in objects.iter().zip(written_ids) {
        if written_id != *expected_id {
            return Err(CliError::Bundle(format!(
                "staged object digest mismatch: expected {}, got {}",
                expected_id.render(),
                written_id.render()
            )));
        }
        stored_objects = stored_objects.saturating_add(1);
    }
    Ok(stored_objects)
}

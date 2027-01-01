//! Cross-process binary disk cache for `m6_witness` baselines (`operator_key`,
//! `roster_pin`, `published_baseline`, and `completed_baseline`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{FenceToken, PublishReceipt};
use pqvcs_server_proofs::hosted_witness::{
    HostedWitnessReceipt, HostedWitnessRequest, WitnessRosterPin,
};
use pqvcs_server_proofs::publication_pair::PublicationHead;
use pqvcs_server_proofs::witness_quorum::{
    WitnessQuorumReport, WitnessQuorumResponse, WitnessStrictHead,
};
use pqvcs_server_sim::SimFs;
use pqvcs_server_sim_test_support::encoding::hex;
use pqvcs_server_sim_test_support::m6_signed_proof_cache::{
    atomic_write_file, BinaryCacheReader, BinaryCacheWriter,
};
use pqvcs_server_sim_test_support::publication::WitnessFixture;

const WITNESS_BASELINES_CACHE_VERSION: u32 = 2;
const WITNESS_BASELINES_CACHE_MAGIC: [u8; 4] = *b"OM6W";
const WITNESS_PUBLISHED_CACHE_MAGIC: [u8; 4] = *b"OM6Q";
const WITNESS_COMPLETED_CACHE_MAGIC: [u8; 4] = *b"OM6C";

#[derive(Clone)]
pub(crate) struct PublishedWitnessBaseline {
    pub(crate) operator_keys: [[u8; 48]; 4],
    pub(crate) roster_pin: WitnessRosterPin,
    pub(crate) published: (WitnessFixture, WitnessQuorumReport),
}

#[derive(Clone)]
pub(crate) struct CompletedWitnessBaseline {
    pub(crate) operator_keys: [[u8; 48]; 4],
    pub(crate) roster_pin: WitnessRosterPin,
    pub(crate) completed: (
        WitnessFixture,
        HostedWitnessRequest,
        WitnessQuorumReport,
        HostedWitnessReceipt,
    ),
}

#[derive(Clone)]
pub(crate) struct WitnessBaselines {
    pub(crate) operator_keys: [[u8; 48]; 4],
    pub(crate) roster_pin: WitnessRosterPin,
    pub(crate) published: (WitnessFixture, WitnessQuorumReport),
    pub(crate) completed: (
        WitnessFixture,
        HostedWitnessRequest,
        WitnessQuorumReport,
        HostedWitnessReceipt,
    ),
}

pub(crate) fn witness_baselines_cache_key(seed_parts: &[&[u8]]) -> String {
    let mut h1 = 0x51a7_3c91u32;
    let mut h2 = 0x9e37_79b9u32;
    let ver = WITNESS_BASELINES_CACHE_VERSION.to_le_bytes();
    h1 = crc32c::crc32c_append(h1, &ver);
    h2 = crc32c::crc32c_append(h2, &ver);
    for part in seed_parts {
        let len = u64::try_from(part.len())
            .expect("seed part length fits in u64")
            .to_le_bytes();
        h1 = crc32c::crc32c_append(h1, &len);
        h1 = crc32c::crc32c_append(h1, part);
        h2 = crc32c::crc32c_append(h2 ^ 0xa5a5_5a5a, part);
        h2 = crc32c::crc32c_append(h2, &len);
    }
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&h1.to_le_bytes());
    out[4..].copy_from_slice(&h2.to_le_bytes());
    hex(&out)
}

pub(crate) fn witness_baselines_cache_path(cache_dir: &Path, cache_key: &str) -> PathBuf {
    cache_dir.join(format!(
        "witness-baselines-v{WITNESS_BASELINES_CACHE_VERSION}-{cache_key}.bin"
    ))
}

fn write_typed_id(writer: &mut BinaryCacheWriter, id: &TypedId) {
    writer.write_bytes(id.alg.name());
    writer.write_bytes(&id.digest);
}

fn read_typed_id(reader: &mut BinaryCacheReader<'_>) -> Option<TypedId> {
    let alg = HashAlg::from_name(reader.read_bytes()?)?;
    let digest = reader.read_bytes_vec()?;
    if digest.len() != alg.width() {
        return None;
    }
    Some(TypedId { alg, digest })
}

fn write_publication_head(writer: &mut BinaryCacheWriter, head: &PublicationHead) {
    writer.write_u64(head.tree_size);
    writer.write_bytes(&head.tree_root);
    writer.write_len(head.frontier.len());
    for entry in &head.frontier {
        writer.write_bytes(entry);
    }
    writer.write_u64(head.anchor_position);
    write_typed_id(writer, &head.anchor_payload_id);
    writer.write_u64(head.dependent_position);
    write_typed_id(writer, &head.dependent_payload_id);
    writer.write_u64(head.identity_size);
    write_typed_id(writer, &head.identity_root);
    writer.write_u64(head.cut_size);
    write_typed_id(writer, &head.cut_root);
    writer.write_u64(head.heartbeat_serial);
    writer.write_u64(head.checkpoint_ms);
    writer.write_u64(head.covered_through_ms);
}

fn read_publication_head(reader: &mut BinaryCacheReader<'_>) -> Option<PublicationHead> {
    let tree_size = reader.read_u64()?;
    let tree_root = reader.read_bytes_vec()?;
    let frontier_len = reader.read_len()?;
    let mut frontier = Vec::with_capacity(frontier_len.min(reader.remaining()));
    for _ in 0..frontier_len {
        frontier.push(reader.read_bytes_vec()?);
    }
    let anchor_position = reader.read_u64()?;
    let anchor_payload_id = read_typed_id(reader)?;
    let dependent_position = reader.read_u64()?;
    let dependent_payload_id = read_typed_id(reader)?;
    let identity_size = reader.read_u64()?;
    let identity_root = read_typed_id(reader)?;
    let cut_size = reader.read_u64()?;
    let cut_root = read_typed_id(reader)?;
    let heartbeat_serial = reader.read_u64()?;
    let checkpoint_ms = reader.read_u64()?;
    let covered_through_ms = reader.read_u64()?;
    Some(PublicationHead {
        tree_size,
        tree_root,
        frontier,
        anchor_position,
        anchor_payload_id,
        dependent_position,
        dependent_payload_id,
        identity_size,
        identity_root,
        cut_size,
        cut_root,
        heartbeat_serial,
        checkpoint_ms,
        covered_through_ms,
    })
}

fn write_witness_fixture(writer: &mut BinaryCacheWriter, fixture: &WitnessFixture) {
    writer.write_bytes(&fixture.fs.encode_snapshot());
    write_publication_head(writer, &fixture.head);
    writer.write_bytes(&fixture.anchor);
    writer.write_bytes(&fixture.dependent);
}

fn read_witness_fixture(reader: &mut BinaryCacheReader<'_>) -> Option<WitnessFixture> {
    let fs = SimFs::decode_snapshot(reader.read_bytes()?)?;
    let head = read_publication_head(reader)?;
    let anchor = reader.read_bytes_vec()?;
    let dependent = reader.read_bytes_vec()?;
    Some(WitnessFixture {
        fs,
        head,
        anchor,
        dependent,
    })
}

fn write_operator_set(writer: &mut BinaryCacheWriter, operators: &BTreeSet<[u8; 16]>) {
    writer.write_len(operators.len());
    for operator in operators {
        writer.write_fixed(operator);
    }
}

fn read_operator_set(reader: &mut BinaryCacheReader<'_>) -> Option<BTreeSet<[u8; 16]>> {
    let count = reader.read_len()?;
    if count > reader.remaining() / 16 {
        return None;
    }
    let mut operators = BTreeSet::new();
    for _ in 0..count {
        operators.insert(reader.read_fixed::<16>()?);
    }
    Some(operators)
}

fn write_quorum_report(writer: &mut BinaryCacheWriter, report: &WitnessQuorumReport) {
    writer.write_u64(report.tree_size);
    writer.write_bytes(&report.tree_root);
    writer.write_u64(report.required_operators);
    write_operator_set(writer, &report.operators);
    writer.write_len(report.strict_heads.len());
    for head in &report.strict_heads {
        write_typed_id(writer, &head.payload);
        write_operator_set(writer, &head.operators);
    }
    writer.write_bytes(&report.response.signed_note);
    writer.write_len(report.response.strict_items.len());
    for item in &report.response.strict_items {
        writer.write_bytes(item);
    }
    writer.write_u64(report.state_receipt.generation);
    writer.write_u64(report.state_receipt.fence.get());
}

fn read_quorum_report(reader: &mut BinaryCacheReader<'_>) -> Option<WitnessQuorumReport> {
    let tree_size = reader.read_u64()?;
    let tree_root = reader.read_bytes_vec()?;
    let required_operators = reader.read_u64()?;
    let operators = read_operator_set(reader)?;
    let strict_head_count = reader.read_len()?;
    let mut strict_heads = Vec::with_capacity(strict_head_count.min(reader.remaining()));
    for _ in 0..strict_head_count {
        let payload = read_typed_id(reader)?;
        let head_operators = read_operator_set(reader)?;
        strict_heads.push(WitnessStrictHead {
            payload,
            operators: head_operators,
        });
    }
    let signed_note = reader.read_bytes_vec()?;
    let strict_item_count = reader.read_len()?;
    let mut strict_items = Vec::with_capacity(strict_item_count.min(reader.remaining()));
    for _ in 0..strict_item_count {
        strict_items.push(reader.read_bytes_vec()?);
    }
    let generation = reader.read_u64()?;
    let fence = FenceToken::new(reader.read_u64()?);
    Some(WitnessQuorumReport {
        tree_size,
        tree_root,
        required_operators,
        operators,
        strict_heads,
        response: WitnessQuorumResponse {
            signed_note,
            strict_items,
        },
        state_receipt: PublishReceipt { generation, fence },
    })
}

fn write_roster_pin(writer: &mut BinaryCacheWriter, pin: &WitnessRosterPin) {
    writer.write_fixed(&pin.digest);
    writer.write_u64(pin.epoch);
    writer.write_u64(pin.q);
    writer.write_u64(pin.f);
    write_operator_set(writer, &pin.operators);
}

fn read_roster_pin(reader: &mut BinaryCacheReader<'_>) -> Option<WitnessRosterPin> {
    let digest = reader.read_fixed::<48>()?;
    let epoch = reader.read_u64()?;
    let q = reader.read_u64()?;
    let f = reader.read_u64()?;
    let operators = read_operator_set(reader)?;
    Some(WitnessRosterPin {
        digest,
        epoch,
        q,
        f,
        operators,
    })
}

fn serialize_witness_baselines(cache_key: &str, baselines: &WitnessBaselines) -> Vec<u8> {
    let mut writer = BinaryCacheWriter::with_header(
        WITNESS_BASELINES_CACHE_MAGIC,
        WITNESS_BASELINES_CACHE_VERSION,
    );
    writer.write_str(cache_key);
    for key in &baselines.operator_keys {
        writer.write_fixed(key);
    }
    write_roster_pin(&mut writer, &baselines.roster_pin);
    write_witness_fixture(&mut writer, &baselines.published.0);
    write_quorum_report(&mut writer, &baselines.published.1);
    write_witness_fixture(&mut writer, &baselines.completed.0);
    let request_bytes = baselines
        .completed
        .1
        .encode_vec()
        .expect("encode hosted witness request");
    writer.write_bytes(&request_bytes);
    write_quorum_report(&mut writer, &baselines.completed.2);
    let receipt_bytes = baselines
        .completed
        .3
        .encode_vec()
        .expect("encode hosted witness receipt");
    writer.write_bytes(&receipt_bytes);
    writer.finish()
}

fn deserialize_witness_baselines(bytes: &[u8], expected_key: &str) -> Option<WitnessBaselines> {
    let mut reader = BinaryCacheReader::with_header(
        bytes,
        WITNESS_BASELINES_CACHE_MAGIC,
        WITNESS_BASELINES_CACHE_VERSION,
    )?;
    if reader.read_str()? != expected_key {
        return None;
    }
    let operator_keys = [
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
    ];
    let roster_pin = read_roster_pin(&mut reader)?;
    let published_fixture = read_witness_fixture(&mut reader)?;
    let published_report = read_quorum_report(&mut reader)?;
    let completed_fixture = read_witness_fixture(&mut reader)?;
    let request = HostedWitnessRequest::decode_vec(reader.read_bytes()?).ok()?;
    let completed_report = read_quorum_report(&mut reader)?;
    let receipt = HostedWitnessReceipt::decode_vec(reader.read_bytes()?).ok()?;
    reader.finish()?;
    Some(WitnessBaselines {
        operator_keys,
        roster_pin,
        published: (published_fixture, published_report),
        completed: (completed_fixture, request, completed_report, receipt),
    })
}

pub(crate) fn load_or_build_witness_baselines_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    build: F,
) -> WitnessBaselines
where
    F: FnOnce() -> WitnessBaselines,
{
    let cache_path = witness_baselines_cache_path(cache_dir, cache_key);
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_witness_baselines(&bytes, cache_key)
    {
        return cached;
    }
    let baselines = build();
    let encoded = serialize_witness_baselines(cache_key, &baselines);
    let _ = atomic_write_file(&cache_path, &encoded);
    baselines
}

fn serialize_published_baseline(cache_key: &str, baseline: &PublishedWitnessBaseline) -> Vec<u8> {
    let mut writer = BinaryCacheWriter::with_header(
        WITNESS_PUBLISHED_CACHE_MAGIC,
        WITNESS_BASELINES_CACHE_VERSION,
    );
    writer.write_str(cache_key);
    for key in &baseline.operator_keys {
        writer.write_fixed(key);
    }
    write_roster_pin(&mut writer, &baseline.roster_pin);
    write_witness_fixture(&mut writer, &baseline.published.0);
    write_quorum_report(&mut writer, &baseline.published.1);
    writer.finish()
}

fn deserialize_published_baseline(
    bytes: &[u8],
    expected_key: &str,
) -> Option<PublishedWitnessBaseline> {
    let mut reader = BinaryCacheReader::with_header(
        bytes,
        WITNESS_PUBLISHED_CACHE_MAGIC,
        WITNESS_BASELINES_CACHE_VERSION,
    )?;
    if reader.read_str()? != expected_key {
        return None;
    }
    let operator_keys = [
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
    ];
    let roster_pin = read_roster_pin(&mut reader)?;
    let published_fixture = read_witness_fixture(&mut reader)?;
    let published_report = read_quorum_report(&mut reader)?;
    reader.finish()?;
    Some(PublishedWitnessBaseline {
        operator_keys,
        roster_pin,
        published: (published_fixture, published_report),
    })
}

fn serialize_completed_baseline(cache_key: &str, baseline: &CompletedWitnessBaseline) -> Vec<u8> {
    let mut writer = BinaryCacheWriter::with_header(
        WITNESS_COMPLETED_CACHE_MAGIC,
        WITNESS_BASELINES_CACHE_VERSION,
    );
    writer.write_str(cache_key);
    for key in &baseline.operator_keys {
        writer.write_fixed(key);
    }
    write_roster_pin(&mut writer, &baseline.roster_pin);
    write_witness_fixture(&mut writer, &baseline.completed.0);
    let request_bytes = baseline
        .completed
        .1
        .encode_vec()
        .expect("encode hosted witness request");
    writer.write_bytes(&request_bytes);
    write_quorum_report(&mut writer, &baseline.completed.2);
    let receipt_bytes = baseline
        .completed
        .3
        .encode_vec()
        .expect("encode hosted witness receipt");
    writer.write_bytes(&receipt_bytes);
    writer.finish()
}

fn deserialize_completed_baseline(
    bytes: &[u8],
    expected_key: &str,
) -> Option<CompletedWitnessBaseline> {
    let mut reader = BinaryCacheReader::with_header(
        bytes,
        WITNESS_COMPLETED_CACHE_MAGIC,
        WITNESS_BASELINES_CACHE_VERSION,
    )?;
    if reader.read_str()? != expected_key {
        return None;
    }
    let operator_keys = [
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
        reader.read_fixed::<48>()?,
    ];
    let roster_pin = read_roster_pin(&mut reader)?;
    let completed_fixture = read_witness_fixture(&mut reader)?;
    let request = HostedWitnessRequest::decode_vec(reader.read_bytes()?).ok()?;
    let completed_report = read_quorum_report(&mut reader)?;
    let receipt = HostedWitnessReceipt::decode_vec(reader.read_bytes()?).ok()?;
    reader.finish()?;
    Some(CompletedWitnessBaseline {
        operator_keys,
        roster_pin,
        completed: (completed_fixture, request, completed_report, receipt),
    })
}

pub(crate) fn load_or_build_published_baseline_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    build: F,
) -> PublishedWitnessBaseline
where
    F: FnOnce() -> PublishedWitnessBaseline,
{
    let cache_path = cache_dir.join(format!(
        "witness-published-v{WITNESS_BASELINES_CACHE_VERSION}-{cache_key}.bin"
    ));
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_published_baseline(&bytes, cache_key)
    {
        return cached;
    }
    let baseline = build();
    let encoded = serialize_published_baseline(cache_key, &baseline);
    let _ = atomic_write_file(&cache_path, &encoded);
    baseline
}

pub(crate) fn load_or_build_completed_baseline_in<F>(
    cache_dir: &Path,
    cache_key: &str,
    build: F,
) -> CompletedWitnessBaseline
where
    F: FnOnce() -> CompletedWitnessBaseline,
{
    let cache_path = cache_dir.join(format!(
        "witness-completed-v{WITNESS_BASELINES_CACHE_VERSION}-{cache_key}.bin"
    ));
    if let Ok(bytes) = fs::read(&cache_path)
        && let Some(cached) = deserialize_completed_baseline(&bytes, cache_key)
    {
        return cached;
    }
    let baseline = build();
    let encoded = serialize_completed_baseline(cache_key, &baseline);
    let _ = atomic_write_file(&cache_path, &encoded);
    baseline
}

pub(crate) fn default_witness_cache_key() -> &'static str {
    static KEY: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        witness_baselines_cache_key(&[
            &[0xd0u8; 16],
            &[0x11u8; 16],
            &[0x33u8; 16],
            &[0x77u8; 16],
            b"authority.example/private-c2sp",
            b"pqvcs-profile-strict-v1",
            b"ML-DSA-87",
            b"pub+zzzz",
            b"n1+aaaa",
            b"n1+bbbb",
            b"n2+cccc",
            b"n3+dddd",
            b"n4+eeee",
            b"wit-req-1",
            b"strict-sig-operator-key-v1",
        ])
    });
    KEY.as_str()
}

pub(crate) fn cached_published_baseline() -> (WitnessFixture, WitnessQuorumReport) {
    static CELL: std::sync::OnceLock<std::sync::Mutex<(WitnessFixture, WitnessQuorumReport)>> =
        std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        let entry = load_or_build_published_baseline_in(
            &pqvcs_server_sim_test_support::m6_signed_proof_cache::m6_cache_dir(),
            default_witness_cache_key(),
            || PublishedWitnessBaseline {
                operator_keys: *crate::m6_witness::OPERATOR_KEYS
                    .get_or_init(|| [1u8, 2, 3, 4].map(crate::m6_witness::compute_operator_key)),
                roster_pin: crate::m6_witness::ROSTER_PIN
                    .get_or_init(crate::m6_witness::compute_roster_pin)
                    .clone(),
                published: crate::m6_witness::build_fresh_published(),
            },
        );
        let _ = crate::m6_witness::OPERATOR_KEYS.set(entry.operator_keys);
        let _ = crate::m6_witness::ROSTER_PIN.set(entry.roster_pin);
        std::sync::Mutex::new(entry.published)
    })
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
    .clone()
}

pub(crate) fn cached_completed_baseline() -> (
    WitnessFixture,
    HostedWitnessRequest,
    WitnessQuorumReport,
    HostedWitnessReceipt,
) {
    static CELL: std::sync::OnceLock<
        std::sync::Mutex<(
            WitnessFixture,
            HostedWitnessRequest,
            WitnessQuorumReport,
            HostedWitnessReceipt,
        )>,
    > = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        let entry = load_or_build_completed_baseline_in(
            &pqvcs_server_sim_test_support::m6_signed_proof_cache::m6_cache_dir(),
            default_witness_cache_key(),
            || CompletedWitnessBaseline {
                operator_keys: *crate::m6_witness::OPERATOR_KEYS
                    .get_or_init(|| [1u8, 2, 3, 4].map(crate::m6_witness::compute_operator_key)),
                roster_pin: crate::m6_witness::ROSTER_PIN
                    .get_or_init(crate::m6_witness::compute_roster_pin)
                    .clone(),
                completed: crate::m6_witness::build_fresh_completed(&cached_published_baseline()),
            },
        );
        let _ = crate::m6_witness::OPERATOR_KEYS.set(entry.operator_keys);
        let _ = crate::m6_witness::ROSTER_PIN.set(entry.roster_pin);
        std::sync::Mutex::new(entry.completed)
    })
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
    .clone()
}

#[cfg(test)]
mod tests {
    use super::{
        load_or_build_witness_baselines_in, witness_baselines_cache_key,
        witness_baselines_cache_path, WitnessBaselines, WitnessFixture,
    };
    use crate::m6_export::TestDir;
    use crate::m6_witness::{
        build_fresh_completed, build_fresh_published, compute_operator_key, compute_roster_pin,
    };
    use std::fs;

    fn build_fresh_witness_baselines_for_test() -> WitnessBaselines {
        let operator_keys = [1u8, 2, 3, 4].map(compute_operator_key);
        let roster_pin = compute_roster_pin();
        let published = build_fresh_published();
        let completed = build_fresh_completed(&published);
        WitnessBaselines {
            operator_keys,
            roster_pin,
            published,
            completed,
        }
    }

    fn assert_witness_fixture_eq(left: &WitnessFixture, right: &WitnessFixture) {
        assert_eq!(left.fs.encode_snapshot(), right.fs.encode_snapshot());
        assert_eq!(left.fs.volatile_snapshot(), right.fs.volatile_snapshot());
        assert_eq!(left.fs.durable_snapshot(), right.fs.durable_snapshot());
        assert_eq!(left.fs.counts(), right.fs.counts());
        assert_eq!(left.fs.operation_count(), right.fs.operation_count());
        assert_eq!(left.fs.metadata_reads(), right.fs.metadata_reads());
        assert_eq!(left.fs.crash_mode(), right.fs.crash_mode());
        assert_eq!(left.head, right.head);
        assert_eq!(left.anchor, right.anchor);
        assert_eq!(left.dependent, right.dependent);
    }

    fn assert_baselines_eq(left: &WitnessBaselines, right: &WitnessBaselines) {
        assert_eq!(left.operator_keys, right.operator_keys);
        assert_eq!(left.roster_pin, right.roster_pin);
        assert_witness_fixture_eq(&left.published.0, &right.published.0);
        assert_eq!(left.published.1, right.published.1);
        assert_witness_fixture_eq(&left.completed.0, &right.completed.0);
        assert_eq!(left.completed.1, right.completed.1);
        assert_eq!(left.completed.2, right.completed.2);
        assert_eq!(left.completed.3, right.completed.3);
    }

    #[test]
    fn witness_baselines_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_key_change(
    ) {
        let dir = TestDir::new("witness-baselines-disk-cache");
        let key_a = witness_baselines_cache_key(&[b"witness-key-a"]);
        let key_b = witness_baselines_cache_key(&[b"witness-key-b"]);
        assert_ne!(key_a, key_b);

        let fresh = build_fresh_witness_baselines_for_test();
        let mut builds = 0usize;
        let first = load_or_build_witness_baselines_in(dir.path(), &key_a, || {
            builds += 1;
            fresh.clone()
        });
        assert_eq!(builds, 1);
        assert_baselines_eq(&first, &fresh);

        let second = load_or_build_witness_baselines_in(dir.path(), &key_a, || {
            builds += 1;
            panic!("warm witness baselines disk cache must not rebuild");
        });
        assert_eq!(builds, 1);
        assert_baselines_eq(&second, &fresh);

        // Corrupt payload triggers rebuild and atomic overwrite.
        let path_a = witness_baselines_cache_path(dir.path(), &key_a);
        let valid_bytes = fs::read(&path_a).unwrap();
        fs::write(&path_a, b"corrupt-witness-baselines").unwrap();
        let recovered = load_or_build_witness_baselines_in(dir.path(), &key_a, || {
            builds += 1;
            fresh.clone()
        });
        assert_eq!(builds, 2);
        assert_baselines_eq(&recovered, &fresh);

        // Single-byte tamper in the middle fails whole-file CRC32C and triggers rebuild.
        let mut tampered = valid_bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        fs::write(&path_a, &tampered).unwrap();
        let after_tamper = load_or_build_witness_baselines_in(dir.path(), &key_a, || {
            builds += 1;
            fresh.clone()
        });
        assert_eq!(builds, 3);
        assert_baselines_eq(&after_tamper, &fresh);

        // Truncated file triggers rebuild without panicking.
        fs::write(&path_a, &valid_bytes[..valid_bytes.len() / 2]).unwrap();
        let _ = load_or_build_witness_baselines_in(dir.path(), &key_a, || {
            builds += 1;
            fresh.clone()
        });
        assert_eq!(builds, 4);

        // Trailing byte triggers rebuild without panicking.
        let mut trailing = valid_bytes;
        trailing.push(0x00);
        fs::write(&path_a, &trailing).unwrap();
        let after_trailing = load_or_build_witness_baselines_in(dir.path(), &key_a, || {
            builds += 1;
            fresh.clone()
        });
        assert_eq!(builds, 5);
        assert_baselines_eq(&after_trailing, &fresh);

        // Repaired cache entry is reused on next read.
        let reused = load_or_build_witness_baselines_in(dir.path(), &key_a, || {
            panic!("repaired witness baselines cache entry must be reused");
        });
        assert_baselines_eq(&reused, &fresh);

        // Key change misses and writes a distinct cache file.
        let _other = load_or_build_witness_baselines_in(dir.path(), &key_b, || {
            builds += 1;
            fresh.clone()
        });
        assert_eq!(builds, 6);
        assert!(witness_baselines_cache_path(dir.path(), &key_b).is_file());
    }
}

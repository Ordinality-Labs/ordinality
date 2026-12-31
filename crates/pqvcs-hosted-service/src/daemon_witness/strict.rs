use pqvcs_hosted_net::TransportError;
use pqvcs_kernel::crypto::{KeyPair, SigAlgorithm};
use pqvcs_server_foundation::rec_codec::{put_u64, Reader};

use crate::operators::{OperatorWitnessChallenge, MAX_STRICT_ITEMS_PER_OPERATOR};

use super::{finish, malformed, pb, pn, rb, rd16, rejected, ru, WITNESS_STRICT_REQUEST_TAG};

/// One strict native-head statement input supplied by the hosted publisher.
/// The daemon signs the exact redacted statement fields; it does not invent a
/// checkpoint or substitute composite evidence for strict evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictHeadInput {
    /// Log-domain binding.
    pub domain: [u8; 16],
    /// Log identifier.
    pub log: [u8; 16],
    /// Head kind numeric label as fixed by the publisher.
    pub kind: u64,
    /// Native tree size.
    pub size: u64,
    /// Native hash algorithm bytes.
    pub native_hash_algorithm: Vec<u8>,
    /// Native root digest bytes.
    pub native_root: Vec<u8>,
    /// Rotation cut size.
    pub cut_size: u64,
    /// Cut hash algorithm bytes.
    pub cut_hash_algorithm: Vec<u8>,
    /// Cut root digest bytes.
    pub cut_root: Vec<u8>,
    /// Published checkpoint payload hash algorithm bytes.
    pub head_payload_algorithm: Vec<u8>,
    /// Published checkpoint payload digest bytes.
    pub head_payload: Vec<u8>,
    /// Origin identity bytes.
    pub origin: Vec<u8>,
    /// Publication position.
    pub publication_position: u64,
}

impl StrictHeadInput {
    fn validate(&self) -> Result<(), TransportError> {
        let id_valid = |algorithm: &[u8], digest: &[u8]| {
            (algorithm == b"sha384" && digest.len() == 48)
                || (algorithm == b"sha512" && digest.len() == 64)
        };
        if self.domain == [0; 16]
            || self.log == [0; 16]
            || !(1..=4).contains(&self.kind)
            || self.size == 0
            || self.cut_size == 0
            || !id_valid(&self.native_hash_algorithm, &self.native_root)
            || !id_valid(&self.cut_hash_algorithm, &self.cut_root)
            || !id_valid(&self.head_payload_algorithm, &self.head_payload)
            || self.origin.is_empty()
        {
            return Err(malformed("strictInput"));
        }
        Ok(())
    }
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), TransportError> {
        self.validate()?;
        pb(out, &self.domain)?;
        pb(out, &self.log)?;
        put_u64(out, self.kind);
        put_u64(out, self.size);
        pb(out, &self.native_hash_algorithm)?;
        pb(out, &self.native_root)?;
        put_u64(out, self.cut_size);
        pb(out, &self.cut_hash_algorithm)?;
        pb(out, &self.cut_root)?;
        pb(out, &self.head_payload_algorithm)?;
        pb(out, &self.head_payload)?;
        pb(out, &self.origin)?;
        put_u64(out, self.publication_position);
        Ok(())
    }
    fn decode(reader: &mut Reader<'_>) -> Result<Self, TransportError> {
        let input = Self {
            domain: rd16(reader, "domain")?,
            log: rd16(reader, "log")?,
            kind: ru(reader, "kind")?,
            size: ru(reader, "size")?,
            native_hash_algorithm: rb(reader, "nativeHashAlgorithm")?,
            native_root: rb(reader, "nativeRoot")?,
            cut_size: ru(reader, "cutSize")?,
            cut_hash_algorithm: rb(reader, "cutHashAlgorithm")?,
            cut_root: rb(reader, "cutRoot")?,
            head_payload_algorithm: rb(reader, "headPayloadAlgorithm")?,
            head_payload: rb(reader, "headPayload")?,
            origin: rb(reader, "origin")?,
            publication_position: ru(reader, "publicationPosition")?,
        };
        input.validate()?;
        Ok(input)
    }
}

/// Encodes one extended witness request.
pub fn encode_strict_request(
    challenge: &OperatorWitnessChallenge,
    strict_inputs: &[StrictHeadInput],
) -> Result<Vec<u8>, TransportError> {
    let challenge_bytes = challenge.encode_vec().map_err(|_| malformed("challenge"))?;
    if strict_inputs.len() > MAX_STRICT_ITEMS_PER_OPERATOR {
        return Err(malformed("strictInputs"));
    }
    let mut out = Vec::from(WITNESS_STRICT_REQUEST_TAG);
    pb(&mut out, &challenge_bytes)?;
    pn(&mut out, strict_inputs.len())?;
    for input in strict_inputs {
        input.encode(&mut out)?;
    }
    Ok(out)
}

pub(super) fn decode_request_payload(
    payload: &[u8],
) -> Result<(OperatorWitnessChallenge, Vec<StrictHeadInput>), TransportError> {
    if payload.starts_with(WITNESS_STRICT_REQUEST_TAG) {
        let mut reader = Reader::new(payload);
        reader
            .tag(WITNESS_STRICT_REQUEST_TAG)
            .map_err(|_| malformed("tag"))?;
        let challenge_bytes = rb(&mut reader, "challenge")?;
        let count = usize::try_from(reader.n().map_err(|_| malformed("strictInputs"))?)
            .map_err(|_| malformed("strictInputs"))?;
        if count > MAX_STRICT_ITEMS_PER_OPERATOR {
            return Err(malformed("strictInputs"));
        }
        let mut inputs = Vec::with_capacity(count);
        for _ in 0..count {
            inputs.push(StrictHeadInput::decode(&mut reader)?);
        }
        finish(&reader, payload.len())?;
        let challenge = OperatorWitnessChallenge::decode_vec(&challenge_bytes)
            .map_err(|_| malformed("challenge"))?;
        Ok((challenge, inputs))
    } else {
        let challenge =
            OperatorWitnessChallenge::decode_vec(payload).map_err(|_| malformed("challenge"))?;
        Ok((challenge, Vec::new()))
    }
}

fn native_note_digest(algorithm: &[u8], note: &[u8]) -> Result<Vec<u8>, TransportError> {
    use aws_lc_rs::digest::{digest, SHA384, SHA512};
    if algorithm == b"sha384" {
        Ok(digest(&SHA384, note).as_ref().to_vec())
    } else if algorithm == b"sha512" {
        Ok(digest(&SHA512, note).as_ref().to_vec())
    } else {
        Err(malformed("nativeHashAlgorithm"))
    }
}

fn encode_typed_id(
    out: &mut Vec<u8>,
    algorithm: &[u8],
    digest_bytes: &[u8],
) -> Result<(), TransportError> {
    pb(out, algorithm)?;
    pb(out, digest_bytes)?;
    Ok(())
}

#[doc(hidden)]
pub fn encode_strict_statement(
    input: &StrictHeadInput,
    challenge: &OperatorWitnessChallenge,
    operator: [u8; 16],
    strict_key: &KeyPair,
) -> Result<Vec<u8>, TransportError> {
    if strict_key.alg() != SigAlgorithm::MlDsa87 {
        return Err(rejected("ERR_M8_WITNESS_STRICT_KEY_ABSENT"));
    }
    let key_id = strict_key.key_id();
    let mut out = Vec::from(b"pqvcs/strict-witness/v1\0".as_slice());
    // Signed header: strict profile, ML-DSA-87, exactly one component Key_ID.
    pb(&mut out, b"pqvcs-profile-strict-v1")?;
    pb(&mut out, b"ML-DSA-87")?;
    pn(&mut out, 1)?;
    pb(&mut out, key_id.as_bytes())?;
    pb(&mut out, &operator)?;
    put_u64(&mut out, challenge.roster_epoch);
    pb(&mut out, &input.domain)?;
    pb(&mut out, &input.log)?;
    put_u64(&mut out, input.kind);
    put_u64(&mut out, input.size);
    encode_typed_id(&mut out, &input.native_hash_algorithm, &input.native_root)?;
    put_u64(&mut out, input.cut_size);
    encode_typed_id(&mut out, &input.cut_hash_algorithm, &input.cut_root)?;
    encode_typed_id(&mut out, &input.head_payload_algorithm, &input.head_payload)?;
    pb(&mut out, &input.origin)?;
    put_u64(&mut out, input.publication_position);
    let note_digest = native_note_digest(&input.native_hash_algorithm, &challenge.note_text)?;
    pb(&mut out, &note_digest)?;
    Ok(out)
}

pub(super) fn encode_strict_item(
    payload: &[u8],
    signature: &pqvcs_kernel::crypto::Signature,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    pb(&mut out, payload)?;
    pb(&mut out, signature.alg().id())?;
    pb(&mut out, signature.bytes())?;
    Ok(out)
}

use super::*;

const MAX_LOOSE_OBJECT_HEADER_READ: u64 = 1024;
const LOOSE_OBJECT_HEADER_OUT_CAP: usize = 160;
const MAX_TAG_PEEL_DEPTH: usize = 8;

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_pos: 0,
        }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte = *self.data.get(self.byte_pos)?;
        let bit = u32::from((byte >> self.bit_pos) & 1);
        self.bit_pos = self.bit_pos.saturating_add(1);
        if self.bit_pos == 8 {
            self.bit_pos = 0;
            self.byte_pos = self.byte_pos.saturating_add(1);
        }
        Some(bit)
    }

    fn read_bits(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for shift in 0..count {
            value |= self.read_bit()? << shift;
        }
        Some(value)
    }

    fn align_byte(&mut self) {
        if self.bit_pos != 0 {
            self.bit_pos = 0;
            self.byte_pos = self.byte_pos.saturating_add(1);
        }
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let lo = *self.data.get(self.byte_pos)?;
        let hi = *self.data.get(self.byte_pos.checked_add(1)?)?;
        self.byte_pos = self.byte_pos.checked_add(2)?;
        Some(u16::from_le_bytes([lo, hi]))
    }

    fn read_slice(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.byte_pos.checked_add(len)?;
        let slice = self.data.get(self.byte_pos..end)?;
        self.byte_pos = end;
        Some(slice)
    }
}

struct HuffmanTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            let bits = usize::from(len);
            let slot = counts.get_mut(bits)?;
            *slot = slot.checked_add(1)?;
        }
        if counts.get(1..)?.iter().all(|&c| c == 0) {
            return None;
        }
        let mut left: i32 = 1;
        for &count in counts.get(1..)? {
            left = left.checked_mul(2)?.checked_sub(i32::from(count))?;
            if left < 0 {
                return None;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..counts.len() {
            *offsets.get_mut(bits)? = total;
            total = total.checked_add(*counts.get(bits)?)?;
        }
        let mut symbols = vec![0u16; usize::from(total)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let bits = usize::from(len);
            let offset = offsets.get_mut(bits)?;
            let idx = usize::from(*offset);
            *symbols.get_mut(idx)? = u16::try_from(sym).ok()?;
            *offset = offset.checked_add(1)?;
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for &count in self.counts.get(1..)? {
            code |= i32::try_from(reader.read_bit()?).ok()?;
            let count_i32 = i32::from(count);
            if code.checked_sub(count_i32)? < first {
                let delta = code.checked_sub(first)?;
                let pos = usize::try_from(index.checked_add(delta)?).ok()?;
                return self.symbols.get(pos).copied();
            }
            index = index.checked_add(count_i32)?;
            first = first.checked_add(count_i32)?.checked_mul(2)?;
            code = code.checked_mul(2)?;
        }
        None
    }
}

fn inflate_huffman_block(
    reader: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: Option<&HuffmanTable>,
    out: &mut Vec<u8>,
) -> Option<()> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    while out.len() < LOOSE_OBJECT_HEADER_OUT_CAP {
        let sym = litlen.decode(reader)?;
        match sym {
            0..=255 => out.push(u8::try_from(sym).ok()?),
            256 => return Some(()),
            257..=285 => {
                let idx = usize::from(sym.checked_sub(257)?);
                let extra = *LEN_EXTRA.get(idx)?;
                let length = LEN_BASE
                    .get(idx)?
                    .checked_add(usize::try_from(reader.read_bits(extra)?).ok()?)?;
                let dist_sym = usize::from(dist?.decode(reader)?);
                let dist_extra = *DIST_EXTRA.get(dist_sym)?;
                let distance = DIST_BASE
                    .get(dist_sym)?
                    .checked_add(usize::try_from(reader.read_bits(dist_extra)?).ok()?)?;
                if distance == 0 || distance > out.len() {
                    return None;
                }
                let copy_len = length.min(LOOSE_OBJECT_HEADER_OUT_CAP.saturating_sub(out.len()));
                for _ in 0..copy_len {
                    let src = out.len().checked_sub(distance)?;
                    let b = *out.get(src)?;
                    out.push(b);
                }
            }
            _ => return None,
        }
    }
    Some(())
}

fn inflate_zlib_prefix(compressed: &[u8]) -> Option<Vec<u8>> {
    let cmf = *compressed.first()?;
    let flg = *compressed.get(1)?;
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 {
        return None;
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)).checked_rem(31)? != 0 {
        return None;
    }
    // Preset dictionaries (FDICT) are never used by Git loose objects.
    if (flg & 0x20) != 0 {
        return None;
    }

    let mut reader = BitReader::new(compressed.get(2..)?);
    let mut out = Vec::with_capacity(LOOSE_OBJECT_HEADER_OUT_CAP);
    while out.len() < LOOSE_OBJECT_HEADER_OUT_CAP {
        let bfinal = reader.read_bit()?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = reader.read_u16_le()?;
                let nlen = reader.read_u16_le()?;
                if len != !nlen {
                    return None;
                }
                let block_len = usize::from(len);
                let needed = block_len.min(LOOSE_OBJECT_HEADER_OUT_CAP.saturating_sub(out.len()));
                out.extend_from_slice(reader.read_slice(needed)?);
                if out.len() < LOOSE_OBJECT_HEADER_OUT_CAP {
                    let remaining = block_len.checked_sub(needed)?;
                    reader.read_slice(remaining)?;
                }
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                lit_lengths.get_mut(..144)?.fill(8);
                lit_lengths.get_mut(144..256)?.fill(9);
                lit_lengths.get_mut(256..280)?.fill(7);
                lit_lengths.get_mut(280..288)?.fill(8);
                let dist_lengths = [5u8; 32];
                let lit_table = HuffmanTable::from_lengths(&lit_lengths)?;
                let dist_table = HuffmanTable::from_lengths(&dist_lengths)?;
                inflate_huffman_block(&mut reader, &lit_table, Some(&dist_table), &mut out)?;
            }
            2 => {
                const CL_ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let hlit = usize::try_from(reader.read_bits(5)?)
                    .ok()?
                    .checked_add(257)?;
                let hdist = usize::try_from(reader.read_bits(5)?).ok()?.checked_add(1)?;
                let hclen = usize::try_from(reader.read_bits(4)?).ok()?.checked_add(4)?;
                if hlit > 286 || hdist > 32 || hclen > 19 {
                    return None;
                }
                let mut cl_lengths = [0u8; 19];
                for &slot in CL_ORDER.get(..hclen)? {
                    *cl_lengths.get_mut(slot)? = u8::try_from(reader.read_bits(3)?).ok()?;
                }
                let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;
                let total = hlit.checked_add(hdist)?;
                let mut lengths = Vec::with_capacity(total);
                while lengths.len() < total {
                    let sym = cl_table.decode(&mut reader)?;
                    match sym {
                        0..=15 => lengths.push(u8::try_from(sym).ok()?),
                        16 => {
                            let prev = *lengths.last()?;
                            let repeat =
                                usize::try_from(reader.read_bits(2)?).ok()?.checked_add(3)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, prev);
                        }
                        17 => {
                            let repeat =
                                usize::try_from(reader.read_bits(3)?).ok()?.checked_add(3)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, 0);
                        }
                        18 => {
                            let repeat = usize::try_from(reader.read_bits(7)?)
                                .ok()?
                                .checked_add(11)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, 0);
                        }
                        _ => return None,
                    }
                }
                let lit_table = HuffmanTable::from_lengths(lengths.get(..hlit)?)?;
                let dist_table = HuffmanTable::from_lengths(lengths.get(hlit..)?);
                inflate_huffman_block(&mut reader, &lit_table, dist_table.as_ref(), &mut out)?;
            }
            _ => return None,
        }
        if bfinal == 1 {
            break;
        }
    }
    Some(out)
}

#[derive(Debug, PartialEq, Eq)]
enum TagTargetType {
    Commit,
    Tag,
}

#[derive(Debug, PartialEq, Eq)]
enum LooseObjectHeader {
    Commit,
    Tag {
        target: GitId,
        target_type: TagTargetType,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum LooseTagTarget {
    Commit,
    PeeledCommit(GitId),
}

fn parse_object_header<'a>(header: &'a [u8], kind: &[u8]) -> Option<&'a [u8]> {
    let rest = header.strip_prefix(kind)?.strip_prefix(b" ")?;
    let nul = rest.iter().position(|&b| b == 0)?;
    if nul == 0
        || !rest
            .get(..nul)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    rest.get(nul.checked_add(1)?..)
}

fn is_commit_object_header(header: &[u8]) -> bool {
    parse_object_header(header, b"commit").is_some()
}

fn parse_loose_object_header(header: &[u8], format: ObjectFormat) -> Option<LooseObjectHeader> {
    if is_commit_object_header(header) {
        return Some(LooseObjectHeader::Commit);
    }
    let body = parse_object_header(header, b"tag")?;
    let after_object = body.strip_prefix(b"object ")?;
    let obj_nl = after_object.iter().position(|&b| b == b'\n')?;
    let target = parse_git_id(format, after_object.get(..obj_nl)?)?;
    let after_obj_line = after_object.get(obj_nl.checked_add(1)?..)?;
    let after_type = after_obj_line.strip_prefix(b"type ")?;
    let type_nl = after_type.iter().position(|&b| b == b'\n')?;
    let target_type = match after_type.get(..type_nl)? {
        b"commit" => TagTargetType::Commit,
        b"tag" => TagTargetType::Tag,
        _ => return None,
    };
    Some(LooseObjectHeader::Tag {
        target,
        target_type,
    })
}

fn read_loose_object_prefix(git_dir: &Path, id: &GitId) -> Option<Vec<u8>> {
    let hex = hex::encode(id.bytes());
    let (shard, rest) = hex.split_at_checked(2)?;
    let path = git_dir.join("objects").join(shard).join(rest);
    let file = open_read_only(&path).ok()?;
    let mut prefix = Vec::with_capacity(usize::try_from(MAX_LOOSE_OBJECT_HEADER_READ).unwrap_or(0));
    file.take(MAX_LOOSE_OBJECT_HEADER_READ)
        .read_to_end(&mut prefix)
        .ok()?;
    inflate_zlib_prefix(&prefix)
}

pub(super) fn loose_object_is_commit(git_dir: &Path, id: &GitId) -> bool {
    read_loose_object_prefix(git_dir, id).is_some_and(|header| is_commit_object_header(&header))
}

pub(super) fn inspect_loose_tag_object(
    git_dir: &Path,
    format: ObjectFormat,
    id: &GitId,
) -> Option<LooseTagTarget> {
    let mut current = id.clone();
    let mut seen: Vec<GitId> = Vec::new();
    for depth in 0..MAX_TAG_PEEL_DEPTH {
        let header = read_loose_object_prefix(git_dir, &current)?;
        match parse_loose_object_header(&header, format)? {
            LooseObjectHeader::Commit => {
                return (depth == 0).then_some(LooseTagTarget::Commit);
            }
            LooseObjectHeader::Tag {
                target,
                target_type: TagTargetType::Commit,
            } => {
                return Some(LooseTagTarget::PeeledCommit(target));
            }
            LooseObjectHeader::Tag {
                target,
                target_type: TagTargetType::Tag,
            } => {
                if target == current || seen.contains(&target) {
                    return None;
                }
                seen.push(current);
                current = target;
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_loose_refs(
    git_dir: &Path,
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    mut folded_keys: Option<&mut BTreeMap<Vec<u8>, Vec<Vec<u8>>>>,
    raw_tag_oids: &mut BTreeMap<Vec<u8>, GitId>,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    let heads = git_dir.join("refs").join("heads");
    if scan_loose_dir(
        &heads,
        b"refs/heads",
        format,
        refs,
        folded_keys.as_deref_mut(),
        budget,
    )? {
        return Ok(true);
    }
    let parked = git_dir.join("refs").join("ord").join("parked");
    if scan_loose_dir(
        &parked,
        b"refs/ord/parked",
        format,
        refs,
        folded_keys.as_deref_mut(),
        budget,
    )? {
        return Ok(true);
    }
    let remotes = git_dir.join("refs").join("remotes");
    if scan_loose_dir(
        &remotes,
        b"refs/remotes",
        format,
        refs,
        folded_keys.as_deref_mut(),
        budget,
    )? {
        return Ok(true);
    }
    scan_loose_tags(
        git_dir,
        format,
        refs,
        folded_keys,
        raw_tag_oids,
        mapping,
        sync_point,
        budget,
    )
}

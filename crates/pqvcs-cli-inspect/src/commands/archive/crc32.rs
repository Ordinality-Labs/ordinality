//! Streaming IEEE 802.3 CRC-32 (`0xEDB88320`) used by gzip and ZIP archives.

#[allow(clippy::indexing_slicing)] // compile-time const table initialization bounded by i < 256
const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0u8;
        while bit < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320u32 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            bit = bit.wrapping_add(1);
        }
        table[i] = c;
        i = i.wrapping_add(1);
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_table();

/// Incremental IEEE 802.3 CRC-32 checksum calculator.
#[derive(Debug, Clone, Copy)]
pub(super) struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// Creates a new CRC-32 calculator initialized to the standard seed.
    pub(super) const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    /// Updates the running CRC-32 checksum with `bytes`.
    pub(super) fn update(&mut self, bytes: &[u8]) {
        let mut crc = self.state;
        for &b in bytes {
            let idx = usize::from((crc ^ u32::from(b)) as u8);
            let entry = CRC32_TABLE.get(idx).copied().unwrap_or(0);
            crc = entry ^ (crc >> 8);
        }
        self.state = crc;
    }

    /// Returns the finalized CRC-32 checksum without consuming the calculator.
    pub(super) const fn finalize(&self) -> u32 {
        !self.state
    }
}

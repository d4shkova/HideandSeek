//! Length-prefixed bitstreams stored in the least significant bit of samples.
//! Layout: 32-bit big-endian byte count, then the data, most significant bit first.

/// Bytes that fit in `samples` samples once the length prefix is stored.
pub fn capacity(samples: usize) -> usize {
    (samples / 8).saturating_sub(4)
}

/// Read a bitstream from the low bits of `samples`, or `None` if the length
/// prefix is not plausible.
pub fn read(mut samples: impl Iterator<Item = u8>, total: usize) -> Option<Vec<u8>> {
    let mut next_byte = || {
        let mut byte = 0;
        for _ in 0..8 {
            byte = (byte << 1) | (samples.next()? & 1);
        }
        Some(byte)
    };
    let len = u32::from_be_bytes([next_byte()?, next_byte()?, next_byte()?, next_byte()?]) as usize;
    if len == 0 || len > capacity(total) {
        return None;
    }
    (0..len).map(|_| next_byte()).collect()
}

/// Write `data` into the low bits of `samples`. The caller checks capacity.
pub fn write<'a>(samples: impl Iterator<Item = &'a mut u8>, data: &[u8]) {
    let prefix = (data.len() as u32).to_be_bytes();
    let bits = prefix
        .iter()
        .chain(data)
        .flat_map(|&byte| (0..8).rev().map(move |shift| (byte >> shift) & 1));
    for (sample, bit) in samples.zip(bits) {
        *sample = (*sample & 0xFE) | bit;
    }
}

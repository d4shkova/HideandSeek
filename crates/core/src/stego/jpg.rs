//! Finding where a JPEG image really ends.

const JPEG_MAGIC: [u8; 2] = [0xFF, 0xD8];

/// Find the position right after the true JPEG EOI marker by parsing the JPEG
/// structure forward.  This avoids false positives when appended payload data
/// happens to contain 0xFF 0xD9 bytes.
pub fn data_end(data: &[u8]) -> Option<usize> {
    if data.len() < 2 || data[0..2] != JPEG_MAGIC {
        return None;
    }

    let mut pos: usize = 2; // skip SOI

    while pos + 1 < data.len() {
        // Expect a marker: 0xFF followed by a non-zero, non-0xFF byte
        if data[pos] != 0xFF {
            // Not at a marker — shouldn't happen in well-formed JPEG outside
            // entropy data, but bail gracefully.
            return None;
        }

        // Skip any fill bytes (consecutive 0xFF)
        while pos + 1 < data.len() && data[pos + 1] == 0xFF {
            pos += 1;
        }
        if pos + 1 >= data.len() {
            return None;
        }

        let marker = data[pos + 1];
        pos += 2; // advance past 0xFF and marker byte

        // EOI — we're done
        if marker == 0xD9 {
            return Some(pos);
        }

        // SOI inside the stream (e.g. embedded thumbnail) — just continue
        if marker == 0xD8 {
            continue;
        }

        // Standalone markers (RST0-RST7, TEM, SOI already handled)
        if marker == 0x00 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            continue;
        }

        // SOS (Start of Scan) — after its header, we must scan entropy data
        // byte-by-byte looking for the next marker.
        if marker == 0xDA {
            // Read the SOS segment length and skip its header
            if pos + 2 > data.len() {
                return None;
            }
            let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            if seg_len < 2 || pos + seg_len > data.len() {
                return None;
            }
            pos += seg_len; // skip SOS header

            // Scan entropy-coded data
            while pos < data.len() {
                if data[pos] == 0xFF {
                    if pos + 1 >= data.len() {
                        return None;
                    }
                    let next = data[pos + 1];
                    if next == 0x00 {
                        // Byte-stuffed 0xFF in entropy data — skip
                        pos += 2;
                    } else if (0xD0..=0xD7).contains(&next) {
                        // Restart marker — skip and continue scanning
                        pos += 2;
                    } else if next == 0xFF {
                        // Fill byte
                        pos += 1;
                    } else {
                        // Real marker — break out to handle it in the outer loop
                        // Don't advance pos; the outer loop expects to read 0xFF
                        break;
                    }
                } else {
                    pos += 1;
                }
            }
            continue;
        }

        // All other markers have a 2-byte length field
        if pos + 2 > data.len() {
            return None;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            return None;
        }
        pos += seg_len;
    }

    None
}

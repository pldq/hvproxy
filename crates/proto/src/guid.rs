use std::fmt;
use std::str::FromStr;

/// A 128-bit GUID laid out in the standard Windows `GUID` structure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HvGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuidError;

impl fmt::Display for GuidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid GUID")
    }
}

impl std::error::Error for GuidError {}

impl HvGuid {
    pub const ZERO: Self = Self::new(0, 0, 0, [0; 8]);

    pub const PARENT: Self = Self::new(
        0xa42e7cda,
        0xd03f,
        0x480c,
        [0x9c, 0xc2, 0xa4, 0xde, 0x20, 0xab, 0xb8, 0x78],
    );

    pub const LOOPBACK: Self = Self::new(
        0xe0e16197,
        0xdd56,
        0x4a10,
        [0x91, 0x95, 0x5e, 0xe7, 0xa1, 0x55, 0xa8, 0x38],
    );

    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }

    /// Parses a GUID in `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` form.
    pub fn parse(s: &str) -> Result<HvGuid, GuidError> {
        let bytes = s.as_bytes();
        if bytes.len() != 36
            || bytes[8] != b'-'
            || bytes[13] != b'-'
            || bytes[18] != b'-'
            || bytes[23] != b'-'
        {
            return Err(GuidError);
        }
        for (i, &b) in bytes.iter().enumerate() {
            if !matches!(i, 8 | 13 | 18 | 23) && hex_nibble(b).is_none() {
                return Err(GuidError);
            }
        }

        let data1 = u32::from_str_radix(&s[0..8], 16).map_err(|_| GuidError)?;
        let data2 = u16::from_str_radix(&s[9..13], 16).map_err(|_| GuidError)?;
        let data3 = u16::from_str_radix(&s[14..18], 16).map_err(|_| GuidError)?;

        let mut data4 = [0u8; 8];
        parse_hex_bytes(&s[19..23], &mut data4[0..2])?;
        parse_hex_bytes(&s[24..36], &mut data4[2..8])?;

        Ok(Self::new(data1, data2, data3, data4))
    }

    /// Serializes the GUID in Windows in-memory layout (mixed-endian).
    pub fn to_bytes_le(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.data1.to_le_bytes());
        out[4..6].copy_from_slice(&self.data2.to_le_bytes());
        out[6..8].copy_from_slice(&self.data3.to_le_bytes());
        out[8..16].copy_from_slice(&self.data4);
        out
    }

    /// Deserializes a GUID from Windows in-memory layout (mixed-endian).
    pub fn from_bytes_le(b: [u8; 16]) -> Self {
        Self::new(
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        )
    }
}

fn parse_hex_bytes(hex: &str, out: &mut [u8]) -> Result<(), GuidError> {
    if hex.len() != out.len() * 2 {
        return Err(GuidError);
    }
    let bytes = hex.as_bytes();
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or(GuidError)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(GuidError)?;
        *dst = (hi << 4) | lo;
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for HvGuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        )
    }
}

impl FromStr for HvGuid {
    type Err = GuidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts;

    #[test]
    fn parse_display_roundtrip() {
        let g = HvGuid::parse("8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30").unwrap();
        assert_eq!(g.to_string(), "8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30");
        assert_eq!(
            g,
            HvGuid::parse("8F3A6B52-9C1E-4F2D-B7A4-6D2E8C9F1A30").unwrap()
        );
    }

    #[test]
    fn parse_rejects_bad_input() {
        for s in [
            "",
            "xyz",
            "8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a3",
            "8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a300",
            "{8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30}",
        ] {
            assert!(HvGuid::parse(s).is_err(), "{s}");
        }
    }

    #[test]
    fn bytes_le_matches_windows_guid_layout() {
        let g = HvGuid::parse("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(
            g.to_bytes_le(),
            [
                0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert_eq!(HvGuid::from_bytes_le(g.to_bytes_le()), g);
    }

    #[test]
    fn well_known_constants() {
        assert_eq!(
            HvGuid::ZERO.to_string(),
            "00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(
            HvGuid::PARENT.to_string(),
            "a42e7cda-d03f-480c-9cc2-a4de20abb878"
        );
        assert_eq!(
            HvGuid::LOOPBACK.to_string(),
            "e0e16197-dd56-4a10-9195-5ee7a155a838"
        );
        assert_eq!(
            consts::default_service_guid().to_string(),
            "8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30"
        );
    }
}

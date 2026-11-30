//! Version 7 GUIDs, for things that are issued and never calculated: each
//! collection gets one, so no two packages can be confused whatever machine
//! they came from.

/// A version 7 UUID: 48 bits of time, then random bits. IDs sort by when
/// they were made, and two made in the same millisecond still differ in 74
/// random bits.
pub fn new_guid(now_ms: i64) -> Result<String, String> {
    let mut random = [0u8; 10];
    getrandom::fill(&mut random).map_err(|e| format!("no secure random source: {e}"))?;
    Ok(guid_from(now_ms, random))
}

fn guid_from(now_ms: i64, random: [u8; 10]) -> String {
    let time = (now_ms.max(0) as u64) & 0xFFFF_FFFF_FFFF;
    let mut bytes = [0u8; 16];
    bytes[..6].copy_from_slice(&time.to_be_bytes()[2..]);
    bytes[6..].copy_from_slice(&random);
    bytes[6] = (bytes[6] & 0x0F) | 0x70; // version 7
    bytes[8] = (bytes[8] & 0x3F) | 0x80; // RFC 9562 variant
    let hex = crate::hash::hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_are_version_7_carry_their_time_and_do_not_repeat() {
        let guid = guid_from(1_795_973_305_680, [0xFF; 10]);
        assert_eq!(guid, "01a22859-d550-7fff-bfff-ffffffffffff");
        assert_eq!(guid.len(), 36);
        assert_eq!(
            u64::from_str_radix(&guid.replace('-', "")[..12], 16).unwrap(),
            1_795_973_305_680
        );
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2000 {
            assert!(
                seen.insert(new_guid(1_795_973_305_680).unwrap()),
                "a GUID repeated"
            );
        }
    }
}

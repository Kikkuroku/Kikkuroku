//! Active Directory's `objectGUID`s: 16 bytes, in their Windows text form with the first three
//! groups in reverse byte order.

use crate::vocabulary::user::{GUID_BYTES, GUID_GROUPS, GUID_SEPARATOR};
use crate::vocabulary::{BYTE_DIGITS, HEX_RADIX};

/// `byte` as two lowercase hex digits.
pub(crate) fn hex(byte: u8) -> [char; 2] {
    [byte >> 4, byte & 0x0f]
        .map(|nibble| char::from_digit(u32::from(nibble), HEX_RADIX).unwrap_or_default())
}

/// The text form of the GUID `bytes`; none unless they are 16 bytes.
pub(crate) fn guid_text(bytes: &[u8]) -> Option<String> {
    (bytes.len() == GUID_BYTES).then(|| {
        GUID_GROUPS
            .iter()
            .map(|group| {
                group
                    .iter()
                    .filter_map(|&index| bytes.get(index))
                    .flat_map(|&byte| hex(byte))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(GUID_SEPARATOR)
    })
}

/// The bytes of the GUID written as `text`; none for other text.
pub(crate) fn guid_bytes(text: &str) -> Option<Vec<u8>> {
    let groups: Vec<&str> = text.split(GUID_SEPARATOR).collect();
    if groups.len() != GUID_GROUPS.len() {
        return None;
    }
    let mut placed = GUID_GROUPS
        .iter()
        .zip(groups)
        .map(|(positions, group)| placed_group(positions, group))
        .collect::<Option<Vec<_>>>()?
        .concat();
    placed.sort_by_key(|(position, _)| *position);
    Some(placed.into_iter().map(|(_, byte)| byte).collect())
}

/// The bytes `group` writes, each with the position it belongs at; none unless the group
/// writes one byte for each of `positions`.
fn placed_group(positions: &[usize], group: &str) -> Option<Vec<(usize, u8)>> {
    if Some(group.len()) != positions.len().checked_mul(BYTE_DIGITS) {
        return None;
    }
    positions
        .iter()
        .enumerate()
        .map(|(index, &position)| hex_byte(group, index).map(|byte| (position, byte)))
        .collect()
}

/// The byte at `index` of `digits`, written as two hex digits per byte.
fn hex_byte(digits: &str, index: usize) -> Option<u8> {
    let start = index.checked_mul(BYTE_DIGITS)?;
    digits
        .get(start..start.checked_add(BYTE_DIGITS)?)
        .and_then(|pair| u8::from_str_radix(pair, HEX_RADIX).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_are_written_with_their_first_groups_reversed() {
        let bytes: Vec<u8> = (0..16).collect();
        let text = guid_text(&bytes).unwrap();
        assert_eq!(text, "03020100-0504-0706-0809-0a0b0c0d0e0f");
        assert_eq!(guid_bytes(&text), Some(bytes));
        assert_eq!(guid_text(&[1, 2, 3]), None);
        for invalid in [
            "",
            "03020100-0504-0706-0809",
            "0302010x-0504-0706-0809-0a0b0c0d0e0f",
        ] {
            assert_eq!(guid_bytes(invalid), None, "{invalid}");
        }
    }
}

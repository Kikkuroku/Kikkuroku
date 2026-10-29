//! Active Directory's `objectGUID`s: 16 bytes, in their Windows text form with the first three
//! groups in reverse byte order.

use crate::vocabulary::HEX_DIGITS;
use crate::vocabulary::user::{GUID_BYTES, GUID_GROUPS, GUID_SEPARATOR};

/// `byte` as two lowercase hex digits.
pub(crate) fn hex(byte: u8) -> [char; 2] {
    [
        char::from(HEX_DIGITS[usize::from(byte >> 4)]),
        char::from(HEX_DIGITS[usize::from(byte & 0x0f)]),
    ]
}

/// The text form of the GUID `bytes`; none unless they are 16 bytes.
pub(crate) fn guid_text(bytes: &[u8]) -> Option<String> {
    (bytes.len() == GUID_BYTES).then(|| {
        GUID_GROUPS
            .iter()
            .map(|group| {
                group
                    .iter()
                    .flat_map(|&index| hex(bytes[index]))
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
    let mut placed: Vec<(usize, u8)> = GUID_GROUPS
        .iter()
        .zip(groups)
        .map(|(positions, group)| {
            (group.len() == positions.len() * 2)
                .then(|| {
                    positions
                        .iter()
                        .enumerate()
                        .map(|(pair, &position)| {
                            group
                                .get(pair * 2..pair * 2 + 2)
                                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                                .map(|byte| (position, byte))
                        })
                        .collect::<Option<Vec<_>>>()
                })
                .flatten()
        })
        .collect::<Option<Vec<_>>>()?
        .concat();
    placed.sort_by_key(|(position, _)| *position);
    Some(placed.into_iter().map(|(_, byte)| byte).collect())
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

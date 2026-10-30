use std::collections::BTreeMap;

use kc_model::LdapDn;

use crate::vocabulary::RANGE_OPTION;

/// An entry a search found: its distinguished name and attributes, the attribute names
/// lowercased. Values that are not UTF-8 are kept apart as bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub dn: LdapDn,
    attributes: BTreeMap<String, Vec<String>>,
    binary: BTreeMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    pub fn new(
        dn: LdapDn,
        attributes: impl IntoIterator<Item = (String, Vec<String>)>,
        binary: impl IntoIterator<Item = (String, Vec<Vec<u8>>)>,
    ) -> Self {
        Self {
            dn,
            attributes: attributes
                .into_iter()
                .map(|(name, values)| (name.to_ascii_lowercase(), values))
                .collect(),
            binary: binary
                .into_iter()
                .map(|(name, values)| (name.to_ascii_lowercase(), values))
                .collect(),
        }
    }

    /// The text values of `attribute`, whatever the case of its name.
    pub fn values(&self, attribute: &str) -> &[String] {
        self.attributes
            .get(&attribute.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }

    pub fn first(&self, attribute: &str) -> Option<&str> {
        self.values(attribute).first().map(String::as_str)
    }

    /// Whether the directory sent only a range of the values of `attribute`.
    pub fn is_ranged(&self, attribute: &str) -> bool {
        let prefix = [attribute.to_ascii_lowercase().as_str(), RANGE_OPTION].concat();
        self.attributes.keys().any(|name| name.starts_with(&prefix))
    }

    /// The values of `attribute` that are not UTF-8, such as Active Directory's `objectGUID`.
    pub fn binary(&self, attribute: &str) -> &[Vec<u8>] {
        self.binary
            .get(&attribute.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }
}

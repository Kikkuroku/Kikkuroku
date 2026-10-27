//! `aud` is a single string when there is one audience and an array otherwise.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(crate) fn serialize<S: Serializer>(
    audiences: &BTreeSet<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match audiences.iter().collect::<Vec<_>>().as_slice() {
        [single] => single.serialize(serializer),
        all => all.serialize(serializer),
    }
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Audience {
        One(String),
        Many(BTreeSet<String>),
    }
    Audience::deserialize(deserializer).map(|audience| match audience {
        Audience::One(single) => BTreeSet::from([single]),
        Audience::Many(all) => all,
    })
}

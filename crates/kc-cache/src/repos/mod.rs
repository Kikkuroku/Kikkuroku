mod authentication;
mod authorization;
mod brokering;
mod client;
mod component;
mod extension;
mod group;
mod key;
mod localization;
mod organization;
mod realm;
mod revocation;
mod role;
mod user;

use std::collections::BTreeMap;

/// `items` ordered by `key`; ties keep their input order.
fn sorted_by<T, K: Ord>(items: impl IntoIterator<Item = T>, key: impl Fn(&T) -> K) -> Vec<T> {
    items
        .into_iter()
        .enumerate()
        .map(|(position, item)| ((key(&item), position), item))
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect()
}

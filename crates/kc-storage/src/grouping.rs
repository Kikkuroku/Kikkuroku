use std::collections::BTreeMap;

/// `items` by what `key` reads of each, those of one key in their given order.
pub fn grouped_by<K: Ord, T>(
    items: impl IntoIterator<Item = T>,
    key: impl Fn(&T) -> K,
) -> BTreeMap<K, Vec<T>> {
    items
        .into_iter()
        .fold(BTreeMap::new(), |mut groups: BTreeMap<K, Vec<T>>, item| {
            groups.entry(key(&item)).or_default().push(item);
            groups
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_of_one_key_keep_their_order() {
        assert_eq!(
            grouped_by([31, 12, 11, 32], |number| number / 10),
            BTreeMap::from([(1, vec![12, 11]), (3, vec![31, 32])])
        );
        assert_eq!(grouped_by(Vec::<u8>::new(), |item| *item), BTreeMap::new());
    }
}

use std::collections::BTreeMap;

use kc_oidc::vocabulary::param;
use kc_oidc::{Params, Reason};
use proptest::collection::vec;
use proptest::prelude::*;

fn pairs() -> impl Strategy<Value = Vec<(String, String)>> {
    vec(
        ("[a-e]", prop_oneof![Just(String::new()), "[a-z ]{1,4}"]),
        0..8,
    )
}

/// The non-empty values by name, or the name whose second non-empty occurrence comes first.
fn model(pairs: &[(String, String)]) -> Result<BTreeMap<String, String>, String> {
    pairs
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .try_fold(BTreeMap::new(), |seen, (name, value)| {
            if seen.contains_key(name) {
                Err(name.clone())
            } else {
                Ok(seen
                    .into_iter()
                    .chain([(name.clone(), value.clone())])
                    .collect())
            }
        })
}

proptest! {
    #[test]
    fn parameters_follow_the_model(pairs in pairs()) {
        let parsed = Params::parse(pairs.clone());
        match model(&pairs) {
            Ok(expected) => {
                let params = parsed.unwrap();
                for name in ["a", "b", "c", "d", "e"] {
                    prop_assert_eq!(params.get(name), expected.get(name).map(String::as_str));
                }
                prop_assert_eq!(params.require("a").ok(), expected.get("a").map(String::as_str));
            }
            Err(repeated) => {
                prop_assert_eq!(parsed.unwrap_err().reason().clone(), Reason::RepeatedParameter(repeated));
            }
        }
    }

    #[test]
    fn order_does_not_matter_for_valid_requests(
        shuffled in pairs().prop_flat_map(|pairs| (Just(pairs.clone()), Just(pairs).prop_shuffle())),
    ) {
        let (original, shuffled) = shuffled;
        let parsed = Params::parse(original);
        let reordered = Params::parse(shuffled);
        prop_assert_eq!(parsed.is_ok(), reordered.is_ok());
        if let (Ok(parsed), Ok(reordered)) = (parsed, reordered) {
            prop_assert_eq!(parsed, reordered);
        }
    }

    #[test]
    fn empty_values_count_as_absent(pairs in pairs(), name in "[a-e]") {
        let with_empty: Vec<(String, String)> = pairs.iter().cloned().chain([(name, String::new())]).collect();
        prop_assert_eq!(Params::parse(with_empty), Params::parse(pairs));
    }

    #[test]
    fn serialized_parameters_read_back(pairs in repeating_pairs()) {
        if let Ok(params) = Params::parse(pairs) {
            let json = serde_json::to_string(&params).unwrap();
            prop_assert_eq!(serde_json::from_str::<Params>(&json).unwrap(), params);
        }
    }
}

/// Pairs that may repeat the repeatable parameters.
fn repeating_pairs() -> impl Strategy<Value = Vec<(String, String)>> {
    let name = prop_oneof![
        "[a-c]",
        Just(param::RESOURCE.to_owned()),
        Just(param::AUDIENCE.to_owned()),
    ];
    vec((name, "[a-z:/]{0,6}"), 0..10)
}

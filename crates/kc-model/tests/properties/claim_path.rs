use kc_model::ClaimPath;
use proptest::collection::vec;
use proptest::prelude::*;

const SEGMENT: &str = "[a-z.\\\\${}_/:]{1,8}";

fn escape(segment: &str) -> String {
    segment.replace('\\', "\\\\").replace('.', "\\.")
}

fn segments() -> impl Strategy<Value = Vec<String>> {
    vec(
        prop_oneof![
            SEGMENT,
            any::<String>().prop_filter("empty or control characters", |s| {
                !s.is_empty() && !s.chars().any(char::is_control)
            })
        ],
        1..5,
    )
}

proptest! {
    #[test]
    fn escaped_segments_round_trip(segments in segments()) {
        let raw = segments.iter().map(|s| escape(s)).collect::<Vec<_>>().join(".");
        let path = ClaimPath::parse(&raw).unwrap();
        prop_assert_eq!(path.segments(), segments.as_slice());
        prop_assert_eq!(path.to_string(), raw.clone());
        let json = serde_json::to_string(&path).unwrap();
        prop_assert_eq!(json, serde_json::to_string(&raw).unwrap());
        prop_assert_eq!(serde_json::from_str::<ClaimPath>(&serde_json::to_string(&path).unwrap()).unwrap(), path);
    }

    #[test]
    fn parsing_is_idempotent(raw in prop_oneof!["[a-z.\\\\]{0,12}", any::<String>()]) {
        if let Ok(path) = ClaimPath::parse(&raw) {
            prop_assert!(path.segments().iter().all(|segment| !segment.is_empty()));
            prop_assert_eq!(ClaimPath::parse(&path.to_string()), Ok(path));
        }
    }

    #[test]
    fn unescaped_dots_separate_segments(segments in vec("[^.\\\\\\p{Cc}]{1,8}", 1..5)) {
        let path = ClaimPath::parse(&segments.join(".")).unwrap();
        prop_assert_eq!(path.segments(), segments.as_slice());
    }

    #[test]
    fn substitution_replaces_in_every_segment(
        segments in vec("[a-z]{0,3}(\\$\\{x\\})?[a-z]{1,3}", 1..4),
        value in "[a-z.]{1,5}",
    ) {
        let path = ClaimPath::parse(&segments.join(".")).unwrap();
        let substituted = path.substitute("${x}", &value);
        let expected: Vec<String> = segments.iter().map(|s| s.replace("${x}", &value)).collect();
        prop_assert_eq!(substituted.segments(), expected.as_slice());
        prop_assert_eq!(path.substitute("${absent}", &value), path);
    }
}

proptest! {
    #[test]
    fn control_characters_are_refused(control in "\\p{Cc}", segment in "[a-z]{1,4}") {
        let raw = format!("{segment}{control}{segment}");
        prop_assert!(ClaimPath::parse(&raw).is_err());
    }
}

use kc_model::ClaimPath;
use kc_oidc::{Claims, with_claim};
use serde_json::Value;

/// Parses `data` as a claim path; valid paths survive display and serde and address the value
/// written to them.
pub fn claim_path(data: &[u8]) {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(path) = ClaimPath::parse(raw) else {
        return;
    };
    assert_eq!(ClaimPath::parse(&path.to_string()).as_ref(), Ok(&path));
    let json = serde_json::to_string(&path).expect("a claim path serializes");
    assert_eq!(
        serde_json::from_str::<ClaimPath>(&json).expect("a serialized path parses"),
        path
    );
    let value = Value::from(raw);
    let root = Value::Object(with_claim(Claims::new(), &path, value.clone(), false));
    let found = path
        .segments()
        .iter()
        .try_fold(&root, |claims, segment| claims.get(segment));
    assert_eq!(found, Some(&value));
}

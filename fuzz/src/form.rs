use std::collections::BTreeSet;

use kc_model::ClientIdentifier;
use kc_oidc::client_auth::ClientCredentials;
use kc_oidc::vocabulary::param;
use kc_oidc::{Params, ScopeRequest};

const HEADER_END: u8 = b'\n';

/// `data` is an `Authorization` header value, a line break and an
/// `application/x-www-form-urlencoded` body, as the token endpoint receives them.
pub fn form(data: &[u8]) {
    let (header, body) = match data.iter().position(|byte| *byte == HEADER_END) {
        Some(end) => (&data[..end], &data[end + 1..]),
        None => (&[][..], data),
    };
    let authorization = std::str::from_utf8(header)
        .ok()
        .filter(|header| !header.is_empty());
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(body).into_owned().collect();
    let present: Vec<&(String, String)> = pairs
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .collect();
    let distinct: BTreeSet<&str> = present.iter().map(|(name, _)| name.as_str()).collect();
    match Params::parse(pairs.clone()) {
        Ok(params) => {
            assert_eq!(distinct.len(), present.len(), "a repeated parameter passed");
            assert!(
                present
                    .iter()
                    .all(|(name, value)| params.get(name) == Some(value.as_str())),
                "a parameter changed its value"
            );
            let _scopes = ScopeRequest::parse(params.get(param::SCOPE));
            if let Ok(credentials) = ClientCredentials::extract(authorization, &params) {
                let posted = params.get(param::CLIENT_ID).map(ClientIdentifier::parse);
                assert!(
                    posted.is_none_or(|posted| posted.as_ref() == Ok(credentials.client_id())),
                    "the posted client_id differs from the authenticated one"
                );
            }
        }
        Err(_) => assert!(distinct.len() < present.len(), "a valid form was rejected"),
    }
}

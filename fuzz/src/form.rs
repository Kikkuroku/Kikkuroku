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
    let single: Vec<&str> = present
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| !Params::is_repeatable(name))
        .collect();
    let distinct: BTreeSet<&str> = single.iter().copied().collect();
    let sent = |name: &str| -> Vec<&str> {
        present
            .iter()
            .filter(|(sent, _)| sent == name)
            .map(|(_, value)| value.as_str())
            .collect()
    };
    match Params::parse(pairs.clone()) {
        Ok(params) => {
            assert_eq!(distinct.len(), single.len(), "a repeated parameter passed");
            assert!(
                present
                    .iter()
                    .all(|(name, _)| params.values(name) == sent(name)),
                "a parameter changed its values"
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
        Err(_) => assert!(distinct.len() < single.len(), "a valid form was rejected"),
    }
}

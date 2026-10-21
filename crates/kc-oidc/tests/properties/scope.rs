use std::collections::BTreeSet;

use kc_model::{ClientScope, ClientScopeId, RealmId, TenantContext, TenantId};
use kc_oidc::{GrantedScopes, OAuthErrorKind, ScopeRequest};
use proptest::collection::{btree_set, vec};
use proptest::prelude::*;

const NAMES: &str = "openid|[a-d]";
const ASCII_WHITESPACE: &str = "[ \t\n\r\u{c}]{1,3}";

fn tokens() -> impl Strategy<Value = Vec<String>> {
    vec(NAMES, 0..6)
}

fn join(tokens: &[String], separators: &[String]) -> String {
    tokens
        .iter()
        .zip(separators.iter().cycle())
        .flat_map(|(token, separator)| [separator.as_str(), token.as_str()])
        .collect()
}

fn grant(names: &BTreeSet<String>, openid: bool) -> GrantedScopes {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let scopes: Vec<ClientScope> = names
        .iter()
        .map(|name| ClientScope::new(ClientScopeId::generate(), realm, name.parse().unwrap()))
        .collect();
    let ids = scopes.iter().map(|scope| scope.id).collect();
    GrantedScopes::restore(openid, &ids, scopes)
}

fn names(scopes: &GrantedScopes) -> BTreeSet<String> {
    scopes
        .scopes()
        .iter()
        .map(|scope| scope.name.to_string())
        .collect()
}

proptest! {
    #[test]
    fn whitespace_order_and_repetition_do_not_matter(
        tokens in tokens(),
        separators in vec(ASCII_WHITESPACE, 1..4),
        trailing in ASCII_WHITESPACE,
    ) {
        let canonical = ScopeRequest::parse(Some(&tokens.join(" ")));
        let spaced = format!("{}{trailing}", join(&tokens, &separators));
        prop_assert_eq!(ScopeRequest::parse(Some(&spaced)), canonical.clone());
        let reversed: Vec<String> = tokens.iter().rev().chain(tokens.iter()).cloned().collect();
        prop_assert_eq!(ScopeRequest::parse(Some(&reversed.join(" "))), canonical.clone());
        prop_assert_eq!(canonical.openid(), tokens.iter().any(|token| token == "openid"));
    }

    #[test]
    fn empty_requests_are_absent(blank in "[ \t\n\r]{0,4}") {
        prop_assert_eq!(ScopeRequest::parse(Some(&blank)), ScopeRequest::default());
        prop_assert_eq!(ScopeRequest::parse(None), ScopeRequest::default());
    }

    #[test]
    fn parsing_never_panics(raw in any::<String>()) {
        let _ = ScopeRequest::parse(Some(&raw));
    }

    #[test]
    fn narrowing_keeps_only_requested_granted_scopes(
        granted in btree_set("[a-d]", 0..4),
        openid in any::<bool>(),
        requested in tokens(),
    ) {
        let scopes = grant(&granted, openid);
        let request = ScopeRequest::parse(Some(&requested.join(" ")));
        let wanted: BTreeSet<String> = requested.iter().filter(|name| *name != "openid").cloned().collect();
        let outside = !wanted.is_subset(&granted) || (request.openid() && !openid);
        match scopes.clone().narrow(&request) {
            Ok(narrowed) if requested.is_empty() => prop_assert_eq!(narrowed, scopes),
            Ok(narrowed) => {
                prop_assert!(!outside);
                prop_assert_eq!(names(&narrowed), wanted);
                prop_assert_eq!(narrowed.openid(), request.openid());
                prop_assert_eq!(narrowed.clone().narrow(&request).unwrap(), narrowed);
            }
            Err(err) => {
                prop_assert!(outside);
                prop_assert_eq!(err.kind(), OAuthErrorKind::InvalidScope);
            }
        }
    }

    #[test]
    fn the_scope_claim_requests_the_whole_grant(granted in btree_set("[a-d]", 0..4), openid in any::<bool>()) {
        let scopes = grant(&granted, openid);
        let request = ScopeRequest::parse(Some(&scopes.scope_claim()));
        prop_assert_eq!(scopes.clone().narrow(&request).unwrap(), scopes);
    }
}

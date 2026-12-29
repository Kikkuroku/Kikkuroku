//! Previewed tokens against those the endpoints issue and answer with.

use std::collections::BTreeSet;

use kc_model::vocabulary::{claim, scope};
use kc_model::{
    AccessTokenFormat, Audience, AudienceClaim, Claim, ClaimPath, ClaimType, Client, ClientScope,
    ClientScopeId, HardcodedClaim, MapperContainer, Mapping, OidcSettings, ProtocolMapper,
    ScopeBinding, Timestamp, TokenTarget, User,
};
use kc_oidc::preview::{PreviewRequest, PreviewedMapper, PreviewedToken, TokenPreview, preview};
use kc_oidc::vocabulary::param;
use kc_oidc::{AccessToken, IdToken, OAuthResult, Reason, ScopeRequest, verify};
use serde_json::{Value, json};

use super::grants::{Fixture, VERIFIER, backend, code_params, issue_code, login, reason};
use super::introspection::{introspected, user_claims};
use super::organizations::{ACME, GLOBEX, member_login};

const TIER: &str = "tier";
const GOLD: &str = "gold";
const API: &str = "https://api.example.com";

async fn previewed(
    f: &Fixture,
    client: &Client,
    user: &User,
    scope: &str,
    now: Timestamp,
) -> OAuthResult<TokenPreview> {
    f.requesting(client, None, now, async |ctx| {
        preview(&PreviewRequest {
            tx: ctx.tx,
            realm: ctx.realm,
            client,
            user,
            scope: &ScopeRequest::parse(Some(scope)),
            issuer: ctx.issuer.url,
            registry: ctx.registry,
            now,
        })
        .await
    })
    .await
}

/// `claims` without those of one login: the token's and session's ids, what ties it to a
/// request, and the level the test's code was issued with.
fn of_no_login(claims: impl serde::Serialize) -> Value {
    let Value::Object(claims) = serde_json::to_value(claims).unwrap() else {
        panic!("claims are an object");
    };
    claims
        .into_iter()
        .filter(|(name, _)| {
            ![
                claim::JWT_ID,
                claim::SESSION_ID,
                claim::NONCE,
                claim::ACCESS_TOKEN_HASH,
                claim::ACR,
            ]
            .contains(&name.as_str())
        })
        .collect()
}

fn tier() -> ProtocolMapper {
    ProtocolMapper::new(
        Mapping::Hardcoded(HardcodedClaim {
            value: GOLD.to_owned(),
            claim: Claim::new(ClaimPath::parse(TIER).unwrap(), ClaimType::String),
        }),
        [TokenTarget::AccessToken, TokenTarget::Introspection],
    )
}

fn named<'a>(preview: &'a TokenPreview, name: &str) -> &'a PreviewedMapper {
    preview
        .mappers
        .iter()
        .find(|mapper| mapper.name.as_str() == name)
        .unwrap_or_else(|| panic!("{name} is not among {:?}", preview.mappers))
}

/// The client `change` makes of the signed-in one, stored.
async fn changed(f: &Fixture, client: &Client, change: impl FnOnce(Client) -> Client) -> Client {
    let client = change(client.clone());
    f.create(async |tx| tx.clients().update(client).await.unwrap())
        .await
}

#[tokio::test]
async fn a_preview_says_what_issued_tokens_say() {
    for format in [AccessTokenFormat::Full, AccessTokenFormat::Lightweight] {
        let f = Fixture::new().await;
        let now = Timestamp::now();
        let (caller, _) = backend(&f, now).await;
        let login = login(&f, now, &[]).await;
        let client = changed(&f, &login.client, |client| {
            let settings = OidcSettings {
                access_token_format: format,
                ..client.oidc().unwrap().clone()
            };
            client
                .with_oidc(settings)
                .with_mapper(TIER.parse().unwrap(), tier())
        })
        .await;
        let code = issue_code(&f, &login, now).await;
        let issued = f
            .token(&client, &code_params(&code, VERIFIER), now)
            .await
            .unwrap();
        let keys = f.keys().await;

        let preview = previewed(&f, &client, &login.user, scope::OPENID, now)
            .await
            .unwrap();

        assert_eq!(preview.scopes.scope_claim(), issued.scope);
        let access = verify::<AccessToken>(&issued.access_token, &keys).unwrap();
        assert_eq!(of_no_login(&preview.access_token), of_no_login(access));
        let id = verify::<IdToken>(issued.id_token.as_deref().unwrap(), &keys).unwrap();
        assert_eq!(of_no_login(preview.id_token.unwrap()), of_no_login(id));
        let userinfo = user_claims(&f, &client, &issued.access_token, now).await;
        assert_eq!(
            of_no_login(preview.userinfo.unwrap()),
            of_no_login(userinfo)
        );
        let reported = introspected(&f, &caller, &issued.access_token, None, now).await;
        assert_eq!(
            of_no_login(&preview.introspection),
            of_no_login(
                reported
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(name, _)| *name != "active")
                    .collect::<std::collections::BTreeMap<_, _>>()
            )
        );
        let lightweight = format == AccessTokenFormat::Lightweight;
        assert_eq!(preview.access_token.contains_key(TIER), !lightweight);
        assert_eq!(preview.introspection[TIER], GOLD);
    }
}

#[tokio::test]
async fn mappers_say_which_claims_they_wrote_and_where() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let client = changed(&f, &login.client, |client| {
        client
            .with_mapper(TIER.parse().unwrap(), tier())
            .with_mapper("second tier".parse().unwrap(), tier())
            .with_mapper(
                "api".parse().unwrap(),
                ProtocolMapper::new(
                    Mapping::Audience(AudienceClaim {
                        audience: Audience::Custom(API.to_owned()),
                    }),
                    [TokenTarget::AccessToken],
                ),
            )
    })
    .await;

    let preview = previewed(&f, &client, &login.user, scope::OPENID, now)
        .await
        .unwrap();

    let tier = named(&preview, TIER);
    assert_eq!(tier.scope, None);
    assert_eq!(
        tier.tokens,
        BTreeSet::from([PreviewedToken::Access, PreviewedToken::Introspection])
    );
    assert_eq!(tier.claims, BTreeSet::from([TIER.to_owned()]));
    assert_eq!(
        named(&preview, "second tier").claims,
        tier.claims,
        "a mapper writing what another already wrote is named too"
    );
    assert_eq!(
        named(&preview, "api").claims,
        BTreeSet::from([claim::AUDIENCE.to_owned()])
    );
    let of_scopes = preview
        .mappers
        .iter()
        .find(|mapper| mapper.claims.contains(claim::EMAIL))
        .unwrap();
    assert!(of_scopes.scope.is_some());
}

#[tokio::test]
async fn unknown_scopes_are_refused_and_optional_ones_apply_when_asked_for() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let optional = ClientScope::new(
        ClientScopeId::generate(),
        f.realm.context(),
        "billing".parse().unwrap(),
    )
    .with_mapper(TIER.parse().unwrap(), tier());
    f.create(async |tx| tx.client_scopes().create(optional.clone()).await.unwrap())
        .await;
    let client = changed(&f, &login.client, |client| {
        client.with_scope(optional.id, ScopeBinding::Optional)
    })
    .await;

    let without = previewed(&f, &client, &login.user, scope::OPENID, now)
        .await
        .unwrap();
    assert!(!without.access_token.contains_key(TIER));
    let with = previewed(&f, &client, &login.user, "openid billing", now)
        .await
        .unwrap();
    assert_eq!(with.access_token[TIER], GOLD);
    assert_eq!(named(&with, TIER).scope, Some(optional.id));
    assert_eq!(
        reason(previewed(&f, &client, &login.user, "openid nope", now).await),
        Reason::UnknownScopes(vec!["nope".to_owned()])
    );
}

#[tokio::test]
async fn previews_show_the_organizations_the_scope_names() {
    let f = Fixture::new().await;
    f.update_realm(|realm| kc_model::Realm {
        organizations_enabled: true,
        ..realm
    })
    .await;
    let now = Timestamp::now();
    let login = member_login(&f, now, None).await;
    let organizations = async |scope: &str| {
        previewed(&f, &login.client, &login.user, scope, now)
            .await
            .map(|preview| preview.access_token[claim::ORGANIZATION].clone())
    };

    assert_eq!(
        organizations("openid organization").await.unwrap(),
        json!([ACME, GLOBEX])
    );
    assert_eq!(
        organizations("openid organization:globex").await.unwrap(),
        json!([GLOBEX])
    );
    assert_eq!(
        reason(organizations("openid organization:initech").await),
        Reason::AccessDenied
    );
}

#[tokio::test]
async fn a_service_account_is_previewed_as_the_client_credentials_grant_issues() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, account) = backend(&f, now).await;
    let issued = f
        .token(&client, &[(param::GRANT_TYPE, "client_credentials")], now)
        .await
        .unwrap();
    let access = verify::<AccessToken>(&issued.access_token, f.keys().await.as_ref()).unwrap();

    let preview = previewed(&f, &client, &account, "", now).await.unwrap();

    assert_eq!(of_no_login(&preview.access_token), of_no_login(access));
    assert_eq!(preview.id_token, None);
    assert_eq!(preview.userinfo, None);
}

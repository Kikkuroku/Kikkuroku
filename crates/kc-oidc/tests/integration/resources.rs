use std::collections::BTreeSet;

use kc_model::realm::{
    ClientPolicies, ClientPolicy, ClientProfile, Condition, Executor, PolicyState,
};
use kc_model::{
    Alias, Audience, AudienceClaim, Client, ExchangedRefreshTokens, GrantType, MapperContainer,
    Mapping, OidcSettings, ProtocolMapper, Realm, ResourceIndicator, Timestamp, TokenTarget,
};
use kc_oidc::grant::{AuthorizationCode, authorize_device, decide_device};
use kc_oidc::vocabulary::{client_policy, exchanged_token_type, param};
use kc_oidc::{
    AccessToken, AudienceRestriction, Params, Reason, RefreshToken, TokenResponse, verify,
};

use super::grants::{
    Fixture, Login, VERIFIER, backend, code_for, code_params, login, reason, store_code,
};

const ORDERS: &str = "https://orders.example/api";
const BILLING: &str = "https://billing.example/api";
const STOCK: &str = "https://stock.example/api";
const MALFORMED: &str = "orders";
const BACKEND_AUDIENCE: &str = "backend audience";
const TV: &str = "tv";
const VERIFICATION_URI: &str = "https://idp.example/realms/main/device";

fn resources(raw: &[&str]) -> BTreeSet<ResourceIndicator> {
    raw.iter()
        .map(|resource| ResourceIndicator::parse(resource).unwrap())
        .collect()
}

fn audiences(raw: &[&str]) -> BTreeSet<String> {
    raw.iter().map(|audience| (*audience).to_owned()).collect()
}

/// `client` as stored, allowed to ask for the `allowed` resources.
async fn allowing(f: &Fixture, client: &Client, allowed: &[&str]) -> Client {
    let settings = OidcSettings {
        allowed_resources: resources(allowed),
        ..client.oidc().unwrap().clone()
    };
    let changed = client.clone().with_oidc(settings);
    f.create(async |tx| tx.clients().update(changed).await.unwrap())
        .await
}

async fn audience_of(f: &Fixture, response: &TokenResponse) -> BTreeSet<String> {
    verify::<AccessToken>(&response.access_token, f.keys().await.as_ref())
        .unwrap()
        .aud
}

async fn restriction_of(f: &Fixture, response: &TokenResponse) -> AudienceRestriction {
    let token = response.refresh_token.as_deref().unwrap();
    verify::<RefreshToken>(token, f.keys().await.as_ref())
        .unwrap()
        .restriction
}

/// A code from `login` for the `asked` resources.
async fn code_asking(f: &Fixture, login: &Login, asked: &[&str], now: Timestamp) -> String {
    let code = AuthorizationCode {
        resources: resources(asked),
        ..code_for(login)
    };
    store_code(f, code, now).await
}

fn with_resources<'a>(
    params: &[(&'static str, &'a str)],
    asked: &[&'a str],
) -> Vec<(&'static str, &'a str)> {
    params
        .iter()
        .copied()
        .chain(asked.iter().map(|resource| (param::RESOURCE, *resource)))
        .collect()
}

fn refreshing<'a>(token: &'a TokenResponse, asked: &[&'a str]) -> Vec<(&'static str, &'a str)> {
    with_resources(
        &[
            (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
            (
                param::REFRESH_TOKEN,
                token.refresh_token.as_deref().unwrap(),
            ),
        ],
        asked,
    )
}

#[tokio::test]
async fn token_requests_narrow_the_resources_of_codes_and_refresh_tokens() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let login = Login {
        client: allowing(&f, &login.client, &[ORDERS, BILLING, STOCK]).await,
        ..login
    };
    let code = code_asking(&f, &login, &[ORDERS, BILLING], now).await;
    let both = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap();
    assert_eq!(audience_of(&f, &both).await, audiences(&[ORDERS, BILLING]));

    let code = code_asking(&f, &login, &[ORDERS, BILLING], now).await;
    let outside = with_resources(&code_params(&code, VERIFIER), &[ORDERS, STOCK]);
    assert_eq!(
        reason(f.token(&login.client, &outside, now).await),
        Reason::ResourcesOutsideGrant(vec![STOCK.to_owned()])
    );
    let narrowed = with_resources(&code_params(&code, VERIFIER), &[ORDERS]);
    let orders = f.token(&login.client, &narrowed, now).await.unwrap();
    assert_eq!(audience_of(&f, &orders).await, audiences(&[ORDERS]));
    assert_eq!(
        restriction_of(&f, &orders).await,
        AudienceRestriction::of_resources(resources(&[ORDERS, BILLING])),
        "refresh tokens remember the code's resources"
    );

    let billing = f
        .token(&login.client, &refreshing(&orders, &[BILLING]), now)
        .await
        .unwrap();
    assert_eq!(audience_of(&f, &billing).await, audiences(&[BILLING]));
    assert_eq!(
        reason(
            f.token(&login.client, &refreshing(&billing, &[STOCK]), now)
                .await
        ),
        Reason::ResourcesOutsideGrant(vec![STOCK.to_owned()])
    );
    let refreshed = f
        .token(&login.client, &refreshing(&billing, &[]), now)
        .await
        .unwrap();
    assert_eq!(
        audience_of(&f, &refreshed).await,
        audiences(&[ORDERS, BILLING])
    );

    let withdrawn = allowing(&f, &login.client, &[ORDERS]).await;
    assert_eq!(
        reason(f.token(&withdrawn, &refreshing(&refreshed, &[]), now).await),
        Reason::ResourcesNotAllowed(vec![BILLING.to_owned()]),
        "resources the client may no longer ask for are refused"
    );
    let still = f
        .token(&withdrawn, &refreshing(&refreshed, &[ORDERS]), now)
        .await
        .unwrap();
    assert_eq!(audience_of(&f, &still).await, audiences(&[ORDERS]));
}

#[tokio::test]
async fn grants_without_resources_let_token_requests_name_allowed_ones() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let login = Login {
        client: allowing(&f, &login.client, &[ORDERS, STOCK]).await,
        ..login
    };
    let code = code_asking(&f, &login, &[], now).await;
    let malformed = with_resources(&code_params(&code, VERIFIER), &[MALFORMED]);
    assert_eq!(
        reason(f.token(&login.client, &malformed, now).await),
        Reason::InvalidResource
    );
    let foreign = with_resources(&code_params(&code, VERIFIER), &[BILLING]);
    assert_eq!(
        reason(f.token(&login.client, &foreign, now).await),
        Reason::ResourcesNotAllowed(vec![BILLING.to_owned()])
    );
    let stock = with_resources(&code_params(&code, VERIFIER), &[STOCK]);
    let stock = f.token(&login.client, &stock, now).await.unwrap();
    assert_eq!(audience_of(&f, &stock).await, audiences(&[STOCK]));
    assert!(restriction_of(&f, &stock).await.is_unrestricted());

    let unrestricted = f
        .token(&login.client, &refreshing(&stock, &[]), now)
        .await
        .unwrap();
    assert!(!audience_of(&f, &unrestricted).await.contains(STOCK));
    let orders = f
        .token(&login.client, &refreshing(&unrestricted, &[ORDERS]), now)
        .await
        .unwrap();
    assert_eq!(audience_of(&f, &orders).await, audiences(&[ORDERS]));
}

#[tokio::test]
async fn client_credentials_keep_to_the_requested_resources() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, _) = backend(&f, now).await;
    let client = allowing(&f, &client, &[ORDERS, BILLING]).await;
    let request = |asked: &[&'static str]| {
        with_resources(
            &[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())],
            asked,
        )
    };
    let both = f
        .token(&client, &request(&[ORDERS, BILLING]), now)
        .await
        .unwrap();
    assert_eq!(audience_of(&f, &both).await, audiences(&[ORDERS, BILLING]));
    assert_eq!(
        reason(f.token(&client, &request(&[ORDERS, STOCK]), now).await),
        Reason::ResourcesNotAllowed(vec![STOCK.to_owned()])
    );
    assert_eq!(
        reason(f.token(&client, &request(&[MALFORMED]), now).await),
        Reason::InvalidResource
    );
}

#[tokio::test]
async fn exchanged_tokens_keep_to_the_requested_resources() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (backend, _) = backend(&f, now).await;
    let backend = f
        .create(async |tx| {
            let exchanging = backend.clone().with_oidc(OidcSettings {
                grant_types: [GrantType::TokenExchange, GrantType::RefreshToken].into(),
                exchanged_refresh_tokens: ExchangedRefreshTokens::SameSession,
                allowed_resources: resources(&[ORDERS]),
                ..backend.oidc().unwrap().clone()
            });
            tx.clients().update(exchanging).await.unwrap()
        })
        .await;
    let login = login(&f, now, &[]).await;
    let audience = ProtocolMapper::new(
        Mapping::Audience(AudienceClaim {
            audience: Audience::Client(backend.id),
        }),
        [TokenTarget::AccessToken],
    );
    let spa = login
        .client
        .clone()
        .with_mapper(BACKEND_AUDIENCE.parse().unwrap(), audience);
    let spa = f
        .create(async |tx| tx.clients().update(spa).await.unwrap())
        .await;
    let login = Login {
        client: spa,
        ..login
    };
    let code = code_for(&login);
    let code = store_code(&f, code, now).await;
    let subject = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .access_token;
    let exchange = |asked: &[&'static str]| {
        with_resources(
            &[
                (param::GRANT_TYPE, GrantType::TokenExchange.as_str()),
                (param::SUBJECT_TOKEN, subject.as_str()),
                (
                    param::SUBJECT_TOKEN_TYPE,
                    exchanged_token_type::ACCESS_TOKEN,
                ),
                (
                    param::REQUESTED_TOKEN_TYPE,
                    exchanged_token_type::REFRESH_TOKEN,
                ),
            ],
            asked,
        )
    };
    assert_eq!(
        reason(f.token(&backend, &exchange(&[STOCK]), now).await),
        Reason::ResourcesNotAllowed(vec![STOCK.to_owned()])
    );
    let exchanged = f.token(&backend, &exchange(&[ORDERS]), now).await.unwrap();
    assert_eq!(audience_of(&f, &exchanged).await, audiences(&[ORDERS]));
    assert_eq!(
        restriction_of(&f, &exchanged).await,
        AudienceRestriction::of_resources(resources(&[ORDERS]))
    );
    let refreshed = f
        .token(&backend, &refreshing(&exchanged, &[]), now)
        .await
        .unwrap();
    assert_eq!(audience_of(&f, &refreshed).await, audiences(&[ORDERS]));
}

#[tokio::test]
async fn devices_keep_to_the_resources_they_asked_for() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let tv = f.client(TV, [GrantType::DeviceCode, GrantType::RefreshToken]);
    let tv = tv.clone().with_oidc(OidcSettings {
        allowed_resources: resources(&[ORDERS, BILLING]),
        ..tv.oidc().unwrap().clone()
    });
    let tv = f
        .create(async |tx| tx.clients().create(tv).await.unwrap())
        .await;
    let realm = f.realm.clone();
    let authorize = async |asked: &[&str]| {
        let params = Params::parse(
            asked
                .iter()
                .map(|resource| (param::RESOURCE.to_owned(), (*resource).to_owned())),
        )
        .unwrap();
        f.create(async |tx| authorize_device(tx, &realm, &tv, &params, VERIFICATION_URI, now).await)
            .await
    };
    assert_eq!(
        reason(authorize(&[STOCK]).await),
        Reason::ResourcesNotAllowed(vec![STOCK.to_owned()])
    );
    let authorization = authorize(&[ORDERS, BILLING]).await.unwrap();
    let typed = authorization.user_code.clone();
    f.create(async |tx| {
        assert!(
            decide_device(tx, &realm, &typed, Some(&login.session), now)
                .await
                .unwrap()
        );
    })
    .await;
    let poll = with_resources(
        &[
            (param::GRANT_TYPE, GrantType::DeviceCode.as_str()),
            (param::DEVICE_CODE, authorization.device_code.as_str()),
        ],
        &[BILLING],
    );
    let tokens = f.token(&tv, &poll, now).await.unwrap();
    assert_eq!(audience_of(&f, &tokens).await, audiences(&[BILLING]));
    assert_eq!(
        restriction_of(&f, &tokens).await,
        AudienceRestriction::of_resources(resources(&[ORDERS, BILLING]))
    );
}

#[tokio::test]
async fn a_resource_indicators_policy_makes_clients_name_their_resources() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (client, _) = backend(&f, now).await;
    let client = allowing(&f, &client, &[ORDERS]).await;
    let profile: Alias = "named-resources".parse().unwrap();
    let policies = ClientPolicies {
        profiles: vec![ClientProfile {
            name: profile.clone(),
            description: None,
            executors: vec![Executor::ResourceIndicators],
        }],
        policies: vec![ClientPolicy {
            name: "everyone".parse().unwrap(),
            description: None,
            state: PolicyState::Enabled,
            conditions: vec![Condition::AnyClient],
            profiles: vec![profile],
        }],
    };
    let realm = Realm {
        client_policies: policies,
        ..f.realm.clone()
    };
    f.create(async |tx| tx.realms().update(realm).await.unwrap())
        .await;
    let request = |asked: &[&'static str]| {
        with_resources(
            &[(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())],
            asked,
        )
    };
    assert_eq!(
        reason(f.token(&client, &request(&[]), now).await),
        Reason::PolicyViolation(client_policy::RESOURCES)
    );
    let named = f.token(&client, &request(&[ORDERS]), now).await.unwrap();
    assert_eq!(audience_of(&f, &named).await, audiences(&[ORDERS]));
}

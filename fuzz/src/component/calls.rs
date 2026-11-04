use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use kc_broker::{BrokeredIdentity, CustomIdpMapper, MappedUser};
use kc_core::user_profile::AsyncValidator;
use kc_model::{
    Client, ClientId, ClientIdentifier, Email, RealmContext, RealmId, StringMap, TenantContext,
    TenantId, User, UserId, Username,
};
use kc_oidc::{CustomMapper, MappedToken, TokenSubject};
use kc_wasm::{
    Component, ComponentIdpMapper, ComponentMapper, ComponentRoute, ComponentSink,
    ComponentValidator, RouteRequest, RouteResponse, WasmErrorKind,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{ENGINE, LIMITS};

/// The component answering what each call carries (`crates/kc-wasm/tests/guests/echo`).
const ECHO: &[u8] = include_bytes!("../../../crates/kc-wasm/tests/fixtures/echo.wasm");
const NAME: &str = "echo";
const CLAIMS: &str = "claims";
const AUDIENCE: &str = "audience";
const USERNAME: &str = "username";
const EMAIL: &str = "email";
const OK: u16 = 200;
const STATUSES: std::ops::RangeInclusive<u16> = 100..=599;
/// Headers a route answer may hold.
const ROUTE_HEADERS: usize = 64;

/// What one input makes the echo component answer, as JSON.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Calls {
    /// The settings of a use, which the mappers answer with and the validator names.
    settings: StringMap,
    /// The value the validator checks; it refuses every one but the empty one.
    value: String,
    route: Option<Route>,
    /// An event; a first line `METHOD URL` is sent as a request.
    event: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Route {
    method: String,
    path: String,
    /// The status the answer has, when it is a number.
    query: Option<String>,
    headers: Vec<(String, String)>,
    body: String,
}

/// The echo component behind every extension point's adapter.
struct Adapters {
    mapper: ComponentMapper,
    identities: ComponentIdpMapper,
    validator: ComponentValidator,
    route: ComponentRoute,
    sink: ComponentSink,
    realm: RealmContext,
    subject: TokenSubject,
    identity: BrokeredIdentity,
}

static ADAPTERS: LazyLock<Adapters> = LazyLock::new(|| {
    let engine = &*ENGINE;
    let component = engine
        .tokio
        .block_on(Component::load(&engine.runtime, NAME, ECHO.to_vec()))
        .map(Arc::new).unwrap();
    let runtime = || Arc::clone(&engine.runtime);
    let none = json!({});
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let claims = json!({"sub": "248289761001", "email": "jane@example.com"});
    Adapters {
        mapper: ComponentMapper::new(runtime(), Arc::clone(&component), &none).unwrap(),
        identities: ComponentIdpMapper::new(runtime(), Arc::clone(&component), &none).unwrap(),
        validator: ComponentValidator::new(runtime(), Arc::clone(&component), &none).unwrap(),
        route: ComponentRoute::new(runtime(), Arc::clone(&component), &none).unwrap(),
        sink: ComponentSink::new(runtime(), component, &none).unwrap(),
        subject: subject(realm),
        identity: claims
            .as_object()
            .cloned()
            .and_then(|claims| {
                BrokeredIdentity::from_claims("corp".parse().unwrap(), claims)
            }).unwrap(),
        realm,
    }
});

fn subject(realm: RealmContext) -> TokenSubject {
    TokenSubject {
        user: User::new(
            UserId::generate(),
            realm,
            Username::parse("alice").unwrap(),
            chrono::DateTime::UNIX_EPOCH,
        ),
        session: None,
        client: Client::new(
            ClientId::generate(),
            realm,
            ClientIdentifier::parse("web").unwrap(),
        ),
        roles: Vec::new(),
        groups: Vec::new(),
        organizations: Vec::new(),
        audiences: std::collections::BTreeMap::new(),
        acr: None,
    }
}

/// Reads `data` as JSON naming what a component answers, and has the echo component answer it
/// at every extension point. The host takes exactly the answers that are valid (claims that are
/// an object, an e-mail address, a status, at most 64 headers, a body within the limit) and
/// takes them as answered; no request leaves the host for a host the component declared
/// that is not public.
pub fn component_calls(data: &[u8]) {
    let Ok(calls) = serde_json::from_slice::<Calls>(data) else {
        return;
    };
    let adapters = &*ADAPTERS;
    ENGINE.tokio.block_on(async {
        mapped(adapters, &calls.settings).await;
        identified(adapters, &calls.settings).await;
        validated(adapters, &calls.settings, &calls.value).await;
        if let Some(route) = calls.route {
            answered(adapters, route).await;
        }
        if let Some(event) = calls.event {
            delivered(adapters, event).await;
        }
    });
}

async fn mapped(adapters: &Adapters, settings: &StringMap) {
    let mapped = adapters
        .mapper
        .map(settings, MappedToken::default(), &adapters.subject)
        .await;
    let expected = settings.get(CLAIMS).map_or(Some(Map::new()), |claims| {
        serde_json::from_str::<Map<String, Value>>(claims).ok()
    });
    match (mapped, expected) {
        (Ok(token), Some(claims)) => {
            assert_eq!(token.claims(), &claims);
            let audiences: BTreeSet<String> = settings.get(AUDIENCE).cloned().into_iter().collect();
            assert_eq!(token.audiences(), &audiences);
        }
        (mapped, expected) => assert!(
            mapped.is_err() && expected.is_none(),
            "mapped {mapped:?}, expected the claims {expected:?}"
        ),
    }
}

async fn identified(adapters: &Adapters, settings: &StringMap) {
    let user = MappedUser::from_identity(&adapters.identity, true);
    let mapped = adapters
        .identities
        .map(adapters.realm, settings, user, &adapters.identity)
        .await;
    let email = settings.get(EMAIL).map(|email| Email::parse(email));
    assert_eq!(
        mapped.is_ok(),
        email.as_ref().is_none_or(Result::is_ok),
        "{mapped:?}"
    );
    if let Ok(user) = mapped {
        assert_eq!(user.username.as_ref(), settings.get(USERNAME));
        assert_eq!(user.email, email.and_then(Result::ok));
        let attributes: kc_model::Attributes = settings
            .iter()
            .filter(|(key, _)| *key != USERNAME && *key != EMAIL)
            .map(|(key, value)| (key.clone(), vec![value.clone()]))
            .collect();
        assert_eq!(user.attributes, attributes);
    }
}

async fn validated(adapters: &Adapters, settings: &StringMap, value: &str) {
    let checked = adapters
        .validator
        .check(adapters.realm, settings, value)
        .await;
    match checked {
        Ok(()) => assert!(value.is_empty()),
        Err(violation) => {
            assert_eq!(violation.message, value);
            assert_eq!(
                violation.parameters,
                settings.values().cloned().collect::<Vec<_>>()
            );
        }
    }
}

async fn answered(adapters: &Adapters, route: Route) {
    let status = route
        .query
        .as_deref()
        .and_then(|query| query.parse().ok())
        .unwrap_or(OK);
    let expected = RouteResponse {
        status,
        headers: route.headers.clone(),
        body: route.body.clone().into_bytes(),
    };
    let answered = adapters
        .route
        .handle(
            adapters.realm,
            RouteRequest {
                method: route.method,
                path: route.path,
                query: route.query,
                headers: route.headers,
                body: route.body.into_bytes(),
                subject: None,
            },
        )
        .await;
    let valid = STATUSES.contains(&expected.status)
        && expected.headers.len() <= ROUTE_HEADERS
        && expected.body.len() <= LIMITS.http.response_bytes;
    match answered {
        Ok(response) => assert!(valid && response == expected, "{response:?}"),
        Err(error) => assert!(
            !valid && error.kind() == WasmErrorKind::Answer,
            "{error:?}"
        ),
    }
}

async fn delivered(adapters: &Adapters, event: String) {
    let sends = event.lines().next().is_some_and(|line| line.contains(' '));
    let delivered = adapters.sink.deliver(adapters.realm, event).await;
    if sends {
        let kind = delivered.as_ref().err().map(kc_wasm::WasmError::kind);
        assert_eq!(kind, Some(WasmErrorKind::Declined), "{delivered:?}");
    } else {
        assert!(delivered.is_ok(), "{delivered:?}");
    }
}

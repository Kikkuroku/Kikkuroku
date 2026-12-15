use chrono::Duration;
use kc_model::{
    Assurance, AuthenticationLevel, AuthenticationMethod, AuthenticationSession,
    AuthenticationSessionId, AuthnContextComparison, AuthorizationRequest, ClientId, FlowStepId,
    NameIdFormat, RequestedAcr, RequestedAuthnContext, RequestedLevel, SamlAuthnRequest,
    SamlBinding, Secret, SecretHash, StepStatus, UserId,
};
use url::Url;

use super::{Fixture, assert_kind, at, parse};
use crate::{ErrorKind, Store};

const REDIRECT_URI: &str = "https://app.example/callback";
const BROWSER_BINDING: &str = "$test$browser";
const NOTE: &str = "tenant";
const NOTE_VALUE: &str = "acme";
const SECRET_NOTE_VALUE: &str = "seed";

fn session(f: &Fixture, client: ClientId, ttl_minutes: i64) -> AuthenticationSession {
    AuthenticationSession::new(
        AuthenticationSessionId::generate(),
        f.realm,
        browser_binding(),
        client,
        AuthorizationRequest::openid_connect(Url::parse(REDIRECT_URI).unwrap()),
        at(),
        at() + Duration::minutes(ttl_minutes),
    )
}

fn browser_binding() -> SecretHash {
    SecretHash::from_phc(BROWSER_BINDING).unwrap()
}

pub async fn authentication_sessions(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let sessions = tx.authentication_sessions();
    let client = tx.clients().create(f.client("web-app")).await.unwrap();
    let alice = tx.users().create(f.user("alice")).await.unwrap();

    let created = sessions
        .create(
            AuthenticationSession {
                user_session_notes: [(NOTE.to_owned(), NOTE_VALUE.to_owned())].into(),
                ..session(&f, client.id, 30)
            }
            .with_secret_note(NOTE, Secret::new(SECRET_NOTE_VALUE)),
        )
        .await
        .unwrap();
    assert_eq!(created.version, 0);
    assert_kind(
        sessions.create(session(&f, ClientId::generate(), 30)).await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        sessions
            .create(AuthenticationSession {
                user_id: Some(UserId::generate()),
                ..session(&f, client.id, 30)
            })
            .await,
        ErrorKind::InvalidReference,
    );
    let now = at() + Duration::minutes(10);
    assert_eq!(
        sessions.get(f.realm, created.id, now).await.unwrap(),
        Some(created.clone())
    );
    let saml = sessions
        .create(AuthenticationSession {
            request: AuthorizationRequest::from(SamlAuthnRequest {
                id: Some("_request".to_owned()),
                consumer: Url::parse(REDIRECT_URI).unwrap(),
                binding: SamlBinding::HttpRedirect,
                relay_state: Some(NOTE_VALUE.to_owned()),
                name_id: NameIdFormat::Persistent,
                force_authn: true,
                is_passive: false,
                login_hint: Some(NOTE.to_owned()),
                requested_context: Some(RequestedAuthnContext {
                    comparison: AuthnContextComparison::Minimum,
                    class_refs: vec![parse("gold")],
                }),
            }),
            ..session(&f, client.id, 30)
        })
        .await
        .unwrap();
    assert_eq!(
        sessions.get(f.realm, saml.id, now).await.unwrap(),
        Some(saml)
    );

    let step = FlowStepId::generate();
    let gold = AuthenticationLevel::new(2);
    let advanced = sessions
        .update(AuthenticationSession {
            user_id: Some(alice.id),
            progress: created
                .progress
                .clone()
                .with_status(step, StepStatus::Success),
            request: AuthorizationRequest {
                acr: RequestedAcr::essential(vec![parse("gold")]),
                ..created.request.clone()
            },
            assurance: Assurance::default()
                .with_level(gold, at())
                .with_method(AuthenticationMethod::OneTimePassword),
            ..created
                .clone()
                .with_requested_level(Some(RequestedLevel::Essential(gold)))
        })
        .await
        .unwrap();
    assert_eq!(advanced.version, 1);
    assert_eq!(
        sessions
            .get(f.realm, created.id, now)
            .await
            .unwrap()
            .map(|s| s.progress.status(step)),
        Some(Some(StepStatus::Success))
    );
    assert_eq!(
        sessions.get(f.realm, created.id, now).await.unwrap(),
        Some(advanced.clone())
    );
    assert_kind(
        sessions.update(created.clone()).await,
        ErrorKind::StaleVersion,
    );
    assert_kind(
        sessions
            .update(AuthenticationSession {
                client_id: ClientId::generate(),
                ..advanced.clone()
            })
            .await,
        ErrorKind::Constraint,
    );

    let short = sessions.create(session(&f, client.id, 1)).await.unwrap();
    assert_eq!(sessions.get(f.realm, short.id, now).await.unwrap(), None);
    assert_eq!(sessions.purge(now, u64::MAX).await.unwrap(), 1);

    assert!(sessions.delete(f.realm, created.id).await.unwrap());
    assert!(!sessions.delete(f.realm, created.id).await.unwrap());

    let of_alice = sessions
        .create(AuthenticationSession {
            user_id: Some(alice.id),
            ..session(&f, client.id, 30)
        })
        .await
        .unwrap();
    let of_client = sessions.create(session(&f, client.id, 30)).await.unwrap();
    tx.users().delete(f.realm, alice.id).await.unwrap();
    assert_eq!(sessions.get(f.realm, of_alice.id, now).await.unwrap(), None);
    tx.clients().delete(f.realm, client.id).await.unwrap();
    assert_eq!(
        sessions.get(f.realm, of_client.id, now).await.unwrap(),
        None
    );
    tx.commit().await.unwrap();

    let other = Fixture::new(store, "globex").await;
    let tx = other.tx(store).await;
    let foreign = tx.authentication_sessions();
    assert_kind(
        foreign.get(f.realm, of_client.id, now).await,
        ErrorKind::TenantMismatch,
    );
    assert_eq!(
        foreign
            .get(other.tenant.realm(f.realm.realm_id()), of_client.id, now)
            .await
            .unwrap(),
        None
    );
    tx.rollback().await.unwrap();
}

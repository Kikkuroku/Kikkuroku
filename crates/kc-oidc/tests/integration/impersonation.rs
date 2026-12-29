use chrono::Utc;
use kc_model::vocabulary::{claim, management};
use kc_model::{
    Audience, AudienceClaim, Claim, ClaimPath, ClaimType, Client, ClientProtocol, GrantType,
    ImpersonationExchange, MapperContainer, Mapping, OidcSettings, ProtocolMapper, Role, RoleId,
    SessionNoteClaim, Timestamp, TokenTarget, User, UserId,
};
use kc_oidc::vocabulary::{exchanged_token_type, impersonation_note, param};
use kc_oidc::{AccessToken, Actor, OAuthResult, Reason, TokenResponse, verify};
use serde_json::Value;

use crate::grants::{Fixture, Login, VERIFIER, backend, code_params, issue_code, login, reason};

const BOB: &str = "bob";
const NOBODY: &str = "nobody";
const IMPERSONATOR_ID: &str = "impersonator.id";
const IMPERSONATOR: &str = "impersonator";
const ID: &str = "id";
const IMPERSONATE_TARGET: &str = "impersonate_target";

/// jane signed in to a client whose tokens name `backend`, a client that may impersonate.
struct Scene {
    f: Fixture,
    now: Timestamp,
    backend: Client,
    login: Login,
    bob: User,
    /// jane's access token, for `backend` among others.
    subject: String,
}

impl Scene {
    async fn new() -> Self {
        let f = Fixture::new().await;
        let now = Utc::now();
        let (backend, _) = backend(&f, now).await;
        let backend = f
            .create(async |tx| {
                tx.clients()
                    .update(allowing(&backend, ImpersonationExchange::Enabled))
                    .await
                    .unwrap()
            })
            .await;
        let login = login(&f, now, &[]).await;
        let spa = login.client.clone().with_mapper(
            "backend audience".parse().unwrap(),
            ProtocolMapper::new(
                Mapping::Audience(AudienceClaim {
                    audience: Audience::Client(backend.id),
                }),
                [TokenTarget::AccessToken],
            ),
        );
        let spa = f
            .create(async |tx| tx.clients().update(spa).await.unwrap())
            .await;
        let login = Login {
            client: spa,
            ..login
        };
        let bob = User::new(
            UserId::generate(),
            f.realm.context(),
            BOB.parse().unwrap(),
            now,
        );
        let bob = f
            .create(async |tx| tx.users().create(bob).await.unwrap())
            .await;
        let code = issue_code(&f, &login, now).await;
        let subject = f
            .token(&login.client, &code_params(&code, VERIFIER), now)
            .await
            .unwrap()
            .access_token;
        Self {
            f,
            now,
            backend,
            login,
            bob,
            subject,
        }
    }

    /// The backend's exchange of jane's token, as `requested` when it names someone.
    async fn exchange(&self, requested: Option<&str>) -> OAuthResult<TokenResponse> {
        self.exchange_by(&self.backend, &self.subject, requested)
            .await
    }

    async fn exchange_by(
        &self,
        client: &Client,
        subject: &str,
        requested: Option<&str>,
    ) -> OAuthResult<TokenResponse> {
        let params: Vec<(&str, &str)> = [
            (param::GRANT_TYPE, GrantType::TokenExchange.as_str()),
            (param::SUBJECT_TOKEN, subject),
            (
                param::SUBJECT_TOKEN_TYPE,
                exchanged_token_type::ACCESS_TOKEN,
            ),
        ]
        .into_iter()
        .chain(requested.map(|requested| (param::REQUESTED_SUBJECT, requested)))
        .collect();
        self.f.token(client, &params, self.now).await
    }

    async fn claims(&self, response: &TokenResponse) -> AccessToken {
        verify(&response.access_token, self.f.keys().await.as_ref()).unwrap()
    }

    async fn active(&self, response: &TokenResponse) -> bool {
        self.f.active(&response.access_token, self.now).await
    }

    fn impersonation(&self) -> RoleId {
        kc_core::built_in_client_role(
            self.f.realm.id,
            management::CLIENT_ID,
            management::role::IMPERSONATION,
        )
    }

    async fn role(&self, name: &str, supervised: &[RoleId]) -> RoleId {
        let role = Role::realm_role(
            RoleId::generate(),
            self.f.realm.context(),
            name.parse().unwrap(),
        )
        .with_supervised(supervised.iter().copied());
        self.f
            .create(async |tx| tx.roles().create(role).await.unwrap().id)
            .await
    }

    async fn grant(&self, user: UserId, role: RoleId) {
        self.f
            .create(async |tx| {
                tx.users()
                    .grant_role(self.f.realm.context(), user, role)
                    .await
                    .unwrap();
            })
            .await;
    }

    async fn revoke(&self, user: UserId, role: RoleId) {
        self.f
            .create(async |tx| {
                tx.users()
                    .revoke_role(self.f.realm.context(), user, role)
                    .await
                    .unwrap();
            })
            .await;
    }

    async fn update_backend(&self, client: Client) -> Client {
        self.f
            .create(async |tx| tx.clients().update(client).await.unwrap())
            .await
    }
}

fn allowing(client: &Client, impersonation: ImpersonationExchange) -> Client {
    Client {
        protocol: ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
            grant_types: [GrantType::TokenExchange].into(),
            impersonation,
            ..client.oidc().unwrap().clone()
        })),
        ..client.clone()
    }
}

fn session_note(note: &str, claim: &str) -> ProtocolMapper {
    ProtocolMapper::new(
        Mapping::SessionNote(SessionNoteClaim {
            note: note.to_owned(),
            claim: Claim::new(ClaimPath::parse(claim).unwrap(), ClaimType::String),
        }),
        [TokenTarget::AccessToken],
    )
}

#[tokio::test]
async fn token_exchange_impersonates_users_for_clients_that_allow_it() {
    let s = Scene::new().await;
    let jane = s.login.user.id;

    assert_eq!(
        reason(s.exchange(Some(BOB)).await),
        Reason::ImpersonationRefused
    );
    s.grant(jane, s.impersonation()).await;
    assert_eq!(
        reason(s.exchange(Some(NOBODY)).await),
        Reason::ImpersonationRefused
    );

    let impersonated = s.exchange(Some(BOB)).await.unwrap();
    let token = s.claims(&impersonated).await;
    assert_eq!(
        token.claims[claim::SUBJECT],
        Value::String(s.bob.id.to_string())
    );
    assert_eq!(
        token.act,
        Some(Actor {
            iss: None,
            sub: jane,
            client_id: None,
            act: None,
        })
    );
    let impersonation_session = token.sid.unwrap();
    assert_ne!(impersonation_session, s.login.session.id);
    assert!(s.active(&impersonated).await);
    assert_eq!(
        reason(
            s.exchange_by(&s.backend, &impersonated.access_token, None)
                .await
        ),
        Reason::DelegatedSubjectToken,
        "tokens of an impersonation are not exchanged again"
    );

    let stopped = s.exchange(Some(&jane.to_string())).await.unwrap();
    let token = s.claims(&stopped).await;
    assert_eq!(token.act, None);
    assert_eq!(token.sid, Some(s.login.session.id));
    let ended =
        s.f.create(async |tx| {
            tx.user_sessions()
                .get(s.f.realm.context(), impersonation_session, s.now)
                .await
                .unwrap()
        })
        .await;
    assert_eq!(ended, None);
    assert!(!s.active(&impersonated).await);

    let disabled = s
        .update_backend(allowing(&s.backend, ImpersonationExchange::Disabled))
        .await;
    assert_eq!(
        reason(s.exchange_by(&disabled, &s.subject, Some(BOB)).await),
        Reason::ImpersonationDisabled
    );

    let again = s.exchange(Some(BOB)).await.unwrap();
    assert!(s.active(&again).await);
    s.f.create(async |tx| {
        tx.user_sessions()
            .delete(s.f.realm.context(), s.login.session.id)
            .await
            .unwrap();
    })
    .await;
    assert!(!s.active(&again).await);
}

#[tokio::test]
async fn impersonation_needs_every_role_of_the_target_supervised() {
    let s = Scene::new().await;
    let jane = s.login.user.id;
    s.grant(jane, s.impersonation()).await;
    let support = s.role("support", &[]).await;
    s.grant(s.bob.id, support).await;
    assert_eq!(
        reason(s.exchange(Some(BOB)).await),
        Reason::ImpersonationRefused,
        "bob holds a role jane does not supervise"
    );

    let helpdesk = s.role("helpdesk", &[support]).await;
    s.grant(jane, helpdesk).await;
    let impersonated = s.exchange(Some(BOB)).await.unwrap();
    let token = s.claims(&impersonated).await;
    assert_eq!(
        token.claims[claim::SUBJECT],
        Value::String(s.bob.id.to_string())
    );

    let auditor = s.role("auditor", &[]).await;
    s.grant(s.bob.id, auditor).await;
    assert_eq!(
        reason(s.exchange(Some(BOB)).await),
        Reason::ImpersonationRefused,
        "a role bob gained since is not supervised"
    );
    assert!(
        s.active(&impersonated).await,
        "a refused request leaves the running impersonation"
    );
    s.grant(s.bob.id, s.impersonation()).await;
    s.revoke(s.bob.id, auditor).await;
    assert_eq!(
        reason(s.exchange(Some(BOB)).await),
        Reason::ImpersonationRefused,
        "impersonating an impersonator needs their admin role supervised too"
    );
}

#[tokio::test]
async fn an_actor_ends_an_impersonation_without_the_role_that_started_it() {
    let s = Scene::new().await;
    let jane = s.login.user.id;
    s.grant(jane, s.impersonation()).await;
    let impersonated = s.exchange(Some(BOB)).await.unwrap();
    s.revoke(jane, s.impersonation()).await;

    let ended = s
        .exchange(Some(s.login.user.username.as_str()))
        .await
        .unwrap();

    assert_eq!(s.claims(&ended).await.sid, Some(s.login.session.id));
    assert!(!s.active(&impersonated).await);
    assert_eq!(
        reason(s.exchange(Some(BOB)).await),
        Reason::ImpersonationRefused
    );
}

#[tokio::test]
async fn session_notes_show_the_impersonator_and_whom_the_actor_acts_as() {
    let s = Scene::new().await;
    let jane = s.login.user.id;
    s.grant(jane, s.impersonation()).await;
    let backend = s
        .update_backend(
            s.backend
                .clone()
                .with_mapper(
                    "impersonator".parse().unwrap(),
                    session_note(impersonation_note::IMPERSONATOR_ID, IMPERSONATOR_ID),
                )
                .with_mapper(
                    "target".parse().unwrap(),
                    session_note(impersonation_note::TARGET, IMPERSONATE_TARGET),
                ),
        )
        .await;
    let exchange = async |requested| s.exchange_by(&backend, &s.subject, requested).await;
    let target_of = async |response: &TokenResponse| {
        s.claims(response)
            .await
            .claims
            .get(IMPERSONATE_TARGET)
            .cloned()
    };

    let impersonated = exchange(Some(BOB)).await.unwrap();
    let token = s.claims(&impersonated).await;
    assert_eq!(
        token.claims[IMPERSONATOR][ID],
        Value::String(jane.to_string())
    );
    assert_eq!(token.claims.get(IMPERSONATE_TARGET), None);
    let own = exchange(None).await.unwrap();
    assert_eq!(
        target_of(&own).await,
        Some(Value::String(s.bob.id.to_string()))
    );
    assert_eq!(s.claims(&own).await.claims.get(IMPERSONATOR), None);

    let impersonation_session = token.sid.unwrap();
    s.f.create(async |tx| {
        tx.user_sessions()
            .delete(s.f.realm.context(), impersonation_session)
            .await
            .unwrap();
    })
    .await;
    assert_eq!(
        target_of(&exchange(None).await.unwrap()).await,
        None,
        "once the session acted in is gone, the actor acts as nobody"
    );

    exchange(Some(BOB)).await.unwrap();
    let ended = exchange(Some(s.login.user.username.as_str()))
        .await
        .unwrap();
    assert_eq!(target_of(&ended).await, None);
    assert_eq!(target_of(&exchange(None).await.unwrap()).await, None);
}

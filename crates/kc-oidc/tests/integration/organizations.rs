//! Tokens of a login limited to some of the user's organizations stay limited to them when
//! other grants turn them into new tokens.

use chrono::Utc;
use kc_model::vocabulary::{claim, scope};
use kc_model::{
    Audience, AudienceClaim, Client, ClientProtocol, ClientSession, ExchangedRefreshTokens,
    GrantType, MapperContainer, Mapping, MembershipType, OidcSettings, Organization,
    OrganizationId, ProtocolMapper, Timestamp, TokenTarget,
};
use kc_oidc::organization::OrganizationSelection;
use kc_oidc::vocabulary::{exchanged_token_type, param};
use kc_oidc::{AccessToken, IdToken, verify};
use serde_json::{Value, json};

use super::grants::{Fixture, Login, VERIFIER, backend, code_params, issue_code, login};

pub(super) const ACME: &str = "acme";
pub(super) const GLOBEX: &str = "globex";
const BACKEND_AUDIENCE: &str = "backend audience";
const ORGANIZATION_SCOPES: &str = "openid organization";

/// Jane, a member of `acme` and `globex`, signed in at the `spa` with the organization scope;
/// `chosen` names the organizations the login was limited to, none leaves it unlimited.
pub(super) async fn member_login(f: &Fixture, now: Timestamp, chosen: Option<&[&str]>) -> Login {
    let login = login(f, now, &[scope::ORGANIZATION]).await;
    f.create(async |tx| {
        let realm = f.realm.context();
        let mut organizations = Vec::new();
        for alias in [ACME, GLOBEX] {
            let organization = tx
                .organizations()
                .create(Organization::new(
                    OrganizationId::generate(),
                    realm,
                    alias,
                    alias.parse().unwrap(),
                ))
                .await
                .unwrap();
            tx.organizations()
                .add_member(
                    realm,
                    organization.id,
                    login.user.id,
                    MembershipType::Unmanaged,
                )
                .await
                .unwrap();
            organizations.push(organization);
        }
        if let Some(chosen) = chosen {
            let client_session = tx
                .client_sessions()
                .get(realm, login.session.id, login.client.id, now)
                .await
                .unwrap()
                .unwrap();
            let kept = organizations
                .iter()
                .filter(|organization| chosen.contains(&organization.alias.as_str()));
            tx.client_sessions()
                .put(ClientSession {
                    notes: [OrganizationSelection::note(kept)].into(),
                    ..client_session
                })
                .await
                .unwrap();
        }
    })
    .await;
    login
}

/// The `backend`, exchanging tokens the `spa` of `login` names it in; with the `spa`'s token.
pub(super) async fn exchanging(
    f: &Fixture,
    login: Login,
    now: Timestamp,
) -> (Client, Login, String) {
    let (backend, _) = backend(f, now).await;
    let backend = f
        .create(async |tx| {
            tx.clients()
                .update(Client {
                    protocol: ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
                        grant_types: [GrantType::TokenExchange, GrantType::RefreshToken].into(),
                        exchanged_refresh_tokens: ExchangedRefreshTokens::SameSession,
                        ..backend.oidc().unwrap().clone()
                    })),
                    ..backend.clone()
                })
                .await
                .unwrap()
        })
        .await;
    let spa = f
        .create(async |tx| {
            tx.clients()
                .update(login.client.clone().with_mapper(
                    BACKEND_AUDIENCE.parse().unwrap(),
                    ProtocolMapper::new(
                        Mapping::Audience(AudienceClaim {
                            audience: Audience::Client(backend.id),
                        }),
                        [TokenTarget::AccessToken],
                    ),
                ))
                .await
                .unwrap()
        })
        .await;
    let login = Login {
        client: spa,
        ..login
    };
    let code = issue_code(f, &login, now).await;
    let subject = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .access_token;
    (backend, login, subject)
}

pub(super) fn exchange<'a>(
    subject: &'a str,
    scope: &'a str,
    requested: &'static str,
) -> [(&'static str, &'a str); 5] {
    [
        (param::GRANT_TYPE, GrantType::TokenExchange.as_str()),
        (param::SUBJECT_TOKEN, subject),
        (
            param::SUBJECT_TOKEN_TYPE,
            exchanged_token_type::ACCESS_TOKEN,
        ),
        (param::SCOPE, scope),
        (param::REQUESTED_TOKEN_TYPE, requested),
    ]
}

async fn organizations_of(f: &Fixture, access_token: &str) -> Value {
    let token: AccessToken = verify(access_token, f.keys().await.as_ref()).unwrap();
    token.claims[claim::ORGANIZATION].clone()
}

#[tokio::test]
async fn exchanged_tokens_keep_to_the_organizations_of_the_subject_tokens_login() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let login = member_login(&f, now, Some(&[ACME])).await;
    let (backend, _, subject) = exchanging(&f, login, now).await;
    assert_eq!(organizations_of(&f, &subject).await, json!([ACME]));

    for asked in [
        ORGANIZATION_SCOPES,
        "openid organization:globex",
        "openid organization:*",
    ] {
        let access = f
            .token(
                &backend,
                &exchange(&subject, asked, exchanged_token_type::ACCESS_TOKEN),
                now,
            )
            .await
            .unwrap();
        assert_eq!(
            organizations_of(&f, &access.access_token).await,
            json!([ACME]),
            "{asked}"
        );
    }

    let id = f
        .token(
            &backend,
            &exchange(
                &subject,
                ORGANIZATION_SCOPES,
                exchanged_token_type::ID_TOKEN,
            ),
            now,
        )
        .await
        .unwrap();
    let id: IdToken = verify(&id.access_token, f.keys().await.as_ref()).unwrap();
    assert_eq!(id.claims[claim::ORGANIZATION], json!([ACME]));

    let refreshable = f
        .token(
            &backend,
            &exchange(
                &subject,
                ORGANIZATION_SCOPES,
                exchanged_token_type::REFRESH_TOKEN,
            ),
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        organizations_of(&f, &refreshable.access_token).await,
        json!([ACME])
    );
    let refreshed = f
        .refresh(&backend, &refreshable.refresh_token.unwrap(), now)
        .await
        .unwrap();
    assert_eq!(
        organizations_of(&f, &refreshed.access_token).await,
        json!([ACME]),
        "the client session of the exchange keeps the selection"
    );
}

#[tokio::test]
async fn tokens_of_a_login_without_a_selection_exchange_to_every_organization() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let login = member_login(&f, now, None).await;
    let (backend, _, subject) = exchanging(&f, login, now).await;
    let access = f
        .token(
            &backend,
            &exchange(
                &subject,
                ORGANIZATION_SCOPES,
                exchanged_token_type::ACCESS_TOKEN,
            ),
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        organizations_of(&f, &access.access_token).await,
        json!([ACME, GLOBEX])
    );
}

use std::collections::BTreeSet;

use chrono::Utc;
use kc_model::authz::{ClaimMatch, Policy, PolicyRule};
use kc_model::resource_server::{
    Protects, Resource, ResourcePermission, ResourceScope, ResourceSelection, ResourceServer,
    ServerContext,
};
use kc_model::{
    Claim, ClaimType, Client, ClientProtocol, GrantType, HardcodedClaim, MapperContainer, Mapping,
    NamePattern, OidcSettings, PolicyId, ProtocolMapper, ResourceId, ResourcePermissionId,
    ResourceScopeId, Timestamp, TokenTarget, UserId,
};
use kc_oidc::grant::{DecisionAnswer, TokenAnswer, TokenEndpoint};
use kc_oidc::vocabulary::{param, uma_response_mode};
use kc_oidc::{AccessToken, GrantedPermission, OAuthResult, Params, Reason, verify};

use crate::grants::{
    Fixture, Login, VERIFIER, backend, code_for, code_params, login, reason, store_code,
};

const SERVER: &str = "orders-api";
const ORDERS: &str = "orders";
const REPORTS: &str = "reports";
const VIEW: &str = "view";
const DELETE: &str = "delete";
const LEDGER: &str = "ledger";
const DEPARTMENT: &str = "department";
const FINANCE: &str = "finance";

impl Fixture {
    /// What the token endpoint answers `client` for `params`.
    async fn answer(
        &self,
        client: &Client,
        params: &[(&str, &str)],
        now: Timestamp,
    ) -> OAuthResult<TokenAnswer> {
        let params = Params::parse(
            params
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )?;
        self.requesting(client, None, now, async |ctx| {
            TokenEndpoint::standard().answer(ctx, &params).await
        })
        .await
    }
}

/// `client` allowed the `uma-ticket` grant besides its others.
fn asking_permissions(client: &Client) -> Client {
    let settings = client.oidc().cloned().unwrap_or_default();
    Client {
        protocol: ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
            grant_types: settings
                .grant_types
                .iter()
                .copied()
                .chain([GrantType::UmaTicket])
                .collect(),
            ..settings
        })),
        ..client.clone()
    }
}

/// The resource server `orders-api`: `orders` (with `view` and `delete`) and `reports`
/// (no scopes). Who `users` names gets `orders` and `reports`; `delete` is nobody's.
struct Shop {
    orders: Resource,
}

async fn shop(f: &Fixture, users: &[UserId]) -> Shop {
    let client = f.client(SERVER, []).with_oidc(OidcSettings {
        authorization: Some(ResourceServer::default()),
        ..OidcSettings::default()
    });
    f.create(async |tx| {
        let client = tx.clients().create(client.clone()).await.unwrap();
        let server = ServerContext::new(f.realm.context(), client.id);
        let scope = async |name: &str| {
            tx.resource_scopes()
                .create(ResourceScope::new(
                    ResourceScopeId::generate(),
                    server,
                    name.parse().unwrap(),
                ))
                .await
                .unwrap()
        };
        let (view, delete) = (scope(VIEW).await, scope(DELETE).await);
        let orders = tx
            .resources()
            .create(
                Resource::new(ResourceId::generate(), server, ORDERS.parse().unwrap())
                    .with_scopes([view.id, delete.id]),
            )
            .await
            .unwrap();
        let reports = tx
            .resources()
            .create(Resource::new(
                ResourceId::generate(),
                server,
                REPORTS.parse().unwrap(),
            ))
            .await
            .unwrap();
        let policy = async |name: &str, users: BTreeSet<UserId>| {
            tx.policies()
                .create(
                    Policy::new(
                        PolicyId::generate(),
                        f.realm.context(),
                        name.parse().unwrap(),
                        PolicyRule::Users(users),
                    )
                    .with_owner(server.owner()),
                )
                .await
                .unwrap()
        };
        let allowed = policy("allowed", users.iter().copied().collect()).await;
        let nobody = policy("nobody", BTreeSet::new()).await;
        let permission = async |name: &str, protects, policy: &Policy| {
            tx.resource_permissions()
                .create(ResourcePermission::new(
                    ResourcePermissionId::generate(),
                    server,
                    name.parse().unwrap(),
                    protects,
                    [policy.id],
                ))
                .await
                .unwrap();
        };
        permission(
            "allowed resources",
            Protects::Resources(ResourceSelection::Only([orders.id, reports.id].into())),
            &allowed,
        )
        .await;
        permission(
            "deleting",
            Protects::Scopes {
                scopes: [delete.id].into(),
                resources: ResourceSelection::All,
            },
            &nobody,
        )
        .await;
        Shop { orders }
    })
    .await
}

/// Jane's access token from the `spa`, which may ask for permissions.
async fn jane(f: &Fixture, now: Timestamp) -> (Login, String) {
    jane_through(f, now, |spa| spa).await
}

/// Jane's access token from the `spa` after `change`, which may ask for permissions.
async fn jane_through(
    f: &Fixture,
    now: Timestamp,
    change: impl FnOnce(Client) -> Client,
) -> (Login, String) {
    let login = login(f, now, &[]).await;
    let spa = change(asking_permissions(&login.client));
    let spa = f
        .create(async |tx| tx.clients().update(spa).await.unwrap())
        .await;
    let login = Login {
        client: spa,
        ..login
    };
    let code = store_code(f, code_for(&login), now).await;
    let token = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .access_token;
    (login, token)
}

fn uma(
    subject: &str,
    permissions: &[&str],
    extra: &[(&'static str, &'static str)],
) -> Vec<(&'static str, String)> {
    [
        (param::GRANT_TYPE, GrantType::UmaTicket.as_str().to_owned()),
        (param::AUDIENCE, SERVER.to_owned()),
        (param::SUBJECT_TOKEN, subject.to_owned()),
    ]
    .into_iter()
    .filter(|(_, value)| !value.is_empty())
    .chain(
        permissions
            .iter()
            .map(|permission| (param::PERMISSION, (*permission).to_owned())),
    )
    .chain(
        extra
            .iter()
            .map(|(name, value)| (*name, (*value).to_owned())),
    )
    .collect()
}

fn refs<'a>(params: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
    params
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect()
}

fn permissions(answer: OAuthResult<TokenAnswer>) -> Vec<GrantedPermission> {
    match answer.unwrap() {
        TokenAnswer::Permissions(permissions) => permissions,
        other => panic!("permissions expected, got {other:?}"),
    }
}

#[tokio::test]
async fn requesting_party_tokens_name_the_granted_permissions() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let (login, subject) = jane(&f, now).await;
    let shop = shop(&f, &[login.user.id]).await;

    let answer = f
        .answer(&login.client, &refs(&uma(&subject, &[ORDERS], &[])), now)
        .await
        .unwrap();
    let TokenAnswer::Tokens(response) = answer else {
        panic!("tokens expected, got {answer:?}")
    };
    let token: AccessToken = verify(&response.access_token, f.keys().await.as_ref()).unwrap();
    assert!(token.aud.contains(SERVER));
    assert_eq!(token.sid, Some(login.session.id));
    assert_eq!(
        token.authorization.unwrap().permissions,
        [GrantedPermission {
            rsid: shop.orders.id,
            rsname: Some(ORDERS.parse().unwrap()),
            scopes: [VIEW.parse().unwrap()].into(),
        }]
    );
}

#[tokio::test]
async fn decisions_and_permissions_answer_without_a_token() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let (login, subject) = jane(&f, now).await;
    let shop = shop(&f, &[login.user.id]).await;
    let decision = [(param::RESPONSE_MODE, uma_response_mode::DECISION)];
    let listing = [(param::RESPONSE_MODE, uma_response_mode::PERMISSIONS)];

    assert_eq!(
        f.answer(
            &login.client,
            &refs(&uma(&subject, &["orders#view"], &decision)),
            now
        )
        .await
        .unwrap(),
        TokenAnswer::Decision(DecisionAnswer { result: true })
    );
    assert_eq!(
        reason(
            f.answer(
                &login.client,
                &refs(&uma(&subject, &["orders#delete"], &decision)),
                now
            )
            .await
        ),
        Reason::RequestDenied
    );
    let granted = permissions(
        f.answer(
            &login.client,
            &refs(&uma(&subject, &["#view,delete"], &listing)),
            now,
        )
        .await,
    );
    assert_eq!(
        granted,
        [GrantedPermission {
            rsid: shop.orders.id,
            rsname: Some(ORDERS.parse().unwrap()),
            scopes: [VIEW.parse().unwrap()].into(),
        }]
    );
    let unnamed = [
        (param::RESPONSE_MODE, uma_response_mode::PERMISSIONS),
        (param::RESPONSE_INCLUDE_RESOURCE_NAME, "false"),
    ];
    let everything = permissions(
        f.answer(&login.client, &refs(&uma(&subject, &[], &unnamed)), now)
            .await,
    );
    assert_eq!(everything.len(), 2, "orders and reports");
    assert!(
        everything
            .iter()
            .all(|permission| permission.rsname.is_none())
    );
}

#[tokio::test]
async fn requests_name_known_resources_and_scopes_of_a_resource_server() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let (login, subject) = jane(&f, now).await;
    shop(&f, &[login.user.id]).await;
    let refused = async |params: Vec<(&'static str, String)>| {
        reason(f.answer(&login.client, &refs(&params), now).await)
    };

    assert_eq!(
        refused(uma(&subject, &["ghost#view"], &[])).await,
        Reason::UnknownResources(vec!["ghost".to_owned()])
    );
    assert_eq!(
        refused(uma(&subject, &["orders#fly"], &[])).await,
        Reason::UnknownResourceScopes(vec!["fly".to_owned()])
    );
    assert_eq!(
        refused(uma(&subject, &["#"], &[])).await,
        Reason::MalformedPermission("#".to_owned())
    );
    let elsewhere: Vec<(&'static str, String)> = uma(&subject, &[ORDERS], &[])
        .into_iter()
        .map(|(name, value)| {
            if name == param::AUDIENCE {
                (name, login.client.client_id.to_string())
            } else {
                (name, value)
            }
        })
        .collect();
    assert_eq!(refused(elsewhere).await, Reason::NotResourceServer);
    assert_eq!(
        refused(uma("not-a-token", &[ORDERS], &[])).await,
        Reason::InvalidSubjectToken
    );
    let stranger = shop_for_nobody(&f, now).await;
    assert_eq!(
        reason(
            f.answer(&login.client, &refs(&uma(&stranger, &[ORDERS], &[])), now)
                .await
        ),
        Reason::RequestDenied
    );
}

/// The token of a second login, a user the shop grants nothing.
async fn shop_for_nobody(f: &Fixture, now: Timestamp) -> String {
    let other = f
        .create(async |tx| {
            tx.users()
                .create(kc_model::User::new(
                    UserId::generate(),
                    f.realm.context(),
                    "joe".parse().unwrap(),
                    now,
                ))
                .await
                .unwrap()
        })
        .await;
    let spa = f
        .create(async |tx| {
            tx.clients()
                .get_by_client_id(f.realm.context(), &"spa".parse().unwrap())
                .await
                .unwrap()
                .unwrap()
        })
        .await;
    let session = f
        .create(async |tx| {
            tx.user_sessions()
                .create(kc_model::UserSession::new(
                    kc_model::UserSessionId::generate(),
                    f.realm.context(),
                    other.id,
                    kc_model::SessionKind::Online,
                    now,
                    now + chrono::TimeDelta::minutes(30),
                ))
                .await
                .unwrap()
        })
        .await;
    f.create(async |tx| {
        tx.client_sessions()
            .put(kc_model::ClientSession::new(
                &session,
                spa.id,
                now,
                now + chrono::TimeDelta::minutes(30),
            ))
            .await
            .unwrap();
    })
    .await;
    let login = Login {
        client: spa,
        user: other,
        session,
    };
    let code = store_code(f, code_for(&login), now).await;
    f.token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .access_token
}

#[tokio::test]
async fn service_accounts_ask_for_themselves_and_clients_need_the_grant() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let (backend, account) = backend(&f, now).await;
    shop(&f, &[account.id]).await;
    let params = uma(
        "",
        &[REPORTS],
        &[(param::RESPONSE_MODE, uma_response_mode::DECISION)],
    );
    assert_eq!(
        reason(f.answer(&backend, &refs(&params), now).await),
        Reason::GrantTypeNotAllowed
    );
    let backend = f
        .create(async |tx| {
            tx.clients()
                .update(asking_permissions(&backend))
                .await
                .unwrap()
        })
        .await;
    assert_eq!(
        f.answer(&backend, &refs(&params), now).await.unwrap(),
        TokenAnswer::Decision(DecisionAnswer { result: true })
    );
}

#[test]
fn decisions_are_written_as_their_result() {
    assert_eq!(
        serde_json::to_value(TokenAnswer::Decision(DecisionAnswer { result: true })).unwrap(),
        serde_json::json!({"result": true})
    );
}

/// `client` saying in access tokens that everybody's department is finance.
fn in_finance(client: Client) -> Client {
    client.with_mapper(
        DEPARTMENT.parse().unwrap(),
        ProtocolMapper::new(
            Mapping::Hardcoded(HardcodedClaim {
                value: FINANCE.to_owned(),
                claim: Claim::new(DEPARTMENT.parse().unwrap(), ClaimType::String),
            }),
            [TokenTarget::AccessToken],
        ),
    )
}

/// Gives the resource server `client_id` the resource `ledger`, for the finance department.
async fn ledger(f: &Fixture, client_id: &str) {
    f.create(async |tx| {
        let client = tx
            .clients()
            .get_by_client_id(f.realm.context(), &client_id.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let server = ServerContext::new(f.realm.context(), client.id);
        let ledger = tx
            .resources()
            .create(Resource::new(
                ResourceId::generate(),
                server,
                LEDGER.parse().unwrap(),
            ))
            .await
            .unwrap();
        let finance = tx
            .policies()
            .create(
                Policy::new(
                    PolicyId::generate(),
                    f.realm.context(),
                    FINANCE.parse().unwrap(),
                    PolicyRule::Claim(ClaimMatch {
                        claim: DEPARTMENT.parse().unwrap(),
                        pattern: NamePattern::parse(FINANCE).unwrap(),
                    }),
                )
                .with_owner(server.owner()),
            )
            .await
            .unwrap();
        tx.resource_permissions()
            .create(ResourcePermission::new(
                ResourcePermissionId::generate(),
                server,
                LEDGER.parse().unwrap(),
                Protects::Resources(ResourceSelection::Only([ledger.id].into())),
                [finance.id],
            ))
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn claim_policies_ignore_what_another_clients_mappers_say() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let (login, subject) = jane_through(&f, now, in_finance).await;
    shop(&f, &[]).await;
    ledger(&f, SERVER).await;
    let token: AccessToken = verify(&subject, f.keys().await.as_ref()).unwrap();
    assert_eq!(token.claims[DEPARTMENT], FINANCE);

    let answer = f
        .answer(&login.client, &refs(&uma(&subject, &[LEDGER], &[])), now)
        .await;
    assert_eq!(reason(answer), Reason::RequestDenied);
}

#[tokio::test]
async fn claim_policies_read_what_the_resource_servers_mappers_say() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let (login, subject) = jane(&f, now).await;
    shop(&f, &[]).await;
    ledger(&f, SERVER).await;
    let params = uma(
        &subject,
        &[LEDGER],
        &[(param::RESPONSE_MODE, uma_response_mode::PERMISSIONS)],
    );
    let answer = f.answer(&login.client, &refs(&params), now).await;
    assert_eq!(reason(answer), Reason::RequestDenied);

    f.create(async |tx| {
        let server = tx
            .clients()
            .get_by_client_id(f.realm.context(), &SERVER.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.clients().update(in_finance(server)).await.unwrap();
    })
    .await;
    let granted = permissions(f.answer(&login.client, &refs(&params), now).await);
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0].rsname, Some(LEDGER.parse().unwrap()));
}

#[tokio::test]
async fn claim_policies_read_the_tokens_the_resource_server_was_issued() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let (login, subject) = jane_through(&f, now, |spa| {
        let settings = spa.oidc().cloned().unwrap_or_default();
        in_finance(spa.with_oidc(OidcSettings {
            authorization: Some(ResourceServer::default()),
            ..settings
        }))
    })
    .await;
    ledger(&f, login.client.client_id.as_str()).await;

    let granted = permissions(
        f.answer(
            &login.client,
            &[
                (param::GRANT_TYPE, GrantType::UmaTicket.as_str()),
                (param::SUBJECT_TOKEN, &subject),
                (param::PERMISSION, LEDGER),
                (param::RESPONSE_MODE, uma_response_mode::PERMISSIONS),
            ],
            now,
        )
        .await,
    );
    assert_eq!(granted[0].rsname, Some(LEDGER.parse().unwrap()));
}

#[tokio::test]
async fn requesting_party_tokens_keep_to_the_organizations_of_the_subject_tokens_login() {
    use kc_model::vocabulary::claim;

    use crate::organizations::{ACME, member_login};

    let f = Fixture::new().await;
    let now = Utc::now();
    let login = member_login(&f, now, Some(&[ACME])).await;
    let spa = asking_permissions(&login.client);
    let spa = f
        .create(async |tx| tx.clients().update(spa).await.unwrap())
        .await;
    let login = Login {
        client: spa,
        ..login
    };
    let code = store_code(&f, code_for(&login), now).await;
    let subject = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .access_token;
    shop(&f, &[login.user.id]).await;

    let scopes = [(param::SCOPE, "openid organization")];
    let answer = f
        .answer(
            &login.client,
            &refs(&uma(&subject, &[ORDERS], &scopes)),
            now,
        )
        .await
        .unwrap();
    let TokenAnswer::Tokens(response) = answer else {
        panic!("tokens expected, got {answer:?}")
    };
    let token: AccessToken = verify(&response.access_token, f.keys().await.as_ref()).unwrap();
    assert_eq!(token.claims[claim::ORGANIZATION], serde_json::json!([ACME]));
}

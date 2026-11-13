//! Listing and unlinking the identity providers an account is linked to.

use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{Method, StatusCode};
use kc_model::vocabulary::required_action;
use kc_model::{
    Alias, CredentialKind, EventKind, FederatedIdentity, IdentityProvider, IdentityProviderId,
    IdentityProviderLink, LoginVisibility, MembershipType, OidcProviderConfig, Organization,
    OrganizationId, ProviderClientAuthentication, RequestedAction, Secret, UserId, Username,
};
use serde_json::Value;

use super::{JANE, Response, SPA, Server, server};

const LINKED_ACCOUNTS: &str = "/t/acme/realms/main/account/v1/linked-accounts";
const SEPARATOR: &str = "/";
const CORP: &str = "corp";
const PARTNERS: &str = "partners";
const HIDDEN: &str = "hidden";
const DISABLED: &str = "disabled";
const ORGANIZATION_PROVIDER: &str = "acme-sso";
const UPSTREAM: &str = "https://idp.example";
const UPSTREAM_CLIENT: &str = "account";
const UPSTREAM_SECRET: &str = "upstream-secret-of-at-least-32-chars";
const SUBJECT: &str = "subject-1";
const CORP_USERNAME: &str = "jane.doe";
const ORGANIZATION: &str = "Acme";
const ORGANIZATION_ALIAS: &str = "acme";
const LAST_SIGN_IN_METHOD: &str = "federatedIdentityRemovingLastProviderMessage";
const BOUND_TO_ORGANIZATION: &str = "federatedIdentityBoundOrganization";

fn linked_account(alias: &str) -> String {
    [LINKED_ACCOUNTS, SEPARATOR, alias].concat()
}

fn providers(response: &Response) -> Vec<String> {
    response
        .json()
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|account| account["provider"].as_str().map(str::to_owned))
        .collect()
}

fn listed(response: &Response, alias: &str) -> Value {
    response
        .json()
        .as_array()
        .into_iter()
        .flatten()
        .find(|account| account["provider"] == alias)
        .cloned()
        .unwrap_or(Value::Null)
}

impl Server {
    pub(super) async fn jane(&self) -> UserId {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let jane = tx
            .users()
            .get_by_username(self.realm.context(), &Username::parse(JANE).unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.rollback().await.unwrap();
        jane.id
    }

    pub(super) async fn provider(
        &self,
        alias: &str,
        visibility: LoginVisibility,
        enabled: bool,
    ) -> IdentityProvider {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let provider = tx
            .identity_providers()
            .create(IdentityProvider {
                visibility,
                enabled,
                ..IdentityProvider::new(
                    IdentityProviderId::generate(),
                    self.realm.context(),
                    Alias::parse(alias).unwrap(),
                    OidcProviderConfig::new(
                        UPSTREAM,
                        UPSTREAM_CLIENT.parse().unwrap(),
                        ProviderClientAuthentication::ClientSecretPost {
                            secret: Secret::new(UPSTREAM_SECRET),
                        },
                    )
                    .into(),
                )
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        provider
    }

    pub(super) async fn link(&self, alias: &str, username: Option<&str>) {
        let jane = self.jane().await;
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let identity = FederatedIdentity::new(
            self.realm.context(),
            jane,
            Alias::parse(alias).unwrap(),
            [SUBJECT, alias].concat(),
        );
        let identity = match username {
            Some(username) => identity.with_username(username),
            None => identity,
        };
        tx.federated_identities().create(identity).await.unwrap();
        tx.commit().await.unwrap();
    }

    /// Removes Jane's password, after her login.
    async fn forget_password(&self) {
        let jane = self.jane().await;
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let ctx = self.realm.context();
        let credentials = tx.credentials().list_for_user(ctx, jane).await.unwrap();
        for credential in credentials
            .iter()
            .filter(|credential| credential.kind() == CredentialKind::Password)
        {
            tx.credentials().delete(ctx, credential.id).await.unwrap();
        }
        tx.commit().await.unwrap();
    }

    /// An organization signing its members in through `provider`, Jane a managed member.
    async fn organization(&self, provider: IdentityProviderId) {
        let jane = self.jane().await;
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let ctx = self.realm.context();
        let organization = tx
            .organizations()
            .create(
                Organization::new(
                    OrganizationId::generate(),
                    ctx,
                    ORGANIZATION,
                    Alias::parse(ORGANIZATION_ALIAS).unwrap(),
                )
                .with_identity_provider(provider, IdentityProviderLink::default()),
            )
            .await
            .unwrap();
        tx.organizations()
            .add_member(ctx, organization.id, jane, MembershipType::Managed)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn users_see_the_providers_they_are_linked_to_and_may_link_to() {
    let server = server().await;
    let token = server.token(SPA).await;
    server.provider(CORP, LoginVisibility::Shown, true).await;
    server
        .provider(PARTNERS, LoginVisibility::LinkOnly, true)
        .await;
    server.provider(HIDDEN, LoginVisibility::Hidden, true).await;
    server
        .provider(DISABLED, LoginVisibility::Shown, false)
        .await;
    let bound = server
        .provider(ORGANIZATION_PROVIDER, LoginVisibility::Shown, true)
        .await;
    let tx = server.store.begin(server.tenant.context()).await.unwrap();
    tx.organizations()
        .create(
            Organization::new(
                OrganizationId::generate(),
                server.realm.context(),
                ORGANIZATION,
                Alias::parse(ORGANIZATION_ALIAS).unwrap(),
            )
            .with_identity_provider(bound.id, IdentityProviderLink::default()),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    server.link(CORP, Some(CORP_USERNAME)).await;

    let accounts = server
        .call(Method::GET, LINKED_ACCOUNTS, &token, None)
        .await;

    assert_eq!(accounts.status, StatusCode::OK, "{}", accounts.body);
    assert_eq!(providers(&accounts), [CORP, PARTNERS]);
    let corp = listed(&accounts, CORP);
    assert_eq!(corp["linked"], true);
    assert_eq!(corp["username"], CORP_USERNAME);
    assert!(corp["linkAction"].is_null());
    let link = RequestedAction::new(Alias::parse(required_action::IDP_LINK).unwrap())
        .with_parameter(PARTNERS);
    assert_eq!(listed(&accounts, PARTNERS)["linkAction"], link.to_string());
}

#[tokio::test]
async fn users_unlink_unless_it_leaves_them_without_a_way_to_sign_in() {
    let server = server().await;
    let token = server.token(SPA).await;
    server.provider(CORP, LoginVisibility::Shown, true).await;
    server.provider(HIDDEN, LoginVisibility::Hidden, true).await;
    server.link(CORP, Some(CORP_USERNAME)).await;
    server.link(HIDDEN, None).await;
    server.forget_password().await;

    let unknown = server
        .call(Method::DELETE, &linked_account(PARTNERS), &token, None)
        .await;
    let unlinked = server
        .call(Method::DELETE, &linked_account(CORP), &token, None)
        .await;
    let last = server
        .call(Method::DELETE, &linked_account(HIDDEN), &token, None)
        .await;

    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.body);
    assert_eq!(unlinked.status, StatusCode::NO_CONTENT, "{}", unlinked.body);
    assert_eq!(last.status, StatusCode::CONFLICT, "{}", last.body);
    assert_eq!(last.codes(), [LAST_SIGN_IN_METHOD]);
    let accounts = server
        .call(Method::GET, LINKED_ACCOUNTS, &token, None)
        .await;
    assert_eq!(providers(&accounts), [HIDDEN, CORP]);
    assert_eq!(
        server
            .login_events(EventKind::RemoveFederatedIdentity)
            .await,
        1
    );
}

#[tokio::test]
async fn unlinking_asks_for_a_step_up_the_session_lacks() {
    let server = server().await;
    server.require_gold().await;
    let token = server.token(SPA).await;
    server.provider(CORP, LoginVisibility::Shown, true).await;
    server.link(CORP, Some(CORP_USERNAME)).await;

    let refused = server
        .call(Method::DELETE, &linked_account(CORP), &token, None)
        .await;

    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(
        refused.headers[WWW_AUTHENTICATE],
        r#"Bearer error="insufficient_user_authentication", max_age="300", acr_values="gold""#
    );
    let accounts = server
        .call(Method::GET, LINKED_ACCOUNTS, &token, None)
        .await;
    assert_eq!(listed(&accounts, CORP)["linked"], true);
}

#[tokio::test]
async fn managed_members_keep_their_organizations_provider_and_link_nothing_else() {
    let server = server().await;
    let token = server.token(SPA).await;
    let home = server
        .provider(ORGANIZATION_PROVIDER, LoginVisibility::Shown, true)
        .await;
    server
        .provider(PARTNERS, LoginVisibility::LinkOnly, true)
        .await;
    server.organization(home.id).await;
    server.link(ORGANIZATION_PROVIDER, None).await;

    let accounts = server
        .call(Method::GET, LINKED_ACCOUNTS, &token, None)
        .await;
    let refused = server
        .call(
            Method::DELETE,
            &linked_account(ORGANIZATION_PROVIDER),
            &token,
            None,
        )
        .await;

    assert_eq!(providers(&accounts), [ORGANIZATION_PROVIDER]);
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.codes(), [BOUND_TO_ORGANIZATION]);
}

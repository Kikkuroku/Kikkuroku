//! The organizations the user is a member of.

use axum::http::{Method, StatusCode};
use kc_model::{
    Alias, DomainName, IdentityProviderId, IdentityProviderLink, LoginVisibility, MembershipType,
    Organization, OrganizationAdmin, OrganizationDomain, OrganizationId, OrganizationMember, Realm,
    Username,
};
use serde_json::json;

use super::{JANE, JANE_EMAIL, SPA, Server, server};

const ORGANIZATIONS: &str = "/t/acme/realms/main/account/v1/organizations";
const ACME: &str = "acme";
const ACME_NAME: &str = "Acme";
const ACME_DOMAIN: &str = "acme.example";
const BETA: &str = "beta";
const BETA_NAME: &str = "Beta";
const ACME_SSO: &str = "acme-sso";
const ACME_EMAIL: &str = "jane@acme.example";
const OUTSIDE_DOMAINS: &str = "error-organization-email-domain";

impl Server {
    async fn organizations_enabled(&self, enabled: bool) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        tx.realms()
            .update(Realm {
                organizations_enabled: enabled,
                ..realm
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// Jane in a new organization, her membership shaped by `member`; the domains are bound to
    /// `provider`, which the organization links.
    async fn member_of(
        &self,
        alias: &str,
        name: &str,
        domains: &[&str],
        provider: Option<IdentityProviderId>,
        member: impl Fn(OrganizationMember) -> OrganizationMember,
    ) -> OrganizationId {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let ctx = self.realm.context();
        let jane = tx
            .users()
            .get_by_username(ctx, &Username::parse(JANE).unwrap())
            .await
            .unwrap()
            .unwrap();
        let organization = Organization::new(
            OrganizationId::generate(),
            ctx,
            name,
            Alias::parse(alias).unwrap(),
        );
        let organization = provider
            .into_iter()
            .fold(organization, |organization, provider| {
                organization.with_identity_provider(provider, IdentityProviderLink::default())
            });
        let organization = domains.iter().fold(organization, |organization, domain| {
            organization.with_domain(
                DomainName::parse(domain).unwrap(),
                OrganizationDomain {
                    identity_provider: provider,
                    ..OrganizationDomain::default()
                },
            )
        });
        let created = tx.organizations().create(organization).await.unwrap();
        let joined = member(OrganizationMember::new(
            created.id,
            jane.id,
            MembershipType::Unmanaged,
        ));
        tx.organizations()
            .add_member(ctx, created.id, jane.id, joined.membership_type)
            .await
            .unwrap();
        tx.organizations().update_member(ctx, joined).await.unwrap();
        tx.commit().await.unwrap();
        created.id
    }
}

#[tokio::test]
async fn users_see_the_organizations_they_belong_to() {
    let server = server().await;
    let token = server.token(SPA).await;
    server.organizations_enabled(true).await;
    let beta = server
        .member_of(BETA, BETA_NAME, &[], None, |member| member)
        .await;
    let acme = server
        .member_of(ACME, ACME_NAME, &[ACME_DOMAIN], None, |member| {
            OrganizationMember {
                membership_type: MembershipType::Managed,
                admin: Some(OrganizationAdmin::View),
                ..member
            }
        })
        .await;

    let listed = server.call(Method::GET, ORGANIZATIONS, &token, None).await;

    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(
        listed.json(),
        json!([
            {"id": acme, "name": ACME_NAME, "alias": ACME, "enabled": true,
             "domains": [ACME_DOMAIN], "membershipType": "managed", "admin": "view"},
            {"id": beta, "name": BETA_NAME, "alias": BETA, "enabled": true,
             "domains": [], "membershipType": "unmanaged"},
        ])
    );

    server.organizations_enabled(false).await;
    let disabled = server.call(Method::GET, ORGANIZATIONS, &token, None).await;
    assert_eq!(disabled.json(), json!([]));
}

#[tokio::test]
async fn managed_members_keep_addresses_in_the_domains_bound_to_their_provider() {
    let server = server().await;
    let token = server.token(SPA).await;
    server.organizations_enabled(true).await;
    let provider = server
        .provider(ACME_SSO, LoginVisibility::Shown, true)
        .await;
    server
        .member_of(
            ACME,
            ACME_NAME,
            &[ACME_DOMAIN],
            Some(provider.id),
            |member| member.with_membership_type(MembershipType::Managed),
        )
        .await;
    server.link(ACME_SSO, None).await;
    let account = server.account(Method::GET, &token, None).await.json();
    let with_email = |email: &str| {
        let mut attributes = account["attributes"].clone();
        attributes["email"] = json!([email]);
        json!({ "attributes": attributes })
    };

    let outside = server
        .account(Method::PUT, &token, Some(with_email(JANE_EMAIL)))
        .await;
    let inside = server
        .account(Method::PUT, &token, Some(with_email(ACME_EMAIL)))
        .await;

    assert_eq!(outside.status, StatusCode::BAD_REQUEST, "{}", outside.body);
    assert_eq!(outside.fields(), ["attributes.email"]);
    assert_eq!(outside.codes(), [OUTSIDE_DOMAINS]);
    assert_eq!(inside.status, StatusCode::OK, "{}", inside.body);
}

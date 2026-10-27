//! The organizations the user is a member of.

use axum::http::{Method, StatusCode};
use kc_model::{
    Alias, DomainName, MembershipType, Organization, OrganizationAdmin, OrganizationDomain,
    OrganizationId, OrganizationMember, Realm, Username,
};
use serde_json::json;

use super::{JANE, SPA, Server, server};

const ORGANIZATIONS: &str = "/t/acme/realms/main/account/v1/organizations";
const ACME: &str = "acme";
const ACME_NAME: &str = "Acme";
const ACME_DOMAIN: &str = "acme.example";
const BETA: &str = "beta";
const BETA_NAME: &str = "Beta";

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

    /// Jane in a new organization, her membership shaped by `member`.
    async fn member_of(
        &self,
        alias: &str,
        name: &str,
        domains: &[&str],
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
        let organization = domains.iter().fold(
            Organization::new(
                OrganizationId::generate(),
                ctx,
                name,
                Alias::parse(alias).unwrap(),
            ),
            |organization, domain| {
                organization.with_domain(
                    DomainName::parse(domain).unwrap(),
                    OrganizationDomain::default(),
                )
            },
        );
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
        .member_of(BETA, BETA_NAME, &[], |member| member)
        .await;
    let acme = server
        .member_of(ACME, ACME_NAME, &[ACME_DOMAIN], |member| {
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

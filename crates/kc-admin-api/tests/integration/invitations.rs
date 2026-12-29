use std::sync::Arc;

use crate::common::{Harness, REALM, TENANT, admin_path};
use async_trait::async_trait;
use axum::http::StatusCode;
use axum::http::header::RETRY_AFTER;
use kc_admin_api::AdminError;
use kc_admin_api::invitation::{InvitationDelivery, InvitationNotice};
use kc_core::InvitationLimits;
use kc_model::{
    OrganizationInvitation, OrganizationInvitationId, Realm, TimeDelta, Timestamp, UserId,
};
use kc_storage::TenantTransaction;
use serde_json::{Value, json};
use tokio::sync::Mutex;

const CALLBACK: &str = "https://app.example.com/callback";

/// Records what it is asked to queue.
#[derive(Debug, Default)]
struct Recorded {
    notices: Mutex<Vec<InvitationNotice>>,
}

#[derive(Debug, Clone, Default)]
struct RecordingDelivery(Arc<Recorded>);

#[async_trait]
impl InvitationDelivery for RecordingDelivery {
    fn reaches(&self, _: &Realm) -> bool {
        true
    }

    async fn queue(
        &self,
        _: &dyn TenantTransaction,
        notice: InvitationNotice,
    ) -> Result<(), AdminError> {
        self.0.notices.lock().await.push(notice);
        Ok(())
    }

    fn flush(&self) {}
}

impl RecordingDelivery {
    async fn delivered(&self) -> Vec<InvitationNotice> {
        self.0.notices.lock().await.clone()
    }
}

/// A realm with organizations enabled, the organization acme and the client `app`.
struct Invitations {
    harness: Harness,
    admin: String,
    acme: String,
    delivery: RecordingDelivery,
}

impl Invitations {
    async fn new() -> Self {
        Self::limited(InvitationLimits::default()).await
    }

    /// Like [`Self::new`], with organizations held to `limits`.
    async fn limited(limits: InvitationLimits) -> Self {
        let delivery = RecordingDelivery::default();
        let harness = Harness::configured({
            let delivery = delivery.clone();
            move |state| {
                state
                    .with_invitations(Arc::new(delivery))
                    .with_invitation_limits(limits)
            }
        })
        .await;
        let admin = harness.admin().await;
        let enabled = harness
            .put(
                &admin_path(""),
                &admin,
                json!({"name": REALM, "organizationsEnabled": true}),
            )
            .await;
        assert_eq!(enabled.status, StatusCode::OK);
        let client = harness
            .post(
                &admin_path("/clients"),
                &admin,
                json!({"clientId": "app", "oidc": {"redirectUris": [CALLBACK]}}),
            )
            .await;
        assert_eq!(client.status, StatusCode::CREATED);
        let acme = harness
            .post(
                &admin_path("/organizations"),
                &admin,
                json!({"name": "Acme", "alias": "acme"}),
            )
            .await;
        Self {
            acme: acme.body["id"].as_str().unwrap().to_owned(),
            harness,
            admin,
            delivery,
        }
    }

    fn path(&self, suffix: &str) -> String {
        admin_path(&format!("/organizations/{}/invitations{suffix}", self.acme))
    }

    /// A token of the new member `name`, an admin of acme with `access`.
    async fn organization_admin(&self, name: &str, access: &str) -> String {
        let user = json!({"username": name, "email": format!("{name}@example.com")});
        let created = self
            .harness
            .post(&admin_path("/users"), &self.admin, user)
            .await;
        let id = created.body["id"].as_str().unwrap();
        let member = admin_path(&format!("/organizations/{}/members/{id}", self.acme));
        self.harness.put(&member, &self.admin, Value::Null).await;
        let appointed = self
            .harness
            .put(
                &format!("{member}/administration"),
                &self.admin,
                json!({"access": access}),
            )
            .await;
        assert_eq!(appointed.status, StatusCode::OK);
        let id: UserId = id.parse().unwrap();
        self.harness.user_token(TENANT, REALM, id, true).await
    }

    async fn invite(&self, token: &str, body: Value) -> crate::common::Response {
        self.harness.post(&self.path(""), token, body).await
    }

    async fn resend(&self, id: &str) -> crate::common::Response {
        self.harness
            .post(
                &self.path(&format!("/{id}/resends")),
                &self.admin,
                Value::Null,
            )
            .await
    }

    /// Makes the invitation `id` one that was sent `ago` ago.
    async fn sent(&self, id: &str, ago: TimeDelta) {
        let tenant = self.harness.find_tenant(TENANT).await;
        let realm = self.harness.realm(TENANT, REALM).await;
        let id: OrganizationInvitationId = id.parse().unwrap();
        let tx = self.harness.store.begin(tenant.context()).await.unwrap();
        let invitations = tx.organization_invitations();
        let invitation = invitations.get(realm.context(), id).await.unwrap().unwrap();
        let expires_at = invitation.expires_at;
        invitations
            .update(invitation.renewed(Timestamp::now() - ago, expires_at))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

fn bob() -> Value {
    json!({"email": "Bob@Example.com", "firstName": "Bob", "clientId": "app"})
}

#[tokio::test]
async fn invitations_are_made_listed_resent_and_revoked() {
    let i = Invitations::new().await;
    let made = i.invite(&i.admin, bob()).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    assert_eq!(made.body["email"], "bob@example.com");
    assert_eq!(made.body["clientId"], "app");
    assert_eq!(made.body["redirectUri"], CALLBACK);
    assert_eq!(made.body["status"], "pending");
    let id = made.body["id"].as_str().unwrap().to_owned();

    let delivered = i.delivery.delivered().await;
    assert_eq!(delivered.len(), 1);
    let notice = &delivered[0];
    assert_eq!(notice.invitation.id.to_string(), id);
    assert_eq!(notice.invitation.first_name.as_deref(), Some("Bob"));
    assert_eq!(notice.organization.alias, "acme");
    assert_eq!(notice.client, "app");
    assert_eq!(notice.tenant, TENANT);
    assert!(notice.issuer.ends_with(&format!("/realms/{REALM}")));
    let lifespan = notice.invitation.expires_at - notice.invitation.created_at;
    assert_eq!(lifespan, TimeDelta::hours(12));

    let listed = i.harness.get(&i.path(""), &i.admin).await;
    assert_eq!(listed.body["items"][0]["id"], id.as_str());
    let read = i.harness.get(&i.path(&format!("/{id}")), &i.admin).await;
    assert_eq!(read.body, made.body);
    let again = i.invite(&i.admin, bob()).await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    i.sent(&id, TimeDelta::minutes(1)).await;
    let resent = i.resend(&id).await;
    assert_eq!(resent.status, StatusCode::OK, "{}", resent.body);
    assert_eq!(resent.body["id"], id.as_str());
    assert_eq!(i.delivery.delivered().await.len(), 2);

    let revoked = i.harness.delete(&i.path(&format!("/{id}")), &i.admin).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    let gone = i.harness.get(&i.path(&format!("/{id}")), &i.admin).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_invitation_is_resent_once_per_cooldown() {
    let i = Invitations::new().await;
    let made = i.invite(&i.admin, bob()).await;
    let id = made.body["id"].as_str().unwrap().to_owned();

    let at_once = i.resend(&id).await;
    assert_eq!(at_once.status, StatusCode::CONFLICT, "{}", at_once.body);
    assert_eq!(i.delivery.delivered().await.len(), 1, "nothing goes out");

    i.sent(&id, TimeDelta::minutes(1)).await;
    let later = i.resend(&id).await;
    assert_eq!(later.status, StatusCode::OK, "{}", later.body);
    assert_eq!(i.delivery.delivered().await.len(), 2);
    assert_eq!(
        i.resend(&id).await.status,
        StatusCode::CONFLICT,
        "a resend starts the cooldown anew"
    );
}

#[tokio::test]
async fn an_address_gets_at_most_the_limit_of_invitation_mails_per_period() {
    let i = Invitations::new().await;
    let made = i.invite(&i.admin, bob()).await;
    let id = made.body["id"].as_str().unwrap().to_owned();
    for sent in 2..=MAILS_PER_PERIOD {
        i.sent(&id, TimeDelta::minutes(1)).await;
        let resent = i.resend(&id).await;
        assert_eq!(resent.status, StatusCode::OK, "{sent}: {}", resent.body);
    }
    assert_eq!(i.delivery.delivered().await.len(), MAILS_PER_PERIOD);

    i.sent(&id, TimeDelta::minutes(1)).await;
    let refused = i.resend(&id).await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        refused.body
    );
    let wait: i64 = refused.headers[RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (1..=TimeDelta::hours(1).whole_seconds()).contains(&wait),
        "{wait}"
    );

    let revoked = i.harness.delete(&i.path(&format!("/{id}")), &i.admin).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    let again = i.invite(&i.admin, bob()).await;
    assert_eq!(
        again.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        again.body
    );
    assert_eq!(i.delivery.delivered().await.len(), MAILS_PER_PERIOD);

    let other = json!({"email": "carol@example.com", "clientId": "app"});
    let invited = i.invite(&i.admin, other).await;
    assert_eq!(invited.status, StatusCode::CREATED, "{}", invited.body);
}

/// The default limit of mails to one address per hour.
const MAILS_PER_PERIOD: usize = 5;

fn invitee(name: &str) -> Value {
    json!({"email": format!("{name}@example.com"), "clientId": "app"})
}

/// A refusal by a limit, asking to come back within the limits' period.
fn limited(refused: &crate::common::Response) -> bool {
    let wait = refused
        .headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok());
    refused.status == StatusCode::TOO_MANY_REQUESTS
        && wait.is_some_and(|wait| (1..=TimeDelta::hours(1).whole_seconds()).contains(&wait))
}

#[tokio::test]
async fn an_organization_holds_at_most_the_limit_of_pending_invitations() {
    let i = Invitations::limited(InvitationLimits {
        pending: 2,
        ..InvitationLimits::default()
    })
    .await;
    let first = i.invite(&i.admin, invitee("ann")).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    let second = i.invite(&i.admin, invitee("ben")).await;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);

    let third = i.invite(&i.admin, invitee("cat")).await;
    assert!(limited(&third), "{} {}", third.status, third.body);
    assert_eq!(i.delivery.delivered().await.len(), 2);

    let id = first.body["id"].as_str().unwrap();
    let revoked = i.harness.delete(&i.path(&format!("/{id}")), &i.admin).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    let third = i.invite(&i.admin, invitee("cat")).await;
    assert_eq!(third.status, StatusCode::CREATED, "{}", third.body);
}

#[tokio::test]
async fn an_organization_invites_at_most_the_limit_of_new_addresses_per_period() {
    let i = Invitations::limited(InvitationLimits {
        addresses: 2,
        ..InvitationLimits::default()
    })
    .await;
    let first = i.invite(&i.admin, invitee("ann")).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    let second = i.invite(&i.admin, invitee("ben")).await;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);
    let id = first.body["id"].as_str().unwrap();
    let revoked = i.harness.delete(&i.path(&format!("/{id}")), &i.admin).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);

    let third = i.invite(&i.admin, invitee("cat")).await;
    assert!(limited(&third), "{} {}", third.status, third.body);
    assert_eq!(i.delivery.delivered().await.len(), 2);

    let id = second.body["id"].as_str().unwrap().to_owned();
    i.sent(&id, TimeDelta::minutes(1)).await;
    let resent = i.resend(&id).await;
    assert_eq!(
        resent.status,
        StatusCode::OK,
        "a resend is no new address: {}",
        resent.body
    );
}

#[tokio::test]
async fn invitations_need_a_client_and_one_of_its_redirect_uris() {
    let i = Invitations::new().await;
    let unknown = i
        .invite(
            &i.admin,
            json!({"email": "bob@example.com", "clientId": "nope"}),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.fields(), ["clientId"]);
    let elsewhere = i
        .invite(
            &i.admin,
            json!({
                "email": "bob@example.com",
                "clientId": "app",
                "redirectUri": "https://evil.example.com/",
            }),
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);
    assert_eq!(elsewhere.fields(), ["redirectUri"]);

    let two = i
        .harness
        .post(
            &admin_path("/clients"),
            &i.admin,
            json!({
                "clientId": "portal",
                "oidc": {"redirectUris": ["https://portal.example.com/a", "https://portal.example.com/b"]},
            }),
        )
        .await;
    assert_eq!(two.status, StatusCode::CREATED);
    let ambiguous = i
        .invite(
            &i.admin,
            json!({"email": "bob@example.com", "clientId": "portal"}),
        )
        .await;
    assert_eq!(ambiguous.fields(), ["redirectUri"]);
    let chosen = i
        .invite(
            &i.admin,
            json!({
                "email": "bob@example.com",
                "clientId": "portal",
                "redirectUri": "https://portal.example.com/b",
            }),
        )
        .await;
    assert_eq!(chosen.status, StatusCode::CREATED);
    assert_eq!(chosen.body["redirectUri"], "https://portal.example.com/b");
}

#[tokio::test]
async fn members_disabled_organizations_and_undeliverable_realms_are_refused() {
    let i = Invitations::new().await;
    let alice = i
        .harness
        .post(
            &admin_path("/users"),
            &i.admin,
            json!({"username": "alice", "email": "alice@example.com"}),
        )
        .await;
    let alice = alice.body["id"].as_str().unwrap();
    let joined = i
        .harness
        .put(
            &admin_path(&format!("/organizations/{}/members/{alice}", i.acme)),
            &i.admin,
            Value::Null,
        )
        .await;
    assert_eq!(joined.status, StatusCode::NO_CONTENT);
    let member = i
        .invite(
            &i.admin,
            json!({"email": "alice@example.com", "clientId": "app"}),
        )
        .await;
    assert_eq!(member.status, StatusCode::CONFLICT);

    let disabled = i
        .harness
        .put(
            &admin_path(&format!("/organizations/{}", i.acme)),
            &i.admin,
            json!({"name": "Acme", "alias": "acme", "enabled": false}),
        )
        .await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(i.invite(&i.admin, bob()).await.status, StatusCode::CONFLICT);
    assert!(i.delivery.delivered().await.is_empty());

    let undelivered = Harness::new().await;
    let admin = undelivered.admin().await;
    undelivered
        .put(
            &admin_path(""),
            &admin,
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    let acme = undelivered
        .post(
            &admin_path("/organizations"),
            &admin,
            json!({"name": "Acme", "alias": "acme"}),
        )
        .await;
    let refused = undelivered
        .post(
            &admin_path(&format!(
                "/organizations/{}/invitations",
                acme.body["id"].as_str().unwrap()
            )),
            &admin,
            bob(),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn expired_invitations_are_listed_apart_and_replaced() {
    let i = Invitations::new().await;
    let made = i.invite(&i.admin, bob()).await;
    let id = made.body["id"].as_str().unwrap().parse().unwrap();
    let tenant = i.harness.find_tenant(TENANT).await;
    let realm = i.harness.realm(TENANT, REALM).await;
    let tx = i.harness.store.begin(tenant.context()).await.unwrap();
    let invitations = tx.organization_invitations();
    let stored = invitations.get(realm.context(), id).await.unwrap().unwrap();
    let past = Timestamp::now() - TimeDelta::days(2);
    invitations
        .update(OrganizationInvitation {
            created_at: past,
            expires_at: past + TimeDelta::hours(1),
            ..stored
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let ids = |page: &Value| -> Vec<String> {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let expired = i.harness.get(&i.path("?status=expired"), &i.admin).await;
    assert_eq!(ids(&expired.body), [id.to_string()]);
    let pending = i.harness.get(&i.path("?status=pending"), &i.admin).await;
    assert_eq!(ids(&pending.body), Vec::<String>::new());

    let replaced = i.invite(&i.admin, bob()).await;
    assert_eq!(replaced.status, StatusCode::CREATED);
    assert_ne!(replaced.body["id"], id.to_string());
    let all = i.harness.get(&i.path(""), &i.admin).await;
    assert_eq!(ids(&all.body), [replaced.body["id"].as_str().unwrap()]);
}

#[tokio::test]
async fn organization_admins_invite_and_viewers_only_look() {
    let i = Invitations::new().await;
    let manager = i.organization_admin("carol", "manage").await;
    let viewer = i.organization_admin("dave", "view").await;
    assert_eq!(i.invite(&manager, bob()).await.status, StatusCode::CREATED);
    assert_eq!(
        i.harness.get(&i.path(""), &viewer).await.status,
        StatusCode::OK
    );
    let refused = i
        .invite(
            &viewer,
            json!({"email": "erin@example.com", "clientId": "app"}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

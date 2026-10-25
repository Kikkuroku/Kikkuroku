use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use kc_admin_api::AdminError;
use kc_admin_api::invitation::{InvitationDelivery, InvitationNotice};
use kc_email::Notice;
use kc_login::action::InvitationToken;
use kc_model::vocabulary::attribute;
use kc_model::{Email, Locale, Realm};
use kc_oidc::Issuer;
use kc_storage::TenantTransaction;
use url::Url;

use crate::error::ApiError;
use crate::routes::mail::{self, Letter, Rendered};
use crate::state::AppState;

/// Mails invitations through each realm's mail settings, with a link that lets the invitee
/// join; in the invitee's language when they already have an account.
#[derive(Clone)]
pub(crate) struct MailedInvitations {
    state: AppState,
}

impl MailedInvitations {
    pub(crate) fn new(state: AppState) -> Self {
        Self { state }
    }

    async fn emails(
        &self,
        tx: &dyn TenantTransaction,
        notice: &InvitationNotice,
    ) -> Result<Vec<Rendered>, ApiError> {
        let realm = &notice.realm;
        let keys = self.state.oidc().keys.key_ring(tx, realm.context()).await?;
        let now = Utc::now();
        let issuer = Issuer {
            url: &notice.issuer,
            keys: &keys,
            now,
        };
        let invitation = &notice.invitation;
        let letter = InvitationLetter {
            to: invitation.email.clone(),
            locale: invitee_locale(tx, realm, &invitation.email).await?,
            organization: notice.organization.name.clone(),
            link: InvitationToken::new(&issuer, invitation, notice.client.clone()).url(&issuer)?,
            lifespan: (invitation.expires_at - now).to_std().unwrap_or_default(),
        };
        mail::compose(
            &self.state,
            tx,
            realm,
            &[letter],
            &mail::realm_locale(realm),
        )
        .await
    }
}

impl fmt::Debug for MailedInvitations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailedInvitations").finish_non_exhaustive()
    }
}

#[async_trait]
impl InvitationDelivery for MailedInvitations {
    fn reaches(&self, realm: &Realm) -> bool {
        realm.email.is_some()
    }

    async fn queue(
        &self,
        tx: &dyn TenantTransaction,
        notice: InvitationNotice,
    ) -> Result<(), AdminError> {
        let emails = self.emails(tx, &notice).await.map_err(|err| {
            tracing::error!(error = ?err, "an invitation could not be mailed");
            AdminError::internal()
        })?;
        Ok(mail::queue(tx, &notice.realm, emails, Utc::now()).await?)
    }

    fn flush(&self) {
        self.state.outbox().wake();
    }
}

/// The e-mail inviting into an organization.
struct InvitationLetter {
    to: Email,
    locale: Option<Locale>,
    organization: String,
    link: Url,
    lifespan: Duration,
}

impl Letter for InvitationLetter {
    fn to(&self) -> &Email {
        &self.to
    }

    fn locale(&self) -> Option<&Locale> {
        self.locale.as_ref()
    }

    fn notice(&self) -> Notice<'_> {
        Notice::OrganizationInvitation {
            organization: &self.organization,
            link: &self.link,
            lifespan: self.lifespan,
        }
    }
}

/// The language the user with the address `email` chose, if there is such a user.
async fn invitee_locale(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    email: &Email,
) -> Result<Option<Locale>, ApiError> {
    Ok(tx
        .users()
        .get_by_email(realm.context(), email)
        .await?
        .and_then(|user| {
            user.attribute(attribute::LOCALE)
                .and_then(|locale| Locale::parse(locale).ok())
        }))
}

//! E-mails administrators send users: a port the server implements, e.g. through each realm's
//! mail settings.

use std::fmt;

use async_trait::async_trait;
use kc_model::{Client, Email, Realm, RequiredAction, TenantName, User};
use kc_storage::TenantTransaction;
use url::Url;

use crate::error::AdminError;

/// An e-mail to `user`, with what sending it takes.
#[derive(Debug, Clone)]
pub struct UserMailNotice {
    pub tenant: TenantName,
    pub realm: Realm,
    /// The realm's issuer identifier, which signs the e-mail's link.
    pub issuer: String,
    pub user: User,
    /// The client the link is issued to.
    pub client: Client,
    pub mail: UserMail,
}

/// What an e-mail to a user asks of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserMail {
    /// Complete `actions`, then go on to `redirect`, one of the client's redirect URIs.
    ExecuteActions {
        actions: Vec<RequiredAction>,
        redirect: Url,
    },
    /// Confirm the address the e-mail goes to.
    VerifyEmail,
}

/// Why a test e-mail did not go out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailTestFailure(pub String);

impl fmt::Display for MailTestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Hands e-mails to users.
#[async_trait]
pub trait UserMailDelivery: Send + Sync + fmt::Debug {
    /// Whether e-mails of `realm` can be sent; checked before anything is changed.
    fn reaches(&self, realm: &Realm) -> bool;

    /// Queues the e-mail within `tx`, the request's transaction, so that it goes out only once
    /// the request committed.
    async fn queue(
        &self,
        tx: &dyn TenantTransaction,
        notice: UserMailNotice,
    ) -> Result<(), AdminError>;

    /// Starts sending what a request queued, once it committed.
    fn flush(&self);

    /// Sends `realm`'s test e-mail to `to` right away, through the realm's mail settings.
    async fn test(&self, realm: &Realm, to: &Email) -> Result<(), MailTestFailure>;
}

/// Sends nothing, so the admin API refuses to send e-mails.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoUserMail;

#[async_trait]
impl UserMailDelivery for NoUserMail {
    fn reaches(&self, _: &Realm) -> bool {
        false
    }

    async fn queue(&self, _: &dyn TenantTransaction, _: UserMailNotice) -> Result<(), AdminError> {
        Ok(())
    }

    fn flush(&self) {}

    async fn test(&self, _: &Realm, _: &Email) -> Result<(), MailTestFailure> {
        Err(MailTestFailure(NO_DELIVERY.to_owned()))
    }
}

const NO_DELIVERY: &str = "the server sends no e-mails";

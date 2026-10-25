use kc_model::{Email, UserId};

/// An e-mail a step or required action asks for; the login sends it once the request's
/// transaction committed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notification {
    /// A link that confirms `address` belongs to `user`.
    VerifyEmail { user: UserId, address: Email },
    /// A link that changes the e-mail address of `user` from `previous` to `address`, the
    /// address it is sent to.
    UpdateEmail {
        user: UserId,
        previous: Option<Email>,
        address: Email,
    },
    /// A link that lets `user` choose new credentials.
    ResetCredentials { user: UserId, address: Email },
    /// A link that confirms that `user` wants the identity at `provider` (its display name)
    /// linked to their account.
    LinkAccount {
        user: UserId,
        address: Email,
        provider: String,
    },
}

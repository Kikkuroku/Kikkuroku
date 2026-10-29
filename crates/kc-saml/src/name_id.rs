use kc_crypto::{base64url, hmac_sha256};
use kc_model::{ClientIdentifier, NameIdFormat, Secret, User};

use crate::error::{SamlError, SamlResult};
use crate::response::NameId;

/// Whom a response names, and what naming them takes.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    pub user: &'a User,
    /// The provider's entity ID.
    pub provider: &'a ClientIdentifier,
    /// The realm's identifier secret.
    pub identifier_secret: Option<&'a Secret>,
    /// A fresh random value, for the transient format.
    pub transient: &'a str,
}

impl Subject<'_> {
    /// The user's name in `format`: the username for the unspecified format, the e-mail
    /// address, the transient value, or the persistent name ID. Refused as `Unsupported` for a
    /// user without an e-mail address and for a realm without an identifier secret.
    pub fn name_id(&self, format: NameIdFormat) -> SamlResult<NameId> {
        let value = match format {
            NameIdFormat::Unspecified => Ok(self.user.username.to_string()),
            NameIdFormat::EmailAddress => self
                .user
                .email
                .as_ref()
                .map(|email| email.address.to_string())
                .ok_or_else(|| SamlError::unsupported("the user has no e-mail address")),
            NameIdFormat::Transient => Ok(self.transient.to_owned()),
            NameIdFormat::Persistent => self
                .identifier_secret
                .map(|secret| persistent_name_id(secret, self.provider, self.user))
                .ok_or_else(|| SamlError::unsupported("the realm has no identifier secret")),
        }?;
        Ok(NameId { format, value })
    }
}

/// The persistent name ID of `user` for `provider` (SAML Core 8.3.7): HMAC-SHA-256 under
/// `secret` of the user's id followed by the provider's entity ID, base64url. The same for
/// every response to that provider, unrelated across providers without the secret.
pub fn persistent_name_id(secret: &Secret, provider: &ClientIdentifier, user: &User) -> String {
    let message = [user.id.to_string().as_str(), provider.as_str()].concat();
    base64url(&hmac_sha256(secret.expose().as_bytes(), message.as_bytes()))
}

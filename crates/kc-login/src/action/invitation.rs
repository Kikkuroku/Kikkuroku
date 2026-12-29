use kc_model::{
    ClientIdentifier, OrganizationId, OrganizationInvitation, OrganizationInvitationId,
};
use kc_oidc::{Issuer, OAuthResult, TokenClaims, link_url};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::vocabulary::action_token;

/// The token of an invitation link: the realm (`iss`) invites into the organization `org`
/// through the invitation `inv`, signing in to its client `azp`. It works until the invitation
/// expires (`exp`) and while the invitation lasts; accepting it ends the invitation, which makes
/// it single-use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationToken {
    pub iss: String,
    pub azp: ClientIdentifier,
    pub iat: i64,
    pub exp: i64,
    pub org: OrganizationId,
    pub inv: OrganizationInvitationId,
}

impl TokenClaims for InvitationToken {
    const TYPE: &'static str = action_token::ORGANIZATION_INVITATION_TYPE;
}

impl InvitationToken {
    /// The token of `invitation`, into the client `client` of the invitation's target.
    pub fn new(
        issuer: &Issuer<'_>,
        invitation: &OrganizationInvitation,
        client: ClientIdentifier,
    ) -> Self {
        Self {
            iss: issuer.url.to_owned(),
            azp: client,
            iat: issuer.now.unix_seconds(),
            exp: invitation.expires_at.unix_seconds(),
            org: invitation.organization_id,
            inv: invitation.id,
        }
    }

    /// The link that opens the invitation.
    pub fn url(&self, issuer: &Issuer<'_>) -> OAuthResult<Url> {
        link_url(self, issuer)
    }

    /// Whether the token is this realm's (`issuer`) and has not expired.
    pub fn valid_for(&self, issuer: &Issuer<'_>) -> bool {
        self.iss == issuer.url && self.exp > issuer.now.unix_seconds()
    }
}

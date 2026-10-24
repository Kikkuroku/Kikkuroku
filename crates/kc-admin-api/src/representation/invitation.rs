use std::collections::BTreeSet;

use kc_model::{
    Client, ClientIdentifier, Email, InvitationStatus, InvitationTarget, Organization,
    OrganizationInvitation, OrganizationInvitationId, Timestamp,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{FieldError, FieldErrors};
use crate::violation::Refusal;
use crate::vocabulary::field;

/// An invitation into an organization. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct InvitationRepresentation {
    pub id: OrganizationInvitationId,
    pub email: Email,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    /// The OAuth `client_id` of the client the invitee signs in to; absent once the client is
    /// deleted, which makes the invitation unusable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<ClientIdentifier>,
    /// Where the invitee lands after joining.
    pub redirect_uri: Url,
    pub status: InvitationStatusRepresentation,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

impl InvitationRepresentation {
    /// `invitation` as of `now`, its target client known by `client_id`.
    pub fn of(
        invitation: &OrganizationInvitation,
        client_id: Option<ClientIdentifier>,
        now: Timestamp,
    ) -> Self {
        Self {
            id: invitation.id,
            email: invitation.email.clone(),
            first_name: invitation.first_name.clone(),
            last_name: invitation.last_name.clone(),
            client_id,
            redirect_uri: invitation.target.redirect_uri.clone(),
            status: invitation.status(now).into(),
            created_at: invitation.created_at,
            expires_at: invitation.expires_at,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InvitationStatusRepresentation {
    /// Can be accepted until it expires.
    Pending,
    /// Can only be resent or revoked.
    Expired,
}

impl From<InvitationStatus> for InvitationStatusRepresentation {
    fn from(status: InvitationStatus) -> Self {
        match status {
            InvitationStatus::Pending => Self::Pending,
            InvitationStatus::Expired => Self::Expired,
        }
    }
}

/// Invites someone into an organization by e-mail.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewInvitation {
    pub email: Email,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    /// The OAuth `client_id` of the client the invitee signs in to.
    pub client_id: ClientIdentifier,
    /// One of the client's redirect URIs, where the invitee lands after joining. Defaults to the
    /// organization's `redirectUrl` when it is one of them, else to the client's only one.
    #[serde(default)]
    pub redirect_uri: Option<Url>,
}

impl NewInvitation {
    /// Where the invitation leads within `client`.
    pub fn target(
        &self,
        client: &Client,
        organization: &Organization,
    ) -> Result<InvitationTarget, FieldErrors> {
        let registered = client
            .oidc()
            .map(|oidc| oidc.redirect_uris.clone())
            .unwrap_or_default();
        landing(
            self.redirect_uri.as_ref(),
            organization.redirect_url.as_ref(),
            &registered,
        )
        .map(|redirect_uri| InvitationTarget {
            client_id: client.id,
            redirect_uri,
        })
        .map_err(|refusal| vec![FieldError::new(field::REDIRECT_URI, refusal)])
    }
}

/// The redirect URI an invitation lands on: the `requested` one, else the `organization`'s,
/// else the only `registered` one; each must be `registered`.
fn landing(
    requested: Option<&Url>,
    organization: Option<&Url>,
    registered: &BTreeSet<Url>,
) -> Result<Url, Refusal> {
    match requested {
        Some(uri) if registered.contains(uri) => Ok(uri.clone()),
        Some(_) => Err(Refusal::UnregisteredRedirect),
        None => organization
            .filter(|uri| registered.contains(*uri))
            .or_else(|| only(registered))
            .cloned()
            .ok_or(Refusal::AmbiguousRedirect),
    }
}

fn only(registered: &BTreeSet<Url>) -> Option<&Url> {
    match registered.len() {
        1 => registered.first(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    #[test]
    fn invitations_land_on_a_registered_redirect_uri() {
        let (welcome, home) = (
            url("https://app.test/welcome"),
            url("https://app.test/home"),
        );
        let both = BTreeSet::from([welcome.clone(), home.clone()]);
        let one = BTreeSet::from([home.clone()]);
        assert_eq!(landing(Some(&welcome), None, &both), Ok(welcome.clone()));
        assert_eq!(
            landing(Some(&welcome), None, &one),
            Err(Refusal::UnregisteredRedirect)
        );
        assert_eq!(landing(None, Some(&welcome), &both), Ok(welcome.clone()));
        assert_eq!(landing(None, Some(&welcome), &one), Ok(home.clone()));
        assert_eq!(landing(None, None, &one), Ok(home));
        assert_eq!(landing(None, None, &both), Err(Refusal::AmbiguousRedirect));
        assert_eq!(
            landing(None, None, &BTreeSet::new()),
            Err(Refusal::AmbiguousRedirect)
        );
    }
}

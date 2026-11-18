use kc_model::{
    AcrValue, ClientIdentifier, OrganizationId, RealmName, TenantName, Timestamp, UserId, Username,
};
use schemars::JsonSchema;
use serde::Serialize;

use super::OrganizationAdminRepresentation;

/// Who calls the admin API, and what they hold in the addressed realm. Clients may hide or
/// disable what the caller cannot do from it; the server still decides every request, and
/// fine-grained permissions may allow more on single users, groups or clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CallerRepresentation {
    pub user: CallerUserRepresentation,
    /// The `client_id` of the token's client.
    pub client_id: ClientIdentifier,
    /// The realm that issued the token.
    pub issuer: IssuerRepresentation,
    pub reach: ReachRepresentation,
    /// The `realm-management` roles the caller holds through the token's client, composites
    /// expanded; they apply to every realm within reach.
    pub roles: Vec<String>,
    /// The organizations of the issuing realm the caller administers as a member, with a token
    /// of a client with full scope.
    pub organizations: Vec<AdministeredOrganizationRepresentation>,
    /// What the issuing realm asks of the caller before changes; absent when nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_up: Option<CallerStepUpRepresentation>,
    /// When the user last authenticated in the token's session; absent for service accounts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated_at: Option<Timestamp>,
}

/// The token's user, or the client's service account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CallerUserRepresentation {
    pub id: UserId,
    pub username: Username,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    pub service_account: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct IssuerRepresentation {
    pub tenant: TenantName,
    pub realm: RealmName,
}

/// Which realms the caller's roles apply to, given the issuing realm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReachRepresentation {
    /// The issuing realm only.
    Realm,
    /// Every realm of the issuing tenant: a token of its admin realm.
    Tenant,
    /// Every realm of every tenant: a token of the system tenant's admin realm.
    Installation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdministeredOrganizationRepresentation {
    pub id: OrganizationId,
    pub name: String,
    pub access: OrganizationAdminRepresentation,
}

/// The issuing realm's step-up before changes (`settings/admin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CallerStepUpRepresentation {
    pub reauthentication_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<AcrValue>,
    /// Whether the token's session meets it now; changes answer 401 with an
    /// `insufficient_user_authentication` challenge (RFC 9470) while it does not.
    pub satisfied: bool,
}

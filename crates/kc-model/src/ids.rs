use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! define_ids {
    ($($(#[$meta:meta])* $name:ident;)*) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        #[cfg(feature = "openapi")]
        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn inline_schema() -> bool {
                true
            }

            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({ "type": "string", "format": "uuid" })
            }
        }

        impl $name {
            /// A fresh, time-ordered id. Impure (clock + randomness): call it at the edges.
            #[must_use]
            pub fn generate() -> Self {
                Self(Uuid::now_v7())
            }

            #[must_use]
            pub fn derived(parent: impl Into<Uuid>, name: &str) -> Self {
                Self(Uuid::new_v5(&parent.into(), name.as_bytes()))
            }

            #[must_use]
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            #[must_use]
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl From<Uuid> for $name {
            fn from(uuid: Uuid) -> Self {
                Self(uuid)
            }
        }

        impl From<$name> for Uuid {
            fn from(id: $name) -> Self {
                id.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }
    )*};
}

define_ids! {
    TenantId;
    RealmId;
    /// Internal id of a client - not the OAuth `client_id`.
    ClientId;
    ClientScopeId;
    RoleId;
    GroupId;
    UserId;
    CredentialId;
    IdentityProviderId;
    IdentityProviderMapperId;
    OrganizationId;
    AuthenticationFlowId;
    FlowStepId;
    RequiredActionId;
    ComponentId;
    RealmExtensionId;
    OrganizationInvitationId;
    ClientInitialAccessId;
    RealmKeyId;
    UserSessionId;
    OutgoingEmailId;
    OutgoingEventId;
    AuthenticationSessionId;
    EventId;
    /// An authorization policy of a realm.
    PolicyId;
    /// A fine-grained admin permission of a realm.
    AdminPermissionId;
    /// A resource of a resource server.
    ResourceId;
    /// A scope of access to the resources of a resource server.
    ResourceScopeId;
    /// A permission of a resource server.
    ResourcePermissionId;
    /// A running server process, new at every start.
    InstanceId;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vocabulary::role::OFFLINE_ACCESS;

    #[test]
    fn generated_ids_are_unique() {
        assert_ne!(UserId::generate(), UserId::generate());
    }

    #[test]
    fn derived_ids_are_deterministic() {
        let realm = RealmId::generate();
        assert_eq!(
            RoleId::derived(realm, OFFLINE_ACCESS),
            RoleId::derived(realm, OFFLINE_ACCESS)
        );
        assert_ne!(
            RoleId::derived(realm, OFFLINE_ACCESS),
            RoleId::derived(realm, "admin")
        );
    }

    #[test]
    fn ids_round_trip_through_strings_and_json() {
        let id = RealmId::generate();
        assert_eq!(id.to_string().parse::<RealmId>(), Ok(id));
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{id}\""));
        assert_eq!(serde_json::from_str::<RealmId>(&json).unwrap(), id);
    }
}

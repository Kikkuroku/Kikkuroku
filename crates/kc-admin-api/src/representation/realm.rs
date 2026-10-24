use kc_model::realm::{SubgroupAttributes, TlsRequirement};
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{Invalid, Realm, RealmId, RealmName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::yes;
use crate::vocabulary::field;

/// A realm's identity and switches; its settings are separate groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RealmRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RealmId>,
    /// Read-only: the name is part of every issuer URL; sending another name is an error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<RealmName>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub tls_required: TlsRequired,
    #[serde(default)]
    pub organizations_enabled: bool,
    /// What a new subgroup's attributes start from.
    #[serde(default)]
    pub subgroup_attributes: SubgroupAttributes,
}

/// Which requests must use TLS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TlsRequired {
    All,
    /// All but loopback and private-network clients.
    #[default]
    External,
}

impl From<&Realm> for RealmRepresentation {
    fn from(realm: &Realm) -> Self {
        Self {
            id: Some(realm.id),
            name: Some(realm.name.clone()),
            display_name: realm.display_name.clone(),
            enabled: realm.enabled,
            tls_required: match realm.tls {
                TlsRequirement::All => TlsRequired::All,
                TlsRequirement::External => TlsRequired::External,
            },
            organizations_enabled: realm.organizations_enabled,
            subgroup_attributes: realm.subgroup_attributes,
        }
    }
}

impl RealmRepresentation {
    pub fn apply(self, realm: Realm) -> Validated<Realm> {
        let renamed = self
            .name
            .as_ref()
            .filter(|name| **name != realm.name)
            .map(|_| Refused::new(field::NAME, Invalid::Immutable));
        validated(
            Realm {
                display_name: self.display_name,
                enabled: self.enabled,
                tls: match self.tls_required {
                    TlsRequired::All => TlsRequirement::All,
                    TlsRequired::External => TlsRequirement::External,
                },
                organizations_enabled: self.organizations_enabled,
                subgroup_attributes: self.subgroup_attributes,
                ..realm
            },
            renamed,
        )
    }
}

#[cfg(test)]
mod tests {
    use kc_model::TenantContext;
    use kc_model::TenantId;

    use super::*;

    fn realm() -> Realm {
        Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "main".parse().unwrap(),
        )
    }

    #[test]
    fn round_trips_and_rejects_renames() {
        let realm = realm();
        let representation = RealmRepresentation {
            display_name: Some("Main".to_owned()),
            tls_required: TlsRequired::All,
            ..RealmRepresentation::from(&realm)
        };
        let updated = representation.clone().apply(realm.clone()).unwrap();
        assert_eq!(updated.tls, TlsRequirement::All);
        assert_eq!(RealmRepresentation::from(&updated), representation);
        let renamed = RealmRepresentation {
            name: Some("other".parse().unwrap()),
            ..representation
        };
        assert_eq!(
            renamed.apply(realm).unwrap_err()[0].at().to_string(),
            field::NAME
        );
    }
}

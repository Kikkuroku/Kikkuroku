use std::collections::{BTreeMap, BTreeSet};

use kc_model::realm::RealmDefaults;
use kc_model::{ClientScopeId, EntityKind, GroupId, Invalid, Realm, RealmContext, Violation};
use kc_storage::TenantTransaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::error::{AdminError, FieldError, FieldErrors};
use crate::representation::ScopeBindingRepresentation;
use crate::violation::Refusal;
use crate::vocabulary::{field, settings};

/// The client scopes every new client of the realm gets, by id: as default scopes, or as
/// optional ones it may request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct DefaultClientScopesRepresentation {
    pub client_scopes: BTreeMap<ClientScopeId, ScopeBindingRepresentation>,
}

impl SettingsGroup for DefaultClientScopesRepresentation {
    const SEGMENT: &'static str = settings::DEFAULT_CLIENT_SCOPES;

    fn read(realm: &Realm) -> Self {
        Self {
            client_scopes: realm
                .defaults
                .client_scopes
                .iter()
                .map(|(id, binding)| (*id, (*binding).into()))
                .collect(),
        }
    }

    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors> {
        Ok(Realm {
            defaults: RealmDefaults {
                client_scopes: self
                    .client_scopes
                    .into_iter()
                    .map(|(id, binding)| (id, binding.into()))
                    .collect(),
                ..realm.defaults
            },
            ..realm
        })
    }

    async fn verify(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
    ) -> Result<(), AdminError> {
        let held: BTreeSet<ClientScopeId> = tx
            .client_scopes()
            .list(realm)
            .await?
            .into_iter()
            .map(|scope| scope.id)
            .collect();
        let unknown = self
            .client_scopes
            .keys()
            .filter(|id| !held.contains(id))
            .map(ToString::to_string)
            .collect();
        refused(
            field::CLIENT_SCOPES,
            Invalid::Unknown {
                kind: EntityKind::ClientScope,
            },
            unknown,
        )
    }
}

/// The groups every new user of the realm joins, by id; groups of organizations cannot be
/// defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct DefaultGroupsRepresentation {
    pub groups: BTreeSet<GroupId>,
}

impl SettingsGroup for DefaultGroupsRepresentation {
    const SEGMENT: &'static str = settings::DEFAULT_GROUPS;

    fn read(realm: &Realm) -> Self {
        Self {
            groups: realm.defaults.group_ids.clone(),
        }
    }

    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors> {
        Ok(Realm {
            defaults: RealmDefaults {
                group_ids: self.groups,
                ..realm.defaults
            },
            ..realm
        })
    }

    async fn verify(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
    ) -> Result<(), AdminError> {
        let realm_groups: BTreeSet<GroupId> = tx
            .groups()
            .get_many(realm, &self.groups)
            .await?
            .into_iter()
            .filter(|group| group.organization_id.is_none())
            .map(|group| group.id)
            .collect();
        let refused_groups = self
            .groups
            .difference(&realm_groups)
            .map(ToString::to_string)
            .collect();
        refused(field::GROUPS, Refusal::NotARealmGroup, refused_groups)
    }
}

/// A field error on `field` naming every refused id, if there is one.
fn refused(
    field: &str,
    violation: impl Violation + 'static,
    ids: Vec<String>,
) -> Result<(), AdminError> {
    if ids.is_empty() {
        Ok(())
    } else {
        Err(AdminError::validation(vec![
            FieldError::new(field, violation).with_parameters(ids),
        ]))
    }
}

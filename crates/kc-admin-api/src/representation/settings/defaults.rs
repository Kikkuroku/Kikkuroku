use std::collections::{BTreeMap, BTreeSet};

use kc_core::Reference;
use kc_model::realm::RealmDefaults;
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{ClientScopeId, FieldPath, GroupId, Realm, RealmContext, Timestamp, Violation};
use kc_storage::TenantTransaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::admin_scope::admin_api_scope;
use crate::auth::AdminActor;
use crate::error::AdminError;
use crate::escalation::{may_hand_out_groups, only_realm_admins};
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

    fn apply(self, realm: Realm) -> Validated<Realm> {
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

    /// Only realm admins give every new client the admin API scope.
    async fn verify(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        actor: &AdminActor,
        _: Timestamp,
    ) -> Result<(), AdminError> {
        if self
            .client_scopes
            .contains_key(&admin_api_scope(realm.realm_id()))
        {
            only_realm_admins(actor, realm)?;
        }
        let named = self
            .client_scopes
            .keys()
            .map(|id| {
                (
                    FieldPath::member(field::CLIENT_SCOPES).at(id.to_string()),
                    Reference::ClientScope(*id),
                )
            })
            .collect();
        Ok(validated((), kc_core::unknown(tx, realm, named).await?)?)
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

    fn apply(self, realm: Realm) -> Validated<Realm> {
        Ok(Realm {
            defaults: RealmDefaults {
                group_ids: self.groups,
                ..realm.defaults
            },
            ..realm
        })
    }

    /// New users join the groups, so they must not carry admin roles the actor lacks.
    async fn verify(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        actor: &AdminActor,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        may_hand_out_groups(tx, realm, actor, self.groups.clone(), now).await?;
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
            Refused::new(field, violation).with_parameters(ids),
        ]))
    }
}

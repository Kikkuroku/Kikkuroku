use async_trait::async_trait;
use kc_model::authz::{AdminPermission, Policy, PolicyRule};
use kc_model::{AdminPermissionId, EntityKind, PolicyId, RealmContext, RealmId};
use kc_storage::vocabulary::field;
use kc_storage::{AdminPermissionRepository, PolicyRepository, StorageError, StorageResult};

use crate::state::{TenantState, ensure, existing, in_realm, inserted, require_all, sorted_by};
use crate::transaction::MemoryTenantTransaction;

/// Why a policy cannot be deleted.
const POLICY_IN_USE: &str = "an aggregate or an admin permission names the policy";

impl TenantState {
    fn check_policy(&self, policy: &Policy) -> StorageResult<()> {
        let kind = EntityKind::Policy;
        self.require_realm(kind, policy.realm_id)?;
        ensure(
            !self.policies.values().any(|p| {
                p.id != policy.id && p.realm_id == policy.realm_id && p.name == policy.name
            }),
            || StorageError::duplicate(kind, field::NAME, &policy.name),
        )?;
        match &policy.rule {
            PolicyRule::Aggregate { policies, .. } => {
                require_all(&self.policies, kind, policy.realm_id, policies)
            }
            _ => Ok(()),
        }
    }

    fn check_permission(&self, permission: &AdminPermission) -> StorageResult<()> {
        let kind = EntityKind::AdminPermission;
        self.require_realm(kind, permission.realm_id)?;
        ensure(
            !self.admin_permissions.values().any(|p| {
                p.id != permission.id
                    && p.realm_id == permission.realm_id
                    && p.name == permission.name
            }),
            || StorageError::duplicate(kind, field::NAME, &permission.name),
        )?;
        require_all(
            &self.policies,
            kind,
            permission.realm_id,
            &permission.policies,
        )
    }

    /// Whether an aggregate or an admin permission names `policy`.
    fn names_policy(&self, policy: PolicyId) -> bool {
        let in_aggregate = self.policies.values().any(|p| match &p.rule {
            PolicyRule::Aggregate { policies, .. } => policies.contains(&policy),
            _ => false,
        });
        in_aggregate
            || self
                .admin_permissions
                .values()
                .any(|p| p.policies.contains(&policy))
    }

    fn with_policy(&self, policy: Policy) -> Self {
        Self {
            policies: self.policies.update(policy.id, policy),
            ..self.clone()
        }
    }

    fn with_permission(&self, permission: AdminPermission) -> Self {
        Self {
            admin_permissions: self.admin_permissions.update(permission.id, permission),
            ..self.clone()
        }
    }

    fn without_policy(&self, realm: RealmId, id: PolicyId) -> StorageResult<Option<Self>> {
        in_realm(&self.policies, realm, &id)
            .map(|_| {
                ensure(!self.names_policy(id), || {
                    StorageError::constraint(EntityKind::Policy, POLICY_IN_USE)
                })
                .map(|()| Self {
                    policies: self.policies.without(&id),
                    ..self.clone()
                })
            })
            .transpose()
    }
}

#[async_trait]
impl PolicyRepository for MemoryTenantTransaction {
    async fn create(&self, policy: Policy) -> StorageResult<Policy> {
        let policy = self.owned(policy)?;
        self.write(|state| {
            state.check_policy(&policy)?;
            inserted(&state.policies, policy.id, policy.clone())?;
            Ok((state.with_policy(policy.clone()), policy.clone()))
        })
    }

    async fn get(&self, realm: RealmContext, id: PolicyId) -> StorageResult<Option<Policy>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.policies, realm, &id).cloned()))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<Policy>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state.policies.values().filter(|p| p.realm_id == realm);
            sorted_by(found, |p| p.name.as_str().as_bytes())
                .cloned()
                .collect()
        }))
    }

    async fn update(&self, policy: Policy) -> StorageResult<Policy> {
        let policy = self.owned(policy)?;
        self.write(|state| {
            existing(&state.policies, policy.realm_id, &policy.id)?;
            state.check_policy(&policy)?;
            Ok((state.with_policy(policy.clone()), policy.clone()))
        })
    }

    async fn delete(&self, realm: RealmContext, id: PolicyId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.write_if(|state| state.without_policy(realm, id))
    }
}

#[async_trait]
impl AdminPermissionRepository for MemoryTenantTransaction {
    async fn create(&self, permission: AdminPermission) -> StorageResult<AdminPermission> {
        let permission = self.owned(permission)?;
        self.write(|state| {
            state.check_permission(&permission)?;
            inserted(&state.admin_permissions, permission.id, permission.clone())?;
            Ok((
                state.with_permission(permission.clone()),
                permission.clone(),
            ))
        })
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: AdminPermissionId,
    ) -> StorageResult<Option<AdminPermission>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.admin_permissions, realm, &id).cloned()))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<AdminPermission>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .admin_permissions
                .values()
                .filter(|p| p.realm_id == realm);
            sorted_by(found, |p| p.name.as_str().as_bytes())
                .cloned()
                .collect()
        }))
    }

    async fn update(&self, permission: AdminPermission) -> StorageResult<AdminPermission> {
        let permission = self.owned(permission)?;
        self.write(|state| {
            existing(
                &state.admin_permissions,
                permission.realm_id,
                &permission.id,
            )?;
            state.check_permission(&permission)?;
            Ok((
                state.with_permission(permission.clone()),
                permission.clone(),
            ))
        })
    }

    async fn delete(&self, realm: RealmContext, id: AdminPermissionId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.write_if(|state| {
            Ok(
                in_realm(&state.admin_permissions, realm, &id).map(|_| TenantState {
                    admin_permissions: state.admin_permissions.without(&id),
                    ..state.clone()
                }),
            )
        })
    }
}

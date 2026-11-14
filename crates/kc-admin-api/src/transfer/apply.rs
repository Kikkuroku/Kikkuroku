use futures::{TryStreamExt, stream};
use kc_core::{ChosenBy, NoBreachSource, PasswordChange, change_password};
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_model::validation::Refused;
use kc_model::{OrganizationMember, Realm, RealmContext, Timestamp};
use kc_storage::TenantTransaction;

use super::plan::Step;
use crate::error::AdminError;
use crate::vocabulary::document as member;

/// Where an import is performed: the transaction, the realm and how passwords are hashed.
#[derive(Debug)]
pub struct Target<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub hashing: PasswordHashing,
    /// What the users' previous passwords are checked with.
    pub verifiers: &'a HashVerifiers,
    pub now: Timestamp,
}

/// Performs `steps` in order, stopping at the first failure.
pub async fn apply(target: &Target<'_>, steps: Vec<Step>) -> Result<(), AdminError> {
    stream::iter(steps.into_iter().map(Ok))
        .try_for_each(|step| step.run(target))
        .await
}

impl Step {
    #[expect(clippy::too_many_lines, reason = "one arm per kind of step")]
    async fn run(self, target: &Target<'_>) -> Result<(), AdminError> {
        let tx = target.tx;
        let realm = target.realm.context();
        match self {
            Self::UpdateRealm(realm) => tx.realms().update(*realm).await.map(drop)?,
            Self::CreateClientScope(scope) => tx.client_scopes().create(scope).await.map(drop)?,
            Self::CreateRole(role) => tx.roles().create(role).await.map(drop)?,
            Self::CreateClient(client) => tx.clients().create(client).await.map(drop)?,
            Self::CreateUser(user) => tx.users().create(user).await.map(drop)?,
            Self::UpdateRole(role) => tx.roles().update(role).await.map(drop)?,
            Self::UpdateClientScope(scope) => tx.client_scopes().update(scope).await.map(drop)?,
            Self::UpdateClient(client) => tx.clients().update(client).await.map(drop)?,
            Self::CreateGroup(group) => tx.groups().create(group).await.map(drop)?,
            Self::UpdateGroup(group) => tx.groups().update(group).await.map(drop)?,
            Self::CreateCredential(credential) => {
                tx.credentials().create(credential).await.map(drop)?;
            }
            Self::SetPassword { user, password } => {
                let change = PasswordChange {
                    policy: &target.realm.credentials.password,
                    chosen_by: ChosenBy::Administrator,
                    hashing: target.hashing,
                    verifiers: target.verifiers,
                    breaches: &NoBreachSource,
                    now: target.now,
                };
                change_password(tx, &user, password.expose(), change)
                    .await?
                    .map_err(|violations| {
                        AdminError::validation(
                            violations
                                .into_iter()
                                .map(|violation| Refused::new(member::PASSWORD, violation))
                                .collect(),
                        )
                    })?;
            }
            Self::GrantRole { user, role } => tx.users().grant_role(realm, user, role).await?,
            Self::RevokeRole { user, role } => {
                tx.users().revoke_role(realm, user, role).await.map(drop)?;
            }
            Self::JoinGroup { user, group } => tx.users().join_group(realm, user, group).await?,
            Self::JoinOrganization(member) => join_organization(tx, realm, member).await?,
            Self::LinkIdentity(link) => tx.federated_identities().create(link).await.map(drop)?,
            Self::GrantConsent(consent) => tx.user_consents().create(consent).await.map(drop)?,
            Self::PutTexts(texts) => tx.localizations().put(texts).await.map(drop)?,
            Self::CreateIdentityProvider(provider) => {
                tx.identity_providers().create(*provider).await.map(drop)?;
            }
            Self::UpdateIdentityProvider(provider) => {
                tx.identity_providers().update(*provider).await.map(drop)?;
            }
            Self::DeleteIdpMapper(id) => {
                tx.identity_provider_mappers()
                    .delete(realm, id)
                    .await
                    .map(drop)?;
            }
            Self::CreateIdpMapper(mapper) => {
                tx.identity_provider_mappers()
                    .create(mapper)
                    .await
                    .map(drop)?;
            }
            Self::UpdateIdpMapper(mapper) => {
                tx.identity_provider_mappers()
                    .update(mapper)
                    .await
                    .map(drop)?;
            }
            Self::CreateOrganization(organization) => {
                tx.organizations().create(*organization).await.map(drop)?;
            }
            Self::UpdateOrganization(organization) => {
                tx.organizations().update(*organization).await.map(drop)?;
            }
            Self::DeleteIdentityProvider(id) => {
                tx.identity_providers().delete(realm, id).await.map(drop)?;
            }
            Self::CreatePolicy(policy) => tx.policies().create(policy).await.map(drop)?,
            Self::UpdatePolicy(policy) => tx.policies().update(policy).await.map(drop)?,
            Self::CreatePermission(permission) => {
                tx.admin_permissions().create(permission).await.map(drop)?;
            }
            Self::UpdatePermission(permission) => {
                tx.admin_permissions().update(permission).await.map(drop)?;
            }
            Self::DeletePermission(id) => {
                tx.admin_permissions().delete(realm, id).await.map(drop)?;
            }
            Self::DeletePolicy(owner, id) => {
                tx.policies().delete(realm, owner, id).await.map(drop)?;
            }
            served @ (Self::CreateResourceScope(_)
            | Self::UpdateResourceScope(_)
            | Self::CreateResource(_)
            | Self::UpdateResource(_)
            | Self::CreateResourcePermission(_)
            | Self::UpdateResourcePermission(_)
            | Self::DeleteResourcePermission(..)
            | Self::DeleteResource(..)
            | Self::DeleteResourceScope(..)) => served.serve(tx).await?,
            Self::DeleteGroup(id) => tx.groups().delete(realm, id).await.map(drop)?,
            Self::DeleteClient(id) => tx.clients().delete(realm, id).await.map(drop)?,
            Self::DeleteRole(id) => tx.roles().delete(realm, id).await.map(drop)?,
            Self::DeleteClientScope(id) => tx.client_scopes().delete(realm, id).await.map(drop)?,
        }
        Ok(())
    }
}

impl Step {
    /// Writes a step about a resource server's scopes, resources or permissions.
    async fn serve(self, tx: &dyn TenantTransaction) -> Result<(), AdminError> {
        match self {
            Self::CreateResourceScope(scope) => tx.resource_scopes().create(scope).await.map(drop),
            Self::UpdateResourceScope(scope) => tx.resource_scopes().update(scope).await.map(drop),
            Self::CreateResource(resource) => tx.resources().create(resource).await.map(drop),
            Self::UpdateResource(resource) => tx.resources().update(resource).await.map(drop),
            Self::CreateResourcePermission(permission) => {
                tx.resource_permissions().create(permission).await.map(drop)
            }
            Self::UpdateResourcePermission(permission) => {
                tx.resource_permissions().update(permission).await.map(drop)
            }
            Self::DeleteResourcePermission(server, id) => {
                tx.resource_permissions().delete(server, id).await.map(drop)
            }
            Self::DeleteResource(server, id) => tx.resources().delete(server, id).await.map(drop),
            Self::DeleteResourceScope(server, id) => {
                tx.resource_scopes().delete(server, id).await.map(drop)
            }
            _ => Ok(()),
        }
        .map_err(AdminError::from)
    }
}

/// Adds the membership, then the admin appointment it carries.
async fn join_organization(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    member: OrganizationMember,
) -> Result<(), AdminError> {
    let organizations = tx.organizations();
    organizations
        .add_member(
            realm,
            member.organization_id,
            member.user_id,
            member.membership_type,
        )
        .await?;
    if member.admin.is_some() {
        organizations.update_member(realm, member).await?;
    }
    Ok(())
}

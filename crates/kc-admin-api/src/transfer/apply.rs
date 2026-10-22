use futures::{TryStreamExt, stream};
use kc_model::RealmContext;
use kc_storage::{StorageResult, TenantTransaction};

use super::plan::Step;

/// Performs `steps` in order within `tx`, stopping at the first failure.
pub async fn apply(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    steps: Vec<Step>,
) -> StorageResult<()> {
    stream::iter(steps.into_iter().map(Ok))
        .try_for_each(|step| step.run(tx, realm))
        .await
}

impl Step {
    async fn run(self, tx: &dyn TenantTransaction, realm: RealmContext) -> StorageResult<()> {
        match self {
            Self::CreateClientScope(scope) => tx.client_scopes().create(scope).await.map(drop),
            Self::CreateRole(role) => tx.roles().create(role).await.map(drop),
            Self::CreateClient(client) => tx.clients().create(client).await.map(drop),
            Self::CreateUser(user) => tx.users().create(user).await.map(drop),
            Self::UpdateRole(role) => tx.roles().update(role).await.map(drop),
            Self::UpdateClientScope(scope) => tx.client_scopes().update(scope).await.map(drop),
            Self::UpdateClient(client) => tx.clients().update(client).await.map(drop),
            Self::CreateGroup(group) => tx.groups().create(group).await.map(drop),
            Self::CreateCredential(credential) => {
                tx.credentials().create(credential).await.map(drop)
            }
            Self::GrantRole { user, role } => tx.users().grant_role(realm, user, role).await,
            Self::JoinGroup { user, group } => tx.users().join_group(realm, user, group).await,
        }
    }
}

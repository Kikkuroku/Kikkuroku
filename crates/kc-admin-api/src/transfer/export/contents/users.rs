use std::collections::{BTreeMap, BTreeSet};

use futures::future::BoxFuture;
use futures::{TryStreamExt, stream};
use kc_model::{
    Credential, CredentialData, Realm, RealmContext, SecretHash, User, UserId, UserOrigin, Username,
};
use kc_storage::{Page, StorageResult, TenantTransaction, UserQuery};

use super::super::Secrets;

use super::UserContents;

/// Users read from storage per page while exporting.
const USER_PAGE: u32 = 500;

/// Every local user of `realm`, read page by page; boxed as `Send`, so the futures awaiting it
/// stay `Send` for every lifetime.
pub(super) fn load_users<'a>(
    tx: &'a dyn TenantTransaction,
    realm: &'a Realm,
    secrets: Secrets,
) -> BoxFuture<'a, StorageResult<Vec<UserContents>>> {
    let start = Reading {
        tx,
        ctx: realm.context(),
        secrets,
        position: Position::Start,
    };
    Box::pin(stream::try_unfold(start, next_page).try_concat())
}

/// Where reading users page by page stands.
struct Reading<'a> {
    tx: &'a dyn TenantTransaction,
    ctx: RealmContext,
    secrets: Secrets,
    position: Position,
}

/// The page reading users goes on with.
#[derive(Debug, Clone)]
enum Position {
    Start,
    After(Username),
    /// The last page was read.
    End,
}

/// The users of the page `reading` stands at, and where reading goes on.
async fn next_page(
    reading: Reading<'_>,
) -> StorageResult<Option<(Vec<UserContents>, Reading<'_>)>> {
    let after = match &reading.position {
        Position::End => return Ok(None),
        Position::Start => None,
        Position::After(username) => Some(username.clone()),
    };
    let read = users_after(reading.tx, reading.ctx, after, Page::first(USER_PAGE)).await?;
    let position = read
        .last()
        .filter(|_| read.len() == USER_PAGE as usize)
        .map_or(Position::End, |last| Position::After(last.username.clone()));
    let users = UserContents::of_local(reading.tx, reading.ctx, read, reading.secrets).await?;
    Ok(Some((
        users,
        Reading {
            position,
            ..reading
        },
    )))
}

/// Up to `page` users of the realm after `after`, by username; service accounts are left out.
pub async fn users_after(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
    after: Option<Username>,
    page: Page,
) -> StorageResult<Vec<User>> {
    let query = UserQuery {
        after,
        ..UserQuery::default()
    };
    tx.users().search(ctx, &query, page).await
}

impl UserContents {
    /// What a document shows of the local users among `users`, each relation read once for all
    /// of them.
    pub async fn of_local(
        tx: &dyn TenantTransaction,
        ctx: RealmContext,
        users: Vec<User>,
        secrets: Secrets,
    ) -> StorageResult<Vec<Self>> {
        let local: Vec<User> = users
            .into_iter()
            .filter(|user| user.origin == UserOrigin::Local)
            .collect();
        let ids: BTreeSet<UserId> = local.iter().map(|user| user.id).collect();
        let roles = tx.users().role_mappings_of(ctx, &ids).await?;
        let groups = tx.users().memberships_of(ctx, &ids).await?;
        let links = tx.federated_identities().list_for_users(ctx, &ids).await?;
        let consents = tx.user_consents().list_for_users(ctx, &ids).await?;
        let memberships = tx.organizations().memberships_of_users(ctx, &ids).await?;
        let credentials = match secrets {
            Secrets::Omitted => BTreeMap::new(),
            Secrets::Included => tx.credentials().list_for_users(ctx, &ids).await?,
        };
        Ok(local
            .into_iter()
            .map(|user| Self {
                roles: of(&roles, &user),
                groups: of(&groups, &user),
                links: of(&links, &user),
                consents: of(&consents, &user),
                memberships: of(&memberships, &user),
                password: password(of(&credentials, &user)),
                user,
            })
            .collect())
    }
}

/// What `relations` hold of `user`; nothing when they do not name the user.
fn of<T: Clone + Default>(relations: &BTreeMap<UserId, T>, user: &User) -> T {
    relations.get(&user.id).cloned().unwrap_or_default()
}

fn password(credentials: Vec<Credential>) -> Option<SecretHash> {
    credentials
        .into_iter()
        .find_map(|credential| match credential.data {
            CredentialData::Password(hash) => Some(hash),
            _ => None,
        })
}

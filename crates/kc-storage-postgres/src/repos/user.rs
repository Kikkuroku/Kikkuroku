use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    ClientId, Email, EntityKind, FederationLink, GrantOwner, GroupId, RealmContext, RoleId, User,
    UserEmail, UserId, UserOrigin, Username,
};
use kc_storage::vocabulary::field;
use kc_storage::{
    Access, OriginFilter, Page, StorageError, StorageResult, UserQuery, UserRepository,
};
use sea_query::extension::postgres::PgExpr;
use sea_query::{Condition, Expr, ExprTrait, OnConflict, Order, SelectStatement};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::realm::email_usage;
use crate::error::{Failure, OpResult};
use crate::rows::{
    affected, ensure, grouped_ids, id, ids, instant, json, optional_id, optional_instant,
    optional_parsed, parsed, touched, uuid, value,
};
use crate::schema::{
    Components, Credentials, FederatedIdentities, IdentityProviders, OrganizationMembers,
    RealmTable, UserGroupMemberships, UserRoleMappings, Users,
};
use crate::sql::{
    Fields, Paged, Run, at, by_id, byte_order, col, contains_ignoring_case, count, delete,
    equals_ignoring_case, has_rows, insert, json as to_json, matching, scope_fields, scoped,
    select, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::User;

/// Rows fetched to tell a unique match from an ambiguous one.
const AMBIGUITY_PROBE: u64 = 2;

const COLUMNS: [Users; 16] = [
    Users::TenantId,
    Users::RealmId,
    Users::Id,
    Users::Username,
    Users::Email,
    Users::EmailVerified,
    Users::FirstName,
    Users::LastName,
    Users::Enabled,
    Users::FederationComponentId,
    Users::FederationExternalId,
    Users::ServiceAccountClientId,
    Users::Attributes,
    Users::RequiredActions,
    Users::RevokedBefore,
    Users::CreatedAt,
];

const NAMES: [Users; 4] = [
    Users::Username,
    Users::Email,
    Users::FirstName,
    Users::LastName,
];

fn user(row: &PgRow) -> OpResult<User> {
    let email: Option<Email> = optional_parsed(row, Users::Email)?;
    let verified: bool = value(row, Users::EmailVerified)?;
    let external_id: Option<String> = value(row, Users::FederationExternalId)?;
    let federated = optional_id(row, Users::FederationComponentId)?
        .zip(external_id)
        .map(|(provider, external_id)| {
            UserOrigin::Federated(FederationLink {
                provider,
                external_id,
            })
        });
    let service_account =
        optional_id(row, Users::ServiceAccountClientId)?.map(UserOrigin::ServiceAccount);
    Ok(User {
        id: id(row, Users::Id)?,
        tenant_id: id(row, Users::TenantId)?,
        realm_id: id(row, Users::RealmId)?,
        username: parsed(row, Users::Username)?,
        email: email.map(|address| UserEmail { address, verified }),
        first_name: value(row, Users::FirstName)?,
        last_name: value(row, Users::LastName)?,
        enabled: value(row, Users::Enabled)?,
        origin: federated.or(service_account).unwrap_or(UserOrigin::Local),
        attributes: json(row, Users::Attributes)?,
        required_actions: json(row, Users::RequiredActions)?,
        revoked_before: optional_instant(row, Users::RevokedBefore)?,
        created_at: instant(row, Users::CreatedAt)?,
    })
}

/// The federation provider, the user's id there, and the service account's client.
fn origin_columns(origin: &UserOrigin) -> (Option<Uuid>, Option<String>, Option<Uuid>) {
    match origin {
        UserOrigin::Local => (None, None, None),
        UserOrigin::Federated(link) => (
            Some(uuid(link.provider)),
            Some(link.external_id.clone()),
            None,
        ),
        UserOrigin::ServiceAccount(client) => (None, None, Some(uuid(*client))),
    }
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS).cond_where(condition).to_owned()
}

fn by_username() -> Expr {
    byte_order(col(Users::Username))
}

/// The required attribute values grouped by name, a JSON object the stored attributes must
/// contain.
fn required_attributes(filter: &UserQuery) -> serde_json::Value {
    let grouped = filter.attributes.iter().fold(
        BTreeMap::<&str, Vec<&str>>::new(),
        |mut grouped, (name, value)| {
            grouped.entry(name).or_default().push(value);
            grouped
        },
    );
    serde_json::Value::Object(
        grouped
            .into_iter()
            .map(|(name, values)| (name.to_owned(), serde_json::Value::from(values)))
            .collect(),
    )
}

fn field_matches(column: Users, value: &str, exact: bool) -> Expr {
    if exact {
        equals_ignoring_case(col(column), value)
    } else {
        contains_ignoring_case(col(column), value)
    }
}

/// The users matching `query`'s field filters and relations, within `scope`.
fn filter(scope: Scope, query: &UserQuery) -> OpResult<Condition> {
    let fields = [
        (Users::Username, &query.username),
        (Users::Email, &query.email),
        (Users::FirstName, &query.first_name),
        (Users::LastName, &query.last_name),
    ];
    let fielded = fields
        .into_iter()
        .fold(Condition::all(), |condition, (column, value)| {
            condition.add_option(
                value
                    .as_deref()
                    .map(|value| field_matches(column, value, query.exact)),
            )
        })
        .add_option(
            (!query.include_service_accounts).then(|| col(Users::ServiceAccountClientId).is_null()),
        )
        .add_option(query.search.as_deref().map(|needle| {
            NAMES.into_iter().fold(Condition::any(), |any, column| {
                any.add(contains_ignoring_case(col(column), needle))
            })
        }))
        .add_option(query.enabled.map(|enabled| col(Users::Enabled).eq(enabled)))
        .add_option(query.email_verified.map(|verified| {
            Condition::all()
                .add(col(Users::Email).is_not_null())
                .add(col(Users::EmailVerified).eq(verified))
        }))
        .add_option(
            (!query.attributes.is_empty())
                .then(|| col(Users::Attributes).contains(Expr::val(required_attributes(query)))),
        );
    Ok(fielded.add(relations(scope, query)?))
}

/// Users with a row of `T` whose `column` is among `values`, by `T`'s `user` column.
fn related<T: RealmTable>(
    scope: Scope,
    user: T,
    column: T,
    values: impl IntoIterator<Item = Expr>,
) -> Expr {
    col(Users::Id).in_subquery(
        select(&[user])
            .cond_where(scoped::<T>(scope).add(col(column).is_in(values)))
            .to_owned(),
    )
}

fn values<T: Into<Uuid> + Copy>(ids: &BTreeSet<T>) -> Vec<Expr> {
    ids.iter().map(|id| Expr::val(uuid(*id))).collect()
}

/// The relations `query` asks for: roles, memberships, links, credentials, origin, position.
fn relations(scope: Scope, query: &UserQuery) -> OpResult<Condition> {
    let holding = query.holding.as_ref().map(|holding| {
        Condition::any()
            .add(related(
                scope,
                UserRoleMappings::UserId,
                UserRoleMappings::RoleId,
                values(&holding.roles),
            ))
            .add(related(
                scope,
                UserGroupMemberships::UserId,
                UserGroupMemberships::GroupId,
                values(&holding.groups),
            ))
    });
    let member_of = query.member_of.as_ref().map(|groups| {
        related(
            scope,
            UserGroupMemberships::UserId,
            UserGroupMemberships::GroupId,
            values(groups),
        )
    });
    let linked_to = query.linked_to.as_ref().map(|alias| {
        related(
            scope,
            FederatedIdentities::UserId,
            FederatedIdentities::IdentityProvider,
            [Expr::val(alias.as_str())],
        )
    });
    let organization = query.organization.map(|organization| {
        related(
            scope,
            OrganizationMembers::UserId,
            OrganizationMembers::OrganizationId,
            [Expr::val(uuid(organization))],
        )
    });
    let credential = query
        .credential
        .map(|kind| {
            Ok::<_, Failure>(related(
                scope,
                Credentials::UserId,
                Credentials::Kind,
                [Expr::val(to_json(&kind)?)],
            ))
        })
        .transpose()?;
    Ok(Condition::all()
        .add_option(holding)
        .add_option(member_of)
        .add_option(linked_to)
        .add_option(organization)
        .add_option(credential)
        .add_option(query.origin.map(origin_condition))
        .add_option(query.after.as_ref().map(|after| {
            byte_order(col(Users::Username)).gt(byte_order(Expr::val(after.as_str())))
        })))
}

fn origin_condition(origin: OriginFilter) -> Condition {
    match origin {
        OriginFilter::Local => Condition::all()
            .add(col(Users::FederationComponentId).is_null())
            .add(col(Users::ServiceAccountClientId).is_null()),
        OriginFilter::Federated => {
            Condition::all().add(col(Users::FederationComponentId).is_not_null())
        }
        OriginFilter::FederatedBy(component) => {
            Condition::all().add(col(Users::FederationComponentId).eq(uuid(component)))
        }
    }
}

async fn fields(conn: &mut PgConnection, scope: Scope, user: &User) -> OpResult<Fields<Users>> {
    let usage = email_usage(conn, scope)
        .await?
        .ok_or_else(|| StorageError::invalid_reference(KIND, EntityKind::Realm, user.realm_id))?;
    let email_key = user
        .email_address()
        .filter(|_| usage.requires_unique_email())
        .map(|email| email.as_str().to_owned());
    let (federation, external_id, service_account) = origin_columns(&user.origin);
    Ok(vec![
        (Users::Username, Expr::val(user.username.as_str())),
        (
            Users::Email,
            Expr::val(user.email_address().map(|email| email.as_str().to_owned())),
        ),
        (
            Users::EmailVerified,
            Expr::val(user.email.as_ref().is_some_and(|email| email.verified)),
        ),
        (Users::EmailKey, Expr::val(email_key)),
        (Users::FirstName, Expr::val(user.first_name.clone())),
        (Users::LastName, Expr::val(user.last_name.clone())),
        (Users::Enabled, Expr::val(user.enabled)),
        (Users::FederationComponentId, Expr::val(federation)),
        (Users::FederationExternalId, Expr::val(external_id)),
        (Users::ServiceAccountClientId, Expr::val(service_account)),
        (Users::Attributes, Expr::val(to_json(&user.attributes)?)),
        (
            Users::RequiredActions,
            Expr::val(to_json(&user.required_actions)?),
        ),
        (Users::RevokedBefore, at(user.revoked_before)),
        (Users::CreatedAt, at(user.created_at)),
    ])
}

async fn require_user(conn: &mut PgConnection, scope: Scope, user: UserId) -> OpResult<()> {
    ensure(
        has_rows::<Users>(conn, by_id::<Users>(scope, uuid(user))).await?,
        || StorageError::not_found(KIND, user),
    )
}

/// A table relating users to what an owner may own for them: role grants or group
/// memberships, by the column of their target.
trait OwnedLink: RealmTable + Copy + Send + Sync + 'static {
    const USER: Self;
    const TARGET: Self;
    const OWNER_IDENTITY_PROVIDER: Self;
    const OWNER_FEDERATION: Self;
}

impl OwnedLink for UserRoleMappings {
    const USER: Self = Self::UserId;
    const TARGET: Self = Self::RoleId;
    const OWNER_IDENTITY_PROVIDER: Self = Self::OwnerIdentityProvider;
    const OWNER_FEDERATION: Self = Self::OwnerFederation;
}

impl OwnedLink for UserGroupMemberships {
    const USER: Self = Self::UserId;
    const TARGET: Self = Self::GroupId;
    const OWNER_IDENTITY_PROVIDER: Self = Self::OwnerIdentityProvider;
    const OWNER_FEDERATION: Self = Self::OwnerFederation;
}

/// The owner columns of `T` with `owner`'s value in its own column and null in the other.
fn owner_fields<T: OwnedLink>(owner: Option<&GrantOwner>) -> [(T, Expr); 2] {
    let (alias, federation) = match owner {
        Some(GrantOwner::IdentityProvider { alias }) => (Some(alias.as_str().to_owned()), None),
        Some(GrantOwner::Federation { provider }) => (None, Some(uuid(*provider))),
        None => (None, None),
    };
    [
        (T::OWNER_IDENTITY_PROVIDER, Expr::val(alias)),
        (T::OWNER_FEDERATION, Expr::val(federation)),
    ]
}

/// The rows of `T` `owner` owns.
fn owned_by<T: OwnedLink>(owner: &GrantOwner) -> Condition {
    let column = match owner {
        GrantOwner::IdentityProvider { alias } => {
            col(T::OWNER_IDENTITY_PROVIDER).eq(alias.as_str())
        }
        GrantOwner::Federation { provider } => col(T::OWNER_FEDERATION).eq(uuid(*provider)),
    };
    Condition::all().add(column)
}

/// `Ok` when `owner` exists in the realm of `scope`.
async fn require_owner(conn: &mut PgConnection, scope: Scope, owner: &GrantOwner) -> OpResult<()> {
    let (exists, kind) = match owner {
        GrantOwner::IdentityProvider { alias } => (
            has_rows::<IdentityProviders>(
                conn,
                scoped::<IdentityProviders>(scope)
                    .add(col(IdentityProviders::Alias).eq(alias.as_str())),
            )
            .await?,
            EntityKind::IdentityProvider,
        ),
        GrantOwner::Federation { provider } => (
            has_rows::<Components>(conn, by_id::<Components>(scope, uuid(*provider))).await?,
            EntityKind::Component,
        ),
    };
    ensure(exists, || {
        StorageError::invalid_reference(KIND, kind, owner_name(owner))
    })
}

fn owner_name(owner: &GrantOwner) -> String {
    match owner {
        GrantOwner::IdentityProvider { alias } => alias.to_string(),
        GrantOwner::Federation { provider } => provider.to_string(),
    }
}

fn role_keys(user: UserId, role: RoleId) -> [(UserRoleMappings, Uuid); 2] {
    [
        (UserRoleMappings::UserId, uuid(user)),
        (UserRoleMappings::RoleId, uuid(role)),
    ]
}

fn membership_keys(user: UserId, group: GroupId) -> [(UserGroupMemberships, Uuid); 2] {
    [
        (UserGroupMemberships::UserId, uuid(user)),
        (UserGroupMemberships::GroupId, uuid(group)),
    ]
}

/// Inserts the row `keys`, owned by `owner`; an existing row loses its owner without one and
/// stays as it is with one.
async fn insert_owned<T: OwnedLink>(
    conn: &mut PgConnection,
    scope: Scope,
    keys: [(T, Uuid); 2],
    owner: Option<&GrantOwner>,
) -> OpResult<()> {
    let columns = [T::TENANT_ID, T::REALM_ID, keys[0].0, keys[1].0];
    let conflict = match owner {
        Some(_) => OnConflict::columns(columns).do_nothing().to_owned(),
        None => OnConflict::columns(columns)
            .update_columns([T::OWNER_IDENTITY_PROVIDER, T::OWNER_FEDERATION])
            .to_owned(),
    };
    insert(
        scope_fields::<T>(scope)
            .into_iter()
            .chain(keys.map(|(column, id)| (column, Expr::val(id))))
            .chain(owner_fields::<T>(owner)),
    )?
    .on_conflict(conflict)
    .run(conn)
    .await?;
    Ok(())
}

impl PgTenantTransaction {
    /// Inserts the row `keys`, owned by `owner`; an existing row loses its owner without one and
    /// stays as it is with one.
    async fn link_owned<T: OwnedLink>(
        &self,
        realm: RealmContext,
        user: UserId,
        keys: [(T, Uuid); 2],
        owner: Option<&GrantOwner>,
    ) -> StorageResult<()> {
        let scope = self.scope(realm, KIND)?;
        self.write(KIND, async |conn| {
            require_user(&mut *conn, scope, user).await?;
            if let Some(owner) = owner {
                require_owner(&mut *conn, scope, owner).await?;
            }
            insert_owned(conn, scope, keys, owner).await
        })
        .await
    }

    /// Deletes the row `keys`; with `owner`, only when it owns the row.
    async fn unlink_owned<T: OwnedLink>(
        &self,
        realm: RealmContext,
        keys: [(T, Uuid); 2],
        owner: Option<&GrantOwner>,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        let target = matching(scope, keys);
        let target = match owner {
            Some(owner) => target.add(owned_by::<T>(owner)),
            None => target,
        };
        self.write(KIND, async |conn| {
            Ok(affected(&delete::<T>(target).run(conn).await?))
        })
        .await
    }

    /// Replaces the rows `owner` owns for `user` by rows for `targets`; rows held otherwise stay.
    async fn replace_owned<T: OwnedLink>(
        &self,
        realm: RealmContext,
        user: UserId,
        owner: &GrantOwner,
        targets: Vec<Uuid>,
    ) -> StorageResult<()> {
        let scope = self.scope(realm, KIND)?;
        self.write(KIND, async |conn| {
            require_user(&mut *conn, scope, user).await?;
            require_owner(&mut *conn, scope, owner).await?;
            delete::<T>(
                matching(scope, [(T::USER, uuid(user))])
                    .add(owned_by::<T>(owner))
                    .add(col(T::TARGET).is_not_in(targets.iter().copied())),
            )
            .run(&mut *conn)
            .await?;
            for target in &targets {
                insert_owned(
                    &mut *conn,
                    scope,
                    [(T::USER, uuid(user)), (T::TARGET, *target)],
                    Some(owner),
                )
                .await?;
            }
            Ok(())
        })
        .await
    }

    async fn user_page(&self, condition: Condition, page: Page) -> StorageResult<Vec<User>> {
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(by_username(), Order::Asc)
                .paged(page)
                .to_owned(),
            user,
        )
        .await
    }
}

#[async_trait]
impl UserRepository for PgTenantTransaction {
    async fn create(&self, user: User) -> StorageResult<User> {
        let scope = self.scope_of(&user)?;
        self.write(KIND, async move |conn| {
            let values = fields(&mut *conn, scope, &user).await?;
            insert(
                [
                    scope_fields::<Users>(scope),
                    vec![(Users::Id, Expr::val(uuid(user.id)))],
                    values,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(user)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: UserId) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(KIND, query(by_id::<Users>(scope, uuid(id))), user)
            .await
    }

    async fn get_by_username(
        &self,
        realm: RealmContext,
        username: &Username,
    ) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<Users>(scope).add(col(Users::Username).eq(username.as_str()));
        self.find_one(KIND, query(condition), user).await
    }

    async fn get_by_email(
        &self,
        realm: RealmContext,
        email: &Email,
    ) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let rows = query(scoped::<Users>(scope).add(col(Users::Email).eq(email.as_str())))
                .limit(AMBIGUITY_PROBE)
                .fetch_all(conn)
                .await?;
            match rows.as_slice() {
                [] => Ok(None),
                [row] => user(row).map(Some),
                _ => Err(StorageError::duplicate(KIND, field::EMAIL, email).into()),
            }
        })
        .await
    }

    async fn get_service_account(
        &self,
        realm: RealmContext,
        client: ClientId,
    ) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        let condition =
            scoped::<Users>(scope).add(col(Users::ServiceAccountClientId).eq(uuid(client)));
        self.find_one(KIND, query(condition), user).await
    }

    async fn get_federated(
        &self,
        realm: RealmContext,
        link: &FederationLink,
    ) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<Users>(scope)
            .add(col(Users::FederationComponentId).eq(uuid(link.provider)))
            .add(col(Users::FederationExternalId).eq(link.external_id.as_str()));
        self.find_one(KIND, query(condition), user).await
    }

    async fn search(
        &self,
        realm: RealmContext,
        query: &UserQuery,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let scope = self.scope(realm, KIND)?;
        let condition =
            filter(scope, query).map_err(|failure| failure.into_storage(KIND, Access::Read))?;
        self.user_page(scoped::<Users>(scope).add(condition), page)
            .await
    }

    async fn count(&self, realm: RealmContext, query: &UserQuery) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        let condition =
            filter(scope, query).map_err(|failure| failure.into_storage(KIND, Access::Read))?;
        self.count_rows(KIND, count::<Users>(scoped::<Users>(scope).add(condition)))
            .await
    }

    async fn update(&self, user: User) -> StorageResult<User> {
        let scope = self.scope_of(&user)?;
        self.write(KIND, async move |conn| {
            let values = fields(&mut *conn, scope, &user).await?;
            let result = update(values, by_id::<Users>(scope, uuid(user.id)))
                .run(conn)
                .await?;
            touched(&result, || StorageError::not_found(KIND, user.id))?;
            Ok(user)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: UserId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Users>(KIND, by_id::<Users>(scope, uuid(id)))
            .await
    }

    async fn grant_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<()> {
        self.link_owned(realm, user, role_keys(user, role), None)
            .await
    }

    async fn grant_role_through(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
        owner: &GrantOwner,
    ) -> StorageResult<()> {
        self.link_owned(realm, user, role_keys(user, role), Some(owner))
            .await
    }

    async fn revoke_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<bool> {
        self.unlink_owned(realm, role_keys(user, role), None).await
    }

    async fn revoke_role_through(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
        owner: &GrantOwner,
    ) -> StorageResult<bool> {
        self.unlink_owned(realm, role_keys(user, role), Some(owner))
            .await
    }

    async fn replace_owned_roles(
        &self,
        realm: RealmContext,
        user: UserId,
        owner: &GrantOwner,
        roles: &BTreeSet<RoleId>,
    ) -> StorageResult<()> {
        self.replace_owned::<UserRoleMappings>(
            realm,
            user,
            owner,
            roles.iter().copied().map(uuid).collect(),
        )
        .await
    }

    async fn role_mappings(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<RoleId>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let rows = select(&[UserRoleMappings::RoleId])
                .cond_where(matching(scope, [(UserRoleMappings::UserId, uuid(user))]))
                .to_owned()
                .fetch_all(conn)
                .await?;
            ids(&rows, UserRoleMappings::RoleId)
        })
        .await
    }

    async fn role_mappings_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<RoleId>>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let rows = select(&[UserRoleMappings::UserId, UserRoleMappings::RoleId])
                .cond_where(
                    scoped::<UserRoleMappings>(scope)
                        .add(col(UserRoleMappings::UserId).is_in(users.iter().copied().map(uuid))),
                )
                .to_owned()
                .fetch_all(conn)
                .await?;
            grouped_ids(&rows, UserRoleMappings::UserId, UserRoleMappings::RoleId)
        })
        .await
    }

    async fn users_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let scope = self.scope(realm, KIND)?;
        let holders = select(&[UserRoleMappings::UserId])
            .cond_where(matching(scope, [(UserRoleMappings::RoleId, uuid(role))]))
            .to_owned();
        self.user_page(
            scoped::<Users>(scope).add(col(Users::Id).in_subquery(holders)),
            page,
        )
        .await
    }

    async fn join_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<()> {
        self.link_owned(realm, user, membership_keys(user, group), None)
            .await
    }

    async fn join_group_through(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
        owner: &GrantOwner,
    ) -> StorageResult<()> {
        self.link_owned(realm, user, membership_keys(user, group), Some(owner))
            .await
    }

    async fn leave_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<bool> {
        self.unlink_owned(realm, membership_keys(user, group), None)
            .await
    }

    async fn leave_group_through(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
        owner: &GrantOwner,
    ) -> StorageResult<bool> {
        self.unlink_owned(realm, membership_keys(user, group), Some(owner))
            .await
    }

    async fn replace_owned_groups(
        &self,
        realm: RealmContext,
        user: UserId,
        owner: &GrantOwner,
        groups: &BTreeSet<GroupId>,
    ) -> StorageResult<()> {
        self.replace_owned::<UserGroupMemberships>(
            realm,
            user,
            owner,
            groups.iter().copied().map(uuid).collect(),
        )
        .await
    }

    async fn memberships_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<GroupId>>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let rows =
                select(&[UserGroupMemberships::UserId, UserGroupMemberships::GroupId])
                    .cond_where(scoped::<UserGroupMemberships>(scope).add(
                        col(UserGroupMemberships::UserId).is_in(users.iter().copied().map(uuid)),
                    ))
                    .to_owned()
                    .fetch_all(conn)
                    .await?;
            grouped_ids(
                &rows,
                UserGroupMemberships::UserId,
                UserGroupMemberships::GroupId,
            )
        })
        .await
    }

    async fn group_memberships(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<GroupId>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let rows = select(&[UserGroupMemberships::GroupId])
                .cond_where(matching(
                    scope,
                    [(UserGroupMemberships::UserId, uuid(user))],
                ))
                .to_owned()
                .fetch_all(conn)
                .await?;
            ids(&rows, UserGroupMemberships::GroupId)
        })
        .await
    }

    async fn group_members(
        &self,
        realm: RealmContext,
        group: GroupId,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let scope = self.scope(realm, KIND)?;
        let members = select(&[UserGroupMemberships::UserId])
            .cond_where(matching(
                scope,
                [(UserGroupMemberships::GroupId, uuid(group))],
            ))
            .to_owned();
        self.user_page(
            scoped::<Users>(scope).add(col(Users::Id).in_subquery(members)),
            page,
        )
        .await
    }
}

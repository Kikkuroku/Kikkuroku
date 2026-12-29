use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    Alias, Attributes, DomainName, EntityKind, IdentityProviderId, MembershipType, Organization,
    OrganizationDomain, OrganizationId, OrganizationMember, OrganizationTheme, RealmContext,
    UserId,
};
use kc_storage::{OrganizationRepository, Page, StorageError, StorageResult, grouped_by};
use sea_query::{Condition, Expr, ExprTrait, Iden, Order, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;
use url::Url;

use crate::error::OpResult;
use crate::rows::{affected, ensure, id, json, parsed, touched, uuid, value};
use crate::schema::{
    OrganizationDomains, OrganizationIdentityProviders, OrganizationMembers, Organizations,
};
use crate::sql::{
    Fields, Paged, Run, among, by_id, byte_order, col, contains_ignoring_case, count, delete,
    has_rows, insert, insert_new, json as to_json, map_of, matching, replace_relation, row_object,
    scope_fields, scoped, select, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::Organization;
const MEMBER: EntityKind = EntityKind::OrganizationMember;

const COLUMNS: [Organizations; 6] = [
    Organizations::TenantId,
    Organizations::RealmId,
    Organizations::Id,
    Organizations::Name,
    Organizations::Alias,
    Organizations::Settings,
];

const DOMAIN_COLUMNS: [OrganizationDomains; 4] = [
    OrganizationDomains::Domain,
    OrganizationDomains::Verified,
    OrganizationDomains::IdentityProviderId,
    OrganizationDomains::AutoRedirect,
];

const LINK_COLUMNS: [OrganizationIdentityProviders; 3] = [
    OrganizationIdentityProviders::IdentityProviderId,
    OrganizationIdentityProviders::AutoMembership,
    OrganizationIdentityProviders::MembershipType,
];

const MEMBER_COLUMNS: [OrganizationMembers; 4] = [
    OrganizationMembers::OrganizationId,
    OrganizationMembers::UserId,
    OrganizationMembers::MembershipType,
    OrganizationMembers::Admin,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    Domains,
    IdentityProviders,
}

#[derive(Serialize, Deserialize)]
struct Settings {
    enabled: bool,
    description: Option<String>,
    redirect_url: Option<Url>,
    attributes: Attributes,
    #[serde(default)]
    theme: OrganizationTheme,
}

impl From<&Organization> for Settings {
    fn from(organization: &Organization) -> Self {
        Self {
            enabled: organization.enabled,
            description: organization.description.clone(),
            redirect_url: organization.redirect_url.clone(),
            attributes: organization.attributes.clone(),
            theme: organization.theme.clone(),
        }
    }
}

/// An `organization_domains` row as [`row_object`] renders it.
#[derive(Deserialize)]
struct DomainRow {
    verified: bool,
    identity_provider_id: Option<IdentityProviderId>,
    auto_redirect: bool,
}

impl From<DomainRow> for OrganizationDomain {
    fn from(row: DomainRow) -> Self {
        Self {
            verified: row.verified,
            identity_provider: row.identity_provider_id,
            auto_redirect: row.auto_redirect,
        }
    }
}

fn organization(row: &PgRow) -> OpResult<Organization> {
    let settings: Settings = json(row, Organizations::Settings)?;
    let domains: BTreeMap<DomainName, DomainRow> = json(row, Computed::Domains)?;
    Ok(Organization {
        id: id(row, Organizations::Id)?,
        tenant_id: id(row, Organizations::TenantId)?,
        realm_id: id(row, Organizations::RealmId)?,
        name: value(row, Organizations::Name)?,
        alias: parsed(row, Organizations::Alias)?,
        enabled: settings.enabled,
        description: settings.description,
        redirect_url: settings.redirect_url,
        attributes: settings.attributes,
        domains: domains
            .into_iter()
            .map(|(domain, row)| (domain, row.into()))
            .collect(),
        identity_providers: json(row, Computed::IdentityProviders)?,
        theme: settings.theme,
    })
}

fn fields(organization: &Organization) -> OpResult<Fields<Organizations>> {
    Ok(vec![
        (Organizations::Name, Expr::val(organization.name.as_str())),
        (Organizations::Alias, Expr::val(organization.alias.as_str())),
        (
            Organizations::Settings,
            Expr::val(to_json(&Settings::from(organization))?),
        ),
    ])
}

fn query(condition: Condition) -> SelectStatement {
    let [domain, domain_fields @ ..] = DOMAIN_COLUMNS;
    let [provider, link_fields @ ..] = LINK_COLUMNS;
    select(&COLUMNS)
        .expr_as(
            map_of::<OrganizationDomains, Organizations>(
                domain,
                row_object(domain_fields),
                OrganizationDomains::OrganizationId,
            ),
            Computed::Domains,
        )
        .expr_as(
            map_of::<OrganizationIdentityProviders, Organizations>(
                provider,
                row_object(link_fields),
                OrganizationIdentityProviders::OrganizationId,
            ),
            Computed::IdentityProviders,
        )
        .cond_where(condition)
        .to_owned()
}

async fn replace_relations(
    conn: &mut PgConnection,
    scope: Scope,
    organization: &Organization,
) -> OpResult<()> {
    replace_relation(
        &mut *conn,
        scope,
        &[(OrganizationDomains::OrganizationId, uuid(organization.id))],
        &DOMAIN_COLUMNS,
        organization.domains.iter().map(|(name, domain)| {
            vec![
                Expr::val(name.as_str()),
                Expr::val(domain.verified),
                Expr::val(domain.identity_provider.map(uuid)),
                Expr::val(domain.auto_redirect),
            ]
        }),
    )
    .await?;
    replace_relation(
        conn,
        scope,
        &[(
            OrganizationIdentityProviders::OrganizationId,
            uuid(organization.id),
        )],
        &LINK_COLUMNS,
        organization
            .identity_providers
            .iter()
            .map(|(provider, link)| {
                Ok(vec![
                    Expr::val(uuid(*provider)),
                    Expr::val(link.auto_membership),
                    Expr::val(to_json(&link.membership_type)?),
                ])
            })
            .collect::<OpResult<Vec<_>>>()?,
    )
    .await
}

fn members_of(scope: Scope, organization: OrganizationId) -> Condition {
    matching(
        scope,
        [(OrganizationMembers::OrganizationId, uuid(organization))],
    )
}

fn membership_of(scope: Scope, organization: OrganizationId, user: UserId) -> Condition {
    members_of(scope, organization).add(col(OrganizationMembers::UserId).eq(uuid(user)))
}

fn member(row: &PgRow) -> OpResult<OrganizationMember> {
    Ok(OrganizationMember {
        organization_id: id(row, OrganizationMembers::OrganizationId)?,
        user_id: id(row, OrganizationMembers::UserId)?,
        membership_type: json(row, OrganizationMembers::MembershipType)?,
        admin: json(row, OrganizationMembers::Admin)?,
    })
}

#[async_trait]
impl OrganizationRepository for PgTenantTransaction {
    async fn create(&self, organization: Organization) -> StorageResult<Organization> {
        let scope = self.scope_of(&organization)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Organizations>(scope),
                    vec![(Organizations::Id, Expr::val(uuid(organization.id)))],
                    fields(&organization)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_relations(conn, scope, &organization).await?;
            Ok(organization)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: OrganizationId,
    ) -> StorageResult<Option<Organization>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            query(by_id::<Organizations>(scope, uuid(id))),
            organization,
        )
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<Organization>> {
        let scope = self.scope(realm, KIND)?;
        let condition =
            scoped::<Organizations>(scope).add(col(Organizations::Alias).eq(alias.as_str()));
        self.find_one(KIND, query(condition), organization).await
    }

    async fn get_by_domain(
        &self,
        realm: RealmContext,
        domain: &DomainName,
    ) -> StorageResult<Option<Organization>> {
        let scope = self.scope(realm, KIND)?;
        let owner = select(&[OrganizationDomains::OrganizationId])
            .cond_where(
                scoped::<OrganizationDomains>(scope)
                    .add(col(OrganizationDomains::Domain).eq(domain.as_str())),
            )
            .to_owned();
        let condition =
            scoped::<Organizations>(scope).add(col(Organizations::Id).in_subquery(owner));
        self.find_one(KIND, query(condition), organization).await
    }

    async fn linked_to(
        &self,
        realm: RealmContext,
        provider: IdentityProviderId,
    ) -> StorageResult<Vec<Organization>> {
        let scope = self.scope(realm, KIND)?;
        let linking = select(&[OrganizationIdentityProviders::OrganizationId])
            .cond_where(matching(
                scope,
                [(
                    OrganizationIdentityProviders::IdentityProviderId,
                    uuid(provider),
                )],
            ))
            .to_owned();
        let condition =
            scoped::<Organizations>(scope).add(col(Organizations::Id).in_subquery(linking));
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(byte_order(col(Organizations::Name)), Order::Asc)
                .to_owned(),
            organization,
        )
        .await
    }

    async fn search(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Organization>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<Organizations>(scope).add_option(search.map(|needle| {
            Condition::any()
                .add(contains_ignoring_case(col(Organizations::Name), needle))
                .add(contains_ignoring_case(col(Organizations::Alias), needle))
        }));
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(byte_order(col(Organizations::Name)), Order::Asc)
                .paged(page)
                .to_owned(),
            organization,
        )
        .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.count_rows(KIND, count::<Organizations>(scoped::<Organizations>(scope)))
            .await
    }

    async fn update(&self, organization: Organization) -> StorageResult<Organization> {
        let scope = self.scope_of(&organization)?;
        self.write(KIND, async move |conn| {
            let result = update(
                fields(&organization)?,
                by_id::<Organizations>(scope, uuid(organization.id)),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, organization.id))?;
            replace_relations(conn, scope, &organization).await?;
            Ok(organization)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: OrganizationId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Organizations>(KIND, by_id::<Organizations>(scope, uuid(id)))
            .await
    }

    async fn add_member(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
        membership_type: MembershipType,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, MEMBER)?;
        self.write(MEMBER, async |conn| {
            ensure(
                has_rows::<Organizations>(
                    &mut *conn,
                    by_id::<Organizations>(scope, uuid(organization)),
                )
                .await?,
                || StorageError::not_found(KIND, organization),
            )?;
            let result = insert_new(
                [
                    scope_fields::<OrganizationMembers>(scope),
                    vec![
                        (
                            OrganizationMembers::OrganizationId,
                            Expr::val(uuid(organization)),
                        ),
                        (OrganizationMembers::UserId, Expr::val(uuid(user))),
                        (
                            OrganizationMembers::MembershipType,
                            Expr::val(to_json(&membership_type)?),
                        ),
                    ],
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(affected(&result))
        })
        .await
    }

    async fn remove_member(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, MEMBER)?;
        self.write(MEMBER, async |conn| {
            Ok(affected(
                &delete::<OrganizationMembers>(membership_of(scope, organization, user))
                    .run(conn)
                    .await?,
            ))
        })
        .await
    }

    async fn membership(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<Option<OrganizationMember>> {
        let scope = self.scope(realm, MEMBER)?;
        self.find_one(
            MEMBER,
            select(&MEMBER_COLUMNS)
                .cond_where(membership_of(scope, organization, user))
                .to_owned(),
            member,
        )
        .await
    }

    async fn update_member(
        &self,
        realm: RealmContext,
        member: OrganizationMember,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, MEMBER)?;
        self.write(MEMBER, async move |conn| {
            let fields = vec![
                (
                    OrganizationMembers::MembershipType,
                    Expr::val(to_json(&member.membership_type)?),
                ),
                (
                    OrganizationMembers::Admin,
                    Expr::val(to_json(&member.admin)?),
                ),
            ];
            let target = membership_of(scope, member.organization_id, member.user_id);
            Ok(affected(&update(fields, target).run(conn).await?))
        })
        .await
    }

    async fn members(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        page: Page,
    ) -> StorageResult<Vec<OrganizationMember>> {
        let scope = self.scope(realm, MEMBER)?;
        self.find_all(
            MEMBER,
            select(&MEMBER_COLUMNS)
                .cond_where(members_of(scope, organization))
                .order_by(
                    (OrganizationMembers::Table, OrganizationMembers::UserId),
                    Order::Asc,
                )
                .paged(page)
                .to_owned(),
            member,
        )
        .await
    }

    async fn memberships_of(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<OrganizationMember>> {
        let scope = self.scope(realm, MEMBER)?;
        let found = by_organization(matching(scope, [(OrganizationMembers::UserId, uuid(user))]));
        self.find_all(MEMBER, found, member).await
    }

    async fn memberships_of_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<OrganizationMember>>> {
        let scope = self.scope(realm, MEMBER)?;
        let found = by_organization(among(scope, OrganizationMembers::UserId, users));
        let memberships = self.find_all(MEMBER, found, member).await?;
        Ok(grouped_by(memberships, |member| member.user_id))
    }
}

fn by_organization(condition: Condition) -> SelectStatement {
    select(&MEMBER_COLUMNS)
        .cond_where(condition)
        .order_by(
            (
                OrganizationMembers::Table,
                OrganizationMembers::OrganizationId,
            ),
            Order::Asc,
        )
        .to_owned()
}

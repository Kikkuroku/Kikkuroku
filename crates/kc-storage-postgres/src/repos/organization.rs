use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{
    Alias, Attributes, DomainName, EntityKind, MembershipType, Organization, OrganizationId,
    OrganizationMember, RealmContext, UserId,
};
use kc_storage::{OrganizationRepository, Page, StorageError, StorageResult};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, Row};
use url::Url;
use uuid::Uuid;

use super::replace_relation;
use crate::error::OpResult;
use crate::rows::{count, ensure, id, json, limit, offset, parsed, touched, uuid};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::Organization;
const MEMBER: EntityKind = EntityKind::OrganizationMember;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT o.tenant_id, o.realm_id, o.id, o.name, o.alias, o.settings, \
                    COALESCE((SELECT jsonb_object_agg(d.domain, jsonb_build_object( \
                                  'verified', d.verified, \
                                  'identity_provider', d.identity_provider_id, \
                                  'auto_redirect', d.auto_redirect)) \
                              FROM organization_domains d \
                              WHERE d.tenant_id = o.tenant_id AND d.realm_id = o.realm_id \
                                AND d.organization_id = o.id), '{}') AS domains, \
                    COALESCE((SELECT jsonb_object_agg(l.identity_provider_id, jsonb_build_object( \
                                  'auto_membership', l.auto_membership, \
                                  'membership_type', l.membership_type)) \
                              FROM organization_identity_providers l \
                              WHERE l.tenant_id = o.tenant_id AND l.realm_id = o.realm_id \
                                AND l.organization_id = o.id), '{}') AS identity_providers \
             FROM organizations o WHERE o.tenant_id = $1 AND o.realm_id = $2 ",
            $tail
        )
    };
}

const DOMAINS: (&str, &str) = (
    "DELETE FROM organization_domains WHERE tenant_id = $1 AND realm_id = $2 AND organization_id = $3",
    "INSERT INTO organization_domains \
     (tenant_id, realm_id, organization_id, domain, verified, identity_provider_id, auto_redirect) \
     SELECT $1, $2, $3, key, (value->>'verified')::boolean, (value->>'identity_provider')::uuid, \
            (value->>'auto_redirect')::boolean \
     FROM jsonb_each($4)",
);

const IDENTITY_PROVIDERS: (&str, &str) = (
    "DELETE FROM organization_identity_providers WHERE tenant_id = $1 AND realm_id = $2 AND organization_id = $3",
    "INSERT INTO organization_identity_providers \
     (tenant_id, realm_id, organization_id, identity_provider_id, auto_membership, membership_type) \
     SELECT $1, $2, $3, key::uuid, (value->>'auto_membership')::boolean, value->'membership_type' \
     FROM jsonb_each($4)",
);

#[derive(Serialize, Deserialize)]
struct Settings {
    enabled: bool,
    description: Option<String>,
    redirect_url: Option<Url>,
    attributes: Attributes,
}

impl From<&Organization> for Settings {
    fn from(organization: &Organization) -> Self {
        Self {
            enabled: organization.enabled,
            description: organization.description.clone(),
            redirect_url: organization.redirect_url.clone(),
            attributes: organization.attributes.clone(),
        }
    }
}

fn organization(row: &PgRow) -> OpResult<Organization> {
    let settings: Settings = json(row, "settings")?;
    Ok(Organization {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        name: row.try_get("name")?,
        alias: parsed(row, "alias")?,
        enabled: settings.enabled,
        description: settings.description,
        redirect_url: settings.redirect_url,
        attributes: settings.attributes,
        domains: json(row, "domains")?,
        identity_providers: json(row, "identity_providers")?,
    })
}

async fn replace_relations(
    conn: &mut PgConnection,
    scope: Scope,
    organization: &Organization,
) -> OpResult<()> {
    replace_relation(
        conn,
        DOMAINS,
        scope,
        uuid(organization.id),
        &organization.domains,
    )
    .await?;
    replace_relation(
        conn,
        IDENTITY_PROVIDERS,
        scope,
        uuid(organization.id),
        &organization.identity_providers,
    )
    .await
}

async fn require_organization(
    conn: &mut PgConnection,
    scope: Scope,
    organization: OrganizationId,
) -> OpResult<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organizations WHERE tenant_id = $1 AND realm_id = $2 AND id = $3)",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .bind(uuid(organization))
    .fetch_one(&mut *conn)
    .await?;
    ensure(exists, || StorageError::not_found(KIND, organization))
}

#[async_trait]
impl OrganizationRepository for PgTenantTransaction {
    async fn create(&self, organization: Organization) -> StorageResult<Organization> {
        let scope = self.scope_of(&organization)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO organizations (tenant_id, realm_id, id, name, alias, settings) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(organization.id))
            .bind(organization.name.as_str())
            .bind(organization.alias.as_str())
            .bind(Json(Settings::from(&organization)))
            .execute(&mut *conn)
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
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND o.id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(organization)
                .transpose()
        })
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<Organization>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND o.alias = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(alias.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(organization)
                .transpose()
        })
        .await
    }

    async fn get_by_domain(
        &self,
        realm: RealmContext,
        domain: &DomainName,
    ) -> StorageResult<Option<Organization>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                "AND o.id = (SELECT organization_id FROM organization_domains \
                             WHERE tenant_id = $1 AND realm_id = $2 AND domain = $3)"
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(domain.as_str())
            .fetch_optional(conn)
            .await?
            .as_ref()
            .map(organization)
            .transpose()
        })
        .await
    }

    async fn search(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Organization>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND ($3::text IS NULL
                        OR strpos(lower(o.name), lower($3)) > 0
                        OR strpos(lower(o.alias), lower($3)) > 0)
                   ORDER BY o.name COLLATE "C" LIMIT $4 OFFSET $5"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(search)
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(organization)
            .collect()
        })
        .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let row = sqlx::query(
                "SELECT count(*) FROM organizations WHERE tenant_id = $1 AND realm_id = $2",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .fetch_one(conn)
            .await?;
            count(&row)
        })
        .await
    }

    async fn update(&self, organization: Organization) -> StorageResult<Organization> {
        let scope = self.scope_of(&organization)?;
        self.write(KIND, async move |conn| {
            let result = sqlx::query(
                "UPDATE organizations SET name = $4, alias = $5, settings = $6 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(organization.id))
            .bind(organization.name.as_str())
            .bind(organization.alias.as_str())
            .bind(Json(Settings::from(&organization)))
            .execute(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, organization.id))?;
            replace_relations(conn, scope, &organization).await?;
            Ok(organization)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: OrganizationId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM organizations WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(id))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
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
            require_organization(conn, scope, organization).await?;
            let result = sqlx::query(
                "INSERT INTO organization_members (tenant_id, realm_id, organization_id, user_id, membership_type) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(organization))
            .bind(uuid(user))
            .bind(Json(membership_type))
            .execute(&mut *conn)
            .await?;
            Ok(result.rows_affected() > 0)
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
            let result = sqlx::query(
                "DELETE FROM organization_members \
                 WHERE tenant_id = $1 AND realm_id = $2 AND organization_id = $3 AND user_id = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(organization))
            .bind(uuid(user))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }

    async fn membership(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<Option<MembershipType>> {
        let scope = self.scope(realm, MEMBER)?;
        self.read(MEMBER, async |conn| {
            let membership: Option<Json<MembershipType>> = sqlx::query_scalar(
                "SELECT membership_type FROM organization_members \
                 WHERE tenant_id = $1 AND realm_id = $2 AND organization_id = $3 AND user_id = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(organization))
            .bind(uuid(user))
            .fetch_optional(conn)
            .await?;
            Ok(membership.map(|Json(membership)| membership))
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
        self.read(MEMBER, async |conn| {
            sqlx::query(
                "SELECT organization_id, user_id, membership_type FROM organization_members \
                 WHERE tenant_id = $1 AND realm_id = $2 AND organization_id = $3 \
                 ORDER BY user_id LIMIT $4 OFFSET $5",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(organization))
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(|row| {
                Ok(OrganizationMember {
                    organization_id: id(row, "organization_id")?,
                    user_id: id(row, "user_id")?,
                    membership_type: json(row, "membership_type")?,
                })
            })
            .collect()
        })
        .await
    }

    async fn organizations_of(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<OrganizationId>> {
        let scope = self.scope(realm, MEMBER)?;
        self.read(MEMBER, async |conn| {
            let organizations: Vec<Uuid> = sqlx::query_scalar(
                "SELECT organization_id FROM organization_members WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .fetch_all(conn)
            .await?;
            Ok(organizations.into_iter().map(OrganizationId::from).collect())
        })
        .await
    }
}

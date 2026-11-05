use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{EntityKind, ImageDigest, ImageOwner, OrganizationId, RealmContext, ThemeImage};
use kc_storage::{StorageResult, ThemeImageRepository};
use sea_query::{Condition, Expr, ExprTrait};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, json, optional_id, parsed, uuid, value};
use crate::schema::ThemeImages;
use crate::sql::{Run, col, delete, insert_new, json as to_json, scope_fields, scoped, select};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::ThemeImage;

const COLUMNS: [ThemeImages; 6] = [
    ThemeImages::TenantId,
    ThemeImages::RealmId,
    ThemeImages::OrganizationId,
    ThemeImages::Digest,
    ThemeImages::ImageType,
    ThemeImages::Content,
];

fn image(row: &PgRow) -> OpResult<ThemeImage> {
    let organization: Option<OrganizationId> = optional_id(row, ThemeImages::OrganizationId)?;
    Ok(ThemeImage {
        tenant_id: id(row, ThemeImages::TenantId)?,
        realm_id: id(row, ThemeImages::RealmId)?,
        owner: organization.map_or(ImageOwner::Realm, ImageOwner::Organization),
        digest: parsed(row, ThemeImages::Digest)?,
        image_type: json(row, ThemeImages::ImageType)?,
        content: value(row, ThemeImages::Content)?,
    })
}

/// The organization owning an image of `owner`, none for the realm.
fn organization_of(owner: ImageOwner) -> Option<OrganizationId> {
    match owner {
        ImageOwner::Realm => None,
        ImageOwner::Organization(organization) => Some(organization),
    }
}

/// The images of `owner` in `scope`.
fn owned_by(scope: Scope, owner: ImageOwner) -> Condition {
    let column = col(ThemeImages::OrganizationId);
    scoped::<ThemeImages>(scope).add(match organization_of(owner) {
        Some(organization) => column.eq(uuid(organization)),
        None => column.is_null(),
    })
}

#[async_trait]
impl ThemeImageRepository for PgTenantTransaction {
    async fn put(&self, image: ThemeImage) -> StorageResult<()> {
        let scope = self.scope_of(&image)?;
        self.write(KIND, async move |conn| {
            insert_new(
                [
                    scope_fields::<ThemeImages>(scope),
                    vec![
                        (
                            ThemeImages::OrganizationId,
                            Expr::val(organization_of(image.owner).map(uuid)),
                        ),
                        (ThemeImages::Digest, Expr::val(image.digest.as_str())),
                        (
                            ThemeImages::ImageType,
                            Expr::val(to_json(&image.image_type)?),
                        ),
                        (ThemeImages::Content, Expr::val(image.content)),
                    ],
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(())
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        owner: ImageOwner,
        digest: &ImageDigest,
    ) -> StorageResult<Option<ThemeImage>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            select(&COLUMNS)
                .cond_where(
                    owned_by(scope, owner).add(col(ThemeImages::Digest).eq(digest.as_str())),
                )
                .to_owned(),
            image,
        )
        .await
    }

    async fn retain(
        &self,
        realm: RealmContext,
        owner: ImageOwner,
        kept: &BTreeSet<ImageDigest>,
    ) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        let kept: Vec<String> = kept
            .iter()
            .map(|digest| digest.as_str().to_owned())
            .collect();
        self.write(KIND, async move |conn| {
            let result = delete::<ThemeImages>(
                owned_by(scope, owner).add(col(ThemeImages::Digest).is_not_in(kept)),
            )
            .run(conn)
            .await?;
            Ok(result.rows_affected())
        })
        .await
    }
}

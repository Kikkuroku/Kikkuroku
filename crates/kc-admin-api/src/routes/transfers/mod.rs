mod exports;
mod imports;

use schemars::JsonSchema;
use serde::Deserialize;

use super::{realm_route, tenant_route};
use crate::api::{Api, DOCUMENTS, Doc, get, post};
use crate::paging::{CursorPage, CursorParams};
use crate::transfer::{
    ExportOptions, ImportPolicy, ImportReport, ImportStrategy, Pruning, RealmDocument, Run,
    Secrets, UserDocument, Users,
};
use crate::vocabulary::{segment, tag};

use self::exports::{UserExportParams, export_document, export_users};
use self::imports::{import, import_realm};

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct NewRealmOptions {
    #[serde(default)]
    strategy: ImportStrategy,
    /// Plan the import without keeping anything.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ImportOptions {
    #[serde(default)]
    strategy: ImportStrategy,
    /// Delete the client scopes, realm roles, clients, client roles, groups, policies,
    /// permissions and components earlier imports created and the document leaves out.
    #[serde(default)]
    prune: bool,
    /// Plan the import without keeping anything.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExportParams {
    /// Include the realm's local users with their roles and group memberships. Refused when
    /// the realm holds more than 500 users: read those page by page from `document/users`.
    #[serde(default)]
    users: bool,
    /// Include the hashes of client secrets and, with users, of passwords, and the secrets of
    /// identity providers and the secret settings of components in plain text.
    #[serde(default)]
    secrets: bool,
}

pub(super) fn routes() -> Api {
    Api::new(tag::REALMS)
        .route(
            &tenant_route(&[segment::REALM_IMPORTS]),
            post(
                import_realm,
                Doc::new(
                    "Create a realm from a realm document in one transaction; a dry run keeps \
                     nothing",
                )
                .query::<NewRealmOptions>()
                .body_in::<RealmDocument>(DOCUMENTS)
                .created::<ImportReport>()
                .ok::<ImportReport>(),
            ),
        )
        .route(
            &realm_route(&[segment::IMPORTS]),
            post(
                import,
                Doc::new(
                    "Import a realm document into the realm in one transaction; a dry run keeps \
                     nothing",
                )
                .query::<ImportOptions>()
                .body_in::<RealmDocument>(DOCUMENTS)
                .ok::<ImportReport>(),
            ),
        )
        .route(
            &realm_route(&[segment::DOCUMENT]),
            get(
                export_document,
                Doc::new(
                    "The realm as a realm document; the blueprint's entities only once changed",
                )
                .query::<ExportParams>()
                .ok_in::<RealmDocument>(DOCUMENTS),
            ),
        )
        .route(
            &realm_route(&[segment::DOCUMENT, segment::USERS]),
            get(
                export_users,
                Doc::new(
                    "One page of the realm's local users as user documents, by username; a page \
                     may hold fewer users than max",
                )
                .query::<UserExportParams>()
                .query::<CursorParams>()
                .ok_in::<CursorPage<UserDocument>>(DOCUMENTS),
            ),
        )
}

impl ExportParams {
    pub(super) fn options(&self) -> ExportOptions {
        ExportOptions {
            users: if self.users {
                Users::Included
            } else {
                Users::Omitted
            },
            secrets: if self.secrets {
                Secrets::Included
            } else {
                Secrets::Omitted
            },
        }
    }
}

impl ImportOptions {
    pub(super) fn policy(&self) -> ImportPolicy {
        ImportPolicy {
            strategy: self.strategy,
            pruning: if self.prune {
                Pruning::DeleteImported
            } else {
                Pruning::Keep
            },
        }
    }

    pub(super) fn run(&self) -> Run {
        if self.dry_run {
            Run::DryRun
        } else {
            Run::Write
        }
    }
}

impl NewRealmOptions {
    pub(super) fn run(&self) -> Run {
        if self.dry_run {
            Run::DryRun
        } else {
            Run::Write
        }
    }
}

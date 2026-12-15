//! Realm documents (M9): a versioned format whose entities refer to each other by natural keys.
//! An import reads a [`Snapshot`] of the realm, plans the changes with the pure [`plan`] and
//! performs them with [`apply`] in the caller's transaction.

mod apply;
mod batch;
mod components;
mod document;
mod export;
mod format;
mod plan;
mod prepare;
mod run;
mod schema;
mod size;
mod snapshot;
mod tenant;

use schemars::JsonSchema;
use serde::Serialize;

pub use self::apply::{Target, apply};
pub use self::batch::USERS_PER_IMPORT;
pub(crate) use self::batch::tenant_within_one_import;
pub use self::document::{
    AuthorizationDocument, ClientAuthenticationDocument, ClientDocument, ClientScopeDocument,
    ExtensionModuleDocument, FederatedIdentityDocument, FormatVersion, GrantDocument,
    GroupDocument, GroupTargetsDocument, HashedPassword, HashedSecret, IdentityProviderDocument,
    IdpMapperDocument, MapperDocument, MembershipDocument, ModuleBytes, OrganizationDocument,
    OrganizationDomainDocument, PasswordDocument, PermissionDocument, PlainPassword,
    PolicyDocument, ProtectsDocument, ProviderAuthenticationDocument, RealmDocument,
    ResourceDocument, ResourcePermissionDocument, ResourceScopeDocument, RoleDocument, RoleRef,
    RoleRefs, RuleDocument, SecretDocument, SelectionDocument, SettingsDocument, TenantDocument,
    UserDocument,
};
pub use self::export::{
    Contents, DanglingReference, ExportOptions, Secrets, ServerContents, UserContents,
    UserExporter, Users, export, users_after,
};
pub use self::format::{DocumentError, DocumentFormat};
pub use self::plan::{Entries, Entry, ImportPolicy, ImportStrategy, Plan, Pruning, Step, plan};
pub use self::prepare::{tenant_with_hashed_passwords, with_hashed_passwords};
pub use self::run::{ImportRun, Imported, Run, export_realm, import_into, import_new};
pub use self::schema::document_schema;
pub use self::size::{ENTITIES_PER_IMPORT, PLAIN_PASSWORDS_PER_IMPORT, USERS_PER_EXPORT};
pub(crate) use self::size::{within_one_export, within_one_import};
pub use self::snapshot::{
    GroupPath, RoleKey, ServerSnapshot, ServiceAccount, Snapshot, group_paths,
};
pub use self::tenant::{TenantImport, TenantImportReport, export_tenant, import_tenant};
use crate::representation::RealmRepresentation;

/// What an import did, or would do in a dry run.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub realm: RealmRepresentation,
    pub dry_run: bool,
    #[serde(flatten)]
    pub entries: Entries,
}

impl ImportReport {
    pub fn of(plan: &Plan, dry_run: bool) -> Self {
        Self {
            realm: RealmRepresentation::from(&plan.realm),
            dry_run,
            entries: plan.entries.clone(),
        }
    }
}

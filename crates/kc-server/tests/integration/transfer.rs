use std::path::{Path, PathBuf};

use kc_admin_api::transfer::{
    DocumentFormat, ExportOptions, ImportStrategy, RealmDocument, Run, TenantDocument,
    USERS_PER_IMPORT,
};
use kc_model::{RealmName, RoleContainer, TenantId, Timestamp};
use kc_server::ServerConfig;
use kc_server::bootstrap::bootstrap;
use kc_server::config::{ExistingRealms, ImportConfig};
use kc_server::transfer::{
    Existing, ImportMode, ImportProviders, Outcome, Overwrite, TransferError, export_document,
    export_tenant_document, import_directory, import_document, import_tenant_document,
    read_document, write_document,
};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};
use tokio::fs;

const SHOP: &str = "shop";
const OUTLET: &str = "outlet";
const READER: &str = "reader";
const WRITER: &str = "writer";
const SHOP_FILE: &str = "shop.json";
const HIDDEN_FILE: &str = ".shop.json";
const NOTES_FILE: &str = "notes.txt";
const HIDDEN_DIRECTORY: &str = "..data";
const NOWHERE: &str = "nowhere";
const MOVED: &str = "moved";
const SHOP_YAML_FILE: &str = "shop.yaml";
const OUTLET_YAML_FILE: &str = "outlet.yml";
/// The example documents of `deploy/import`, one directory per tenant.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/import");

fn document(realm: &str, role: &str) -> Value {
    json!({"version": 1, "realm": {"name": realm}, "roles": [{"name": role}]})
}

/// A store with the system tenant, and an empty import directory.
struct Setup {
    store: MemoryStore,
    config: ServerConfig,
    directory: PathBuf,
}

impl Setup {
    async fn new() -> Self {
        let store = MemoryStore::new();
        let config = ServerConfig::default();
        bootstrap(
            &store,
            &config.tenancy.system_tenant,
            &config.bootstrap,
            Timestamp::now(),
        )
        .await
        .unwrap();
        let directory = std::env::temp_dir().join(TenantId::generate().to_string());
        fs::create_dir_all(directory.join(config.tenancy.system_tenant.as_str()))
            .await
            .unwrap();
        Self {
            store,
            config,
            directory,
        }
    }

    fn tenant(&self) -> &str {
        self.config.tenancy.system_tenant.as_str()
    }

    fn in_tenant(&self, file: &str) -> PathBuf {
        self.directory.join(self.tenant()).join(file)
    }

    async fn write(&self, path: &Path, contents: &Value) {
        fs::write(path, serde_json::to_vec(contents).unwrap())
            .await
            .unwrap();
    }

    async fn import(&self, existing: ExistingRealms) -> Vec<(String, Outcome)> {
        self.import_from(&self.directory, existing).await
    }

    async fn import_from(
        &self,
        directory: &Path,
        existing: ExistingRealms,
    ) -> Vec<(String, Outcome)> {
        let config = ImportConfig {
            directory: Some(directory.to_owned()),
            existing,
        };
        import_directory(
            &self.store,
            &config,
            &ImportProviders::default(),
            Timestamp::now(),
        )
        .await
        .unwrap()
    }

    async fn has_role(&self, realm: &str, role: &str) -> bool {
        let tenant = self
            .store
            .begin_system()
            .await
            .unwrap()
            .tenants()
            .get_by_name(&self.config.tenancy.system_tenant)
            .await
            .unwrap()
            .unwrap();
        let tx = self.store.begin(tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get_by_name(&realm.parse::<RealmName>().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.roles()
            .get_by_name(
                realm.context(),
                RoleContainer::Realm,
                &role.parse().unwrap(),
            )
            .await
            .unwrap()
            .is_some()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.directory));
    }
}

#[tokio::test]
async fn startup_imports_create_realms_and_skip_or_converge_existing_ones() {
    let setup = Setup::new().await;
    setup
        .write(&setup.in_tenant(SHOP_FILE), &document(SHOP, READER))
        .await;
    setup
        .write(&setup.in_tenant(HIDDEN_FILE), &document(OUTLET, READER))
        .await;
    setup
        .write(&setup.in_tenant(NOTES_FILE), &document(OUTLET, READER))
        .await;
    fs::create_dir_all(setup.directory.join(HIDDEN_DIRECTORY))
        .await
        .unwrap();

    let first = setup.import(ExistingRealms::Skip).await;
    assert!(
        matches!(first.as_slice(), [(_, Outcome::Imported(_))]),
        "{first:?}"
    );
    assert!(setup.has_role(SHOP, READER).await);

    setup
        .write(&setup.in_tenant(SHOP_FILE), &document(SHOP, WRITER))
        .await;
    let again = setup.import(ExistingRealms::Skip).await;
    assert!(
        matches!(again.as_slice(), [(_, Outcome::Skipped(_))]),
        "{again:?}"
    );
    assert!(!setup.has_role(SHOP, WRITER).await);

    let converged = setup.import(ExistingRealms::Converge).await;
    assert!(matches!(converged.as_slice(), [(_, Outcome::Imported(_))]));
    assert!(setup.has_role(SHOP, WRITER).await);
    assert!(
        !setup.has_role(SHOP, READER).await,
        "what earlier imports created and the document leaves out is deleted"
    );
}

#[tokio::test]
async fn exported_documents_import_as_equal_realms() {
    let setup = Setup::new().await;
    setup
        .write(&setup.in_tenant(SHOP_FILE), &document(SHOP, READER))
        .await;
    setup.import(ExistingRealms::Skip).await;
    let export = |realm: &'static str| {
        export_document(
            &setup.store,
            &setup.config,
            setup.tenant(),
            realm,
            ExportOptions::default(),
        )
    };
    let exported = export(SHOP).await.unwrap();
    let renamed: RealmDocument = serde_json::from_value({
        let mut value = serde_json::to_value(&exported).unwrap();
        value["realm"]["name"] = json!(OUTLET);
        value
    })
    .unwrap();
    let mode = ImportMode {
        existing: Existing::Skip,
        strategy: ImportStrategy::Fail,
        run: Run::Write,
    };
    let imported = import_document(
        &setup.store,
        setup.tenant(),
        &renamed,
        mode,
        &ImportProviders::default(),
        Timestamp::now(),
    )
    .await
    .unwrap();
    assert!(matches!(imported, Outcome::Imported(_)));
    let again = export(OUTLET).await.unwrap();
    assert_eq!(
        serde_json::to_value(&again).unwrap()["roles"],
        serde_json::to_value(&exported).unwrap()["roles"]
    );

    let dry = ImportMode {
        run: Run::DryRun,
        ..mode
    };
    let unknown = import_document(
        &setup.store,
        NOWHERE,
        &renamed,
        dry,
        &ImportProviders::default(),
        Timestamp::now(),
    )
    .await;
    assert!(matches!(unknown, Err(TransferError::UnknownTenant(_))));
    assert!(matches!(
        export(NOWHERE).await,
        Err(TransferError::UnknownRealm(_))
    ));
}

#[tokio::test]
async fn tenant_documents_create_tenants_or_import_into_existing_ones() {
    let setup = Setup::new().await;
    setup
        .write(&setup.in_tenant(SHOP_FILE), &document(SHOP, READER))
        .await;
    setup.import(ExistingRealms::Skip).await;
    let exported = export_tenant_document(
        &setup.store,
        &setup.config,
        setup.tenant(),
        ExportOptions::default(),
    )
    .await
    .unwrap();
    let realms = |document: &TenantDocument| -> Vec<String> {
        document
            .realms
            .iter()
            .filter_map(|realm| realm.realm.name.as_ref().map(ToString::to_string))
            .collect()
    };
    assert!(realms(&exported).contains(&SHOP.to_owned()));

    let moved: TenantDocument = serde_json::from_value({
        let mut value = serde_json::to_value(&exported).unwrap();
        value["tenant"]["name"] = json!(MOVED);
        value
    })
    .unwrap();
    let mode = ImportMode {
        existing: Existing::Skip,
        strategy: ImportStrategy::Overwrite,
        run: Run::Write,
    };
    let dry = ImportMode {
        run: Run::DryRun,
        ..mode
    };
    assert!(matches!(
        import_tenant_document(
            &setup.store,
            &setup.config,
            &moved,
            dry,
            &ImportProviders::default(),
            Timestamp::now()
        )
        .await,
        Err(TransferError::DryRunOfNewTenant(_))
    ));
    let created = import_tenant_document(
        &setup.store,
        &setup.config,
        &moved,
        mode,
        &ImportProviders::default(),
        Timestamp::now(),
    )
    .await
    .unwrap();
    assert_eq!(created.len(), moved.realms.len());
    let again =
        export_tenant_document(&setup.store, &setup.config, MOVED, ExportOptions::default())
            .await
            .unwrap();
    assert_eq!(realms(&again), realms(&exported));

    let skipped = import_tenant_document(
        &setup.store,
        &setup.config,
        &moved,
        mode,
        &ImportProviders::default(),
        Timestamp::now(),
    )
    .await
    .unwrap();
    assert!(
        skipped
            .iter()
            .all(|outcome| matches!(outcome, Outcome::Skipped(_)))
    );
}

#[tokio::test]
async fn yaml_documents_import_and_export_like_json_ones() {
    let setup = Setup::new().await;
    let yaml = DocumentFormat::Yaml
        .render(&document(SHOP, READER))
        .unwrap();
    fs::write(setup.in_tenant(SHOP_YAML_FILE), yaml)
        .await
        .unwrap();
    let imported = setup.import(ExistingRealms::Skip).await;
    assert!(
        matches!(imported.as_slice(), [(_, Outcome::Imported(_))]),
        "{imported:?}"
    );
    assert!(setup.has_role(SHOP, READER).await);

    let exported = export_document(
        &setup.store,
        &setup.config,
        setup.tenant(),
        SHOP,
        ExportOptions::default(),
    )
    .await
    .unwrap();
    let path = setup.directory.join(OUTLET_YAML_FILE);
    write_document(
        &path,
        &exported,
        DocumentFormat::of_path(&path),
        Overwrite::Refused,
    )
    .await
    .unwrap();
    let text = fs::read_to_string(&path).await.unwrap();
    assert!(text.starts_with("version: 1"), "{text}");
    let read: RealmDocument = read_document(&path).await.unwrap();
    assert_eq!(read, exported);

    fs::write(&path, "version: 1\nrealm: [\n").await.unwrap();
    assert!(matches!(
        read_document::<RealmDocument>(&path).await,
        Err(TransferError::Parse(..))
    ));
}

#[tokio::test]
async fn the_example_documents_import_and_converge_without_changes() {
    let setup = Setup::new().await;
    let examples = Path::new(EXAMPLES);
    let imported = setup.import_from(examples, ExistingRealms::Skip).await;
    assert!(!imported.is_empty());
    assert!(
        imported
            .iter()
            .all(|(_, outcome)| matches!(outcome, Outcome::Imported(_))),
        "{imported:?}"
    );

    let converged = setup.import_from(examples, ExistingRealms::Converge).await;
    assert!(
        converged.iter().all(|(_, outcome)| matches!(
            outcome,
            Outcome::Imported(report) if report.entries.created.is_empty()
                && report.entries.updated.is_empty()
                && report.entries.deleted.is_empty()
        )),
        "{converged:?}"
    );
}

/// A document for the realm `realm` with the role `READER` and `count` users holding it; the
/// user `broken`, if any, holds a role nobody defines.
fn populated(realm: &str, count: usize, broken: Option<usize>) -> RealmDocument {
    let users: Vec<Value> = (0..count)
        .map(|index| {
            let role = if Some(index) == broken {
                WRITER
            } else {
                READER
            };
            json!({"username": format!("user{index:05}"), "roles": {"realm": [role]}})
        })
        .collect();
    serde_json::from_value(json!({
        "version": 1, "realm": {"name": realm}, "roles": [{"name": READER}], "users": users,
    }))
    .unwrap()
}

#[tokio::test]
async fn large_documents_import_their_users_in_batches() {
    let setup = Setup::new().await;
    let mode = ImportMode {
        existing: Existing::Skip,
        strategy: ImportStrategy::Fail,
        run: Run::Write,
    };
    let count = USERS_PER_IMPORT * 2 + 1;
    let imported = import_document(
        &setup.store,
        setup.tenant(),
        &populated(SHOP, count, None),
        mode,
        &ImportProviders::default(),
        Timestamp::now(),
    )
    .await
    .unwrap();
    let Outcome::Imported(report) = imported else {
        panic!("{imported:?}");
    };
    let created_users = report
        .entries
        .created
        .iter()
        .filter(|entry| matches!(entry, kc_admin_api::transfer::Entry::User { .. }))
        .count();
    assert_eq!(created_users, count);
    let exported = export_document(
        &setup.store,
        &setup.config,
        setup.tenant(),
        SHOP,
        ExportOptions {
            users: kc_admin_api::transfer::Users::Included,
            ..ExportOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        exported.users.len(),
        count,
        "users are exported page by page"
    );

    let failing = import_document(
        &setup.store,
        setup.tenant(),
        &populated(OUTLET, count, Some(USERS_PER_IMPORT + 1)),
        mode,
        &ImportProviders::default(),
        Timestamp::now(),
    )
    .await;
    assert!(matches!(failing, Err(TransferError::Refused(_))));
    let kept = export_document(
        &setup.store,
        &setup.config,
        setup.tenant(),
        OUTLET,
        ExportOptions {
            users: kc_admin_api::transfer::Users::Included,
            ..ExportOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        kept.users.len(),
        USERS_PER_IMPORT,
        "the configuration and the batches before the failing one stay"
    );
}

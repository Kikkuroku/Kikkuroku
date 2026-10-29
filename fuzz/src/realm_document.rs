use std::sync::LazyLock;

use chrono::Utc;
use kc_admin_api::transfer::{
    DocumentFormat, ImportPolicy, ImportStrategy, Pruning, RealmDocument, Snapshot, Target, apply,
    plan,
};
use kc_broker::Presets;
use kc_core::user_profile::ValidatorRegistry;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::PasswordHashing;
use kc_model::{Realm, RealmId, Tenant, TenantId, Timestamp};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use tokio::runtime::Runtime;

const TENANT: &str = "fuzz";
const REALM: &str = "fuzz";
const HASHING: PasswordHashing = PasswordHashing {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};
const CONVERGING: ImportPolicy = ImportPolicy {
    strategy: ImportStrategy::Overwrite,
    pruning: Pruning::DeleteImported,
};

/// A new realm; every input is imported in a transaction that is rolled back.
struct Fixture {
    runtime: Runtime,
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    now: Timestamp,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(Fixture::new);

impl Fixture {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime starts");
        let now = Utc::now();
        let (store, tenant, realm) = runtime.block_on(async {
            let store = MemoryStore::new();
            let tenant = Tenant::new(TenantId::generate(), TENANT.parse().unwrap(), now);
            let realm_id = RealmId::generate();
            let keys = default_keys(tenant.context().realm(realm_id), now)
                .await
                .unwrap();
            let (tenant, realm) =
                provision_tenant(&store, tenant, realm_id, REALM.parse().unwrap(), keys)
                    .await
                    .unwrap();
            (store, tenant, realm)
        });
        Self {
            runtime,
            store,
            tenant,
            realm,
            now,
        }
    }

    /// Imports `document` by overwriting, then plans the same import again: it must change
    /// nothing, delete nothing and plan the same way twice.
    async fn imported_twice(&self, document: &RealmDocument) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let snapshot = Snapshot::load(tx.as_ref(), self.realm.clone(), document)
            .await
            .unwrap();
        let presets = Presets::built_in();
        let validators = ValidatorRegistry::new();
        let first = plan(
            document,
            &snapshot,
            CONVERGING,
            &presets,
            &validators,
            self.now,
        );
        assert_eq!(
            first,
            plan(
                document,
                &snapshot,
                CONVERGING,
                &presets,
                &validators,
                self.now
            )
        );
        let Ok(first) = first else {
            tx.rollback().await.unwrap();
            return;
        };
        let target = Target {
            tx: tx.as_ref(),
            realm: &first.realm,
            hashing: HASHING,
            now: self.now,
        };
        if apply(&target, first.steps).await.is_ok() {
            let after = Snapshot::load(tx.as_ref(), first.realm.clone(), document)
                .await
                .unwrap();
            let again = plan(
                document,
                &after,
                CONVERGING,
                &presets,
                &validators,
                self.now,
            )
            .expect("an imported document plans again");
            assert_eq!(
                again.steps,
                [],
                "importing the same document changed the realm"
            );
            assert_eq!(again.entries.created, []);
            assert_eq!(again.entries.deleted, []);
        }
        tx.rollback().await.unwrap();
    }
}

/// Parses `data` as a realm document; documents survive serde, and importing one into a realm
/// that holds it already changes nothing.
pub fn realm_document(data: &[u8]) {
    let Ok(document) = serde_json::from_slice::<RealmDocument>(data) else {
        return;
    };
    let written = serde_json::to_value(&document).expect("a document serializes");
    assert_eq!(
        serde_json::from_value::<RealmDocument>(written).expect("a written document parses"),
        document
    );
    let fixture = &*FIXTURE;
    fixture.runtime.block_on(fixture.imported_twice(&document));
}

/// YAML realm documents: parsing never panics, and a parsed document reads the same back from
/// its YAML and its JSON.
pub fn realm_document_yaml(data: &[u8]) {
    let Ok(document) = DocumentFormat::Yaml.parse::<RealmDocument>(data) else {
        return;
    };
    for format in [DocumentFormat::Yaml, DocumentFormat::Json] {
        let written = format.render(&document).expect("a document renders");
        assert_eq!(
            format
                .parse::<RealmDocument>(&written)
                .expect("a rendered document parses"),
            document
        );
    }
}

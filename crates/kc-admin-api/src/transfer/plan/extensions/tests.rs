use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kc_crypto::fingerprint;
use kc_model::validation::Refusals;
use kc_model::{RealmExtensionId, RealmId, Secret, StringMap, TenantContext, TenantId, Timestamp};
use serde_json::{Map, Value, json};

use super::*;
use crate::components::ComponentDescription;
use crate::transfer::document::ModuleBytes;

const ENDPOINT: &str = "endpoint";
const API_KEY: &str = "apiKey";
const NAME: &str = "greeter";
const BYTES: &[u8] = b"\0asm greeter";

/// Requires an endpoint and an API key, which it keeps secret.
struct Greeter;

impl InspectedComponent for Greeter {
    fn description(&self) -> ComponentDescription {
        ComponentDescription {
            name: NAME.to_owned(),
            version: "1.0.0".to_owned(),
            points: vec!["protocol-mapper".to_owned()],
            hosts: Vec::new(),
            installation_schema: None,
            usage_schema: None,
            secret_settings: BTreeSet::from([API_KEY.to_owned()]),
        }
    }

    fn installation_settings(&self, settings: Value) -> Value {
        settings
    }

    fn check_installation(&self, settings: &Value) -> Result<(), String> {
        [ENDPOINT, API_KEY]
            .iter()
            .all(|name| settings[name].is_string())
            .then_some(())
            .ok_or_else(|| "endpoint and apiKey are required".to_owned())
    }

    fn check_usage(&self, _: &StringMap) -> Result<(), String> {
        Ok(())
    }
}

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

fn hash() -> ModuleHash {
    fingerprint(BYTES).parse().unwrap()
}

fn document(name: &str, settings: &Value) -> ExtensionRepresentation {
    serde_json::from_value(json!({"name": name, "module": hash(), "settings": settings})).unwrap()
}

fn settings() -> Value {
    json!({ENDPOINT: "https://api.example.com", API_KEY: "s3cret"})
}

fn installed(realm: RealmContext, id: RealmExtensionId, name: &str) -> RealmExtension {
    RealmExtension {
        settings: ExtensionSettings {
            values: Map::from_iter([(ENDPOINT.to_owned(), json!("https://old.example.com"))]),
            secrets: BTreeMap::from([(API_KEY.to_owned(), Secret::new("kept".to_owned()))]),
        },
        ..RealmExtension::new(id, realm, name.parse().unwrap(), hash(), Timestamp::now())
    }
}

struct Known {
    realm: RealmContext,
    existing: Vec<RealmExtension>,
    modules: BTreeMap<ModuleHash, &'static [u8]>,
    held: BTreeSet<ModuleHash>,
    inspected: BTreeMap<ModuleHash, Inspection>,
    reserved: BTreeSet<ProviderId>,
}

impl Known {
    fn new(realm: RealmContext, existing: Vec<RealmExtension>) -> Self {
        Self {
            realm,
            existing,
            modules: BTreeMap::from([(hash(), BYTES)]),
            held: BTreeSet::new(),
            inspected: BTreeMap::from([(
                hash(),
                Ok(Arc::new(Greeter) as Arc<dyn InspectedComponent>),
            )]),
            reserved: BTreeSet::new(),
        }
    }

    fn plan(
        &self,
        documents: &[ExtensionRepresentation],
        strategy: ImportStrategy,
        pruning: Pruning,
    ) -> Validated<PlannedExtensions> {
        let installations = Installations {
            realm: self.realm,
            existing: &self.existing,
            modules: &self.modules,
            held: &self.held,
            inspected: &self.inspected,
            reserved: &self.reserved,
        };
        plan_extensions(
            documents,
            &installations,
            ImportPolicy { strategy, pruning },
            Timestamp::now(),
        )
    }
}

fn paths(refusals: &Refusals) -> Vec<String> {
    refusals
        .iter()
        .map(|refused| refused.at().to_string())
        .collect()
}

fn names(entries: &[Entry]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| match entry {
            Entry::Extension { name } => name.to_string(),
            other => format!("{other:?}"),
        })
        .collect()
}

#[test]
fn modules_are_taken_only_with_the_hash_of_their_bytes() {
    let module = |hash: &str, bytes: &[u8]| ExtensionModuleDocument {
        hash: hash.parse().unwrap(),
        module: ModuleBytes(bytes.to_vec()),
    };
    let good = module(hash().as_str(), BYTES);
    let verified = verified_modules(std::slice::from_ref(&good), Some(BYTES.len())).unwrap();
    assert_eq!(verified.get(&hash()), Some(&BYTES));

    let refusals = verified_modules(
        &[
            good.clone(),
            good,
            module(&fingerprint(b"other"), BYTES),
            module(&fingerprint(b"\0asm too large"), b"\0asm too large"),
        ],
        Some(BYTES.len()),
    )
    .unwrap_err();
    assert_eq!(
        paths(&refusals),
        [
            "extensionModules[1].hash",
            "extensionModules[2].hash",
            "extensionModules[3].module"
        ]
    );
}

#[test]
fn new_components_are_created_with_their_modules() {
    let realm = realm();
    let known = Known::new(realm, Vec::new());

    let planned = known
        .plan(
            &[document(NAME, &settings())],
            ImportStrategy::Fail,
            Pruning::Keep,
        )
        .unwrap();

    assert_eq!(names(&planned.entries.created), [NAME]);
    assert_eq!(planned.modules.len(), 1);
    assert!(planned.modules.iter().all(|module| module.bytes == BYTES));
    let created: Vec<&RealmExtension> = planned.created.iter().collect();
    assert!(created.iter().all(|extension| extension.id
        == ids::extension(realm.realm_id(), &extension.name)
        && extension.settings.secrets.contains_key(API_KEY)
        && !extension.settings.values.contains_key(API_KEY)));
    assert_eq!(created.len(), 1);

    let held = Known {
        held: BTreeSet::from([hash()]),
        ..Known::new(realm, Vec::new())
    };
    let planned = held
        .plan(
            &[document(NAME, &settings())],
            ImportStrategy::Fail,
            Pruning::Keep,
        )
        .unwrap();
    assert!(planned.modules.is_empty(), "the realm holds the module");
}

#[test]
fn the_strategy_decides_over_the_realm_s_components() {
    let realm = realm();
    let existing = installed(realm, RealmExtensionId::generate(), NAME);
    let known = Known::new(realm, vec![existing.clone()]);
    let without_secret = document(NAME, &json!({ENDPOINT: "https://api.example.com"}));

    let refused = known
        .plan(
            std::slice::from_ref(&without_secret),
            ImportStrategy::Fail,
            Pruning::Keep,
        )
        .unwrap_err();
    assert_eq!(paths(&refused), ["extensions[0].name"]);

    let skipped = known
        .plan(
            std::slice::from_ref(&without_secret),
            ImportStrategy::Skip,
            Pruning::Keep,
        )
        .unwrap();
    assert_eq!(names(&skipped.entries.skipped), [NAME]);
    assert!(!skipped.writes());

    let overwritten = known
        .plan(&[without_secret], ImportStrategy::Overwrite, Pruning::Keep)
        .unwrap();
    assert_eq!(names(&overwritten.entries.updated), [NAME]);
    assert!(
        overwritten
            .updated
            .iter()
            .all(|extension| extension.id == existing.id
                && extension.settings.secrets == existing.settings.secrets
                && extension.settings.values[ENDPOINT] == "https://api.example.com")
    );

    let same = document(NAME, &json!({ENDPOINT: "https://old.example.com"}));
    let unchanged = known
        .plan(&[same], ImportStrategy::Overwrite, Pruning::Keep)
        .unwrap();
    assert_eq!(names(&unchanged.entries.unchanged), [NAME]);
    assert!(!unchanged.writes());
}

#[test]
fn components_the_server_cannot_run_are_refused_where_they_are_named() {
    let realm = realm();
    let failing = Known {
        inspected: BTreeMap::from([(hash(), Err("does not compile".to_owned()))]),
        reserved: BTreeSet::from(["log".parse().unwrap()]),
        ..Known::new(realm, Vec::new())
    };
    let missing = Known {
        inspected: BTreeMap::new(),
        ..Known::new(realm, Vec::new())
    };
    let documents = [
        document(NAME, &settings()),
        document(NAME, &settings()),
        document("log", &settings()),
        document("incomplete", &json!({ENDPOINT: "https://api.example.com"})),
    ];

    let refused = failing
        .plan(&documents, ImportStrategy::Fail, Pruning::Keep)
        .unwrap_err();
    assert_eq!(
        paths(&refused),
        [
            "extensions[0].module",
            "extensions[1].name",
            "extensions[2].name",
            "extensions[3].module"
        ]
    );
    let refused = missing
        .plan(&documents[..1], ImportStrategy::Fail, Pruning::Keep)
        .unwrap_err();
    assert_eq!(paths(&refused), ["extensions[0].module"]);
    let refused = Known::new(realm, Vec::new())
        .plan(&documents[3..], ImportStrategy::Fail, Pruning::Keep)
        .unwrap_err();
    assert_eq!(paths(&refused), ["extensions[0].settings"]);
}

#[test]
fn pruning_deletes_only_components_imports_created() {
    let realm = realm();
    let imported = installed(
        realm,
        ids::extension(realm.realm_id(), &"imported".parse().unwrap()),
        "imported",
    );
    let uploaded = installed(realm, RealmExtensionId::generate(), "uploaded");
    let known = Known::new(realm, vec![imported, uploaded]);

    let pruned = known
        .plan(&[], ImportStrategy::Overwrite, Pruning::DeleteImported)
        .unwrap();
    assert_eq!(pruned.deleted, ["imported".parse::<ProviderId>().unwrap()]);
    assert_eq!(names(&pruned.entries.deleted), ["imported"]);

    let kept = known
        .plan(&[], ImportStrategy::Overwrite, Pruning::Keep)
        .unwrap();
    assert!(!kept.writes());
}

#[test]
fn only_written_components_need_their_modules() {
    let realm = realm();
    let existing = vec![installed(realm, RealmExtensionId::generate(), NAME)];
    let documents = [document(NAME, &settings()), document("other", &settings())];

    assert_eq!(
        written_modules(&documents[..1], &existing, ImportStrategy::Skip),
        BTreeSet::new()
    );
    assert_eq!(
        written_modules(&documents, &existing, ImportStrategy::Overwrite),
        BTreeSet::from([hash()])
    );
}

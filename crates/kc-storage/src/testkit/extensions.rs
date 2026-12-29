use kc_model::{
    ExtensionModule, ExtensionSettings, ModuleHash, Realm, RealmExtension, RealmExtensionId,
    RealmId, Secret,
};
use serde_json::{Map, Value};

use super::{Fixture, assert_kind, at, parse};
use crate::{ErrorKind, Store};

fn hash(letter: char) -> ModuleHash {
    parse(&letter.to_string().repeat(43))
}

pub async fn extensions(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let extensions = tx.extensions();
    let (first, second) = (hash('a'), hash('b'));
    let module = |hash: &ModuleHash, bytes: &[u8]| {
        ExtensionModule::new(f.realm, hash.clone(), bytes.to_vec(), at())
    };
    let extension = |name: &str, module: &ModuleHash| {
        RealmExtension::new(
            RealmExtensionId::generate(),
            f.realm,
            parse(name),
            module.clone(),
            at(),
        )
    };

    extensions
        .put_module(module(&first, b"\0asm-1"))
        .await
        .unwrap();
    assert!(
        extensions
            .put_module(module(&first, b"\0asm-1"))
            .await
            .is_ok(),
        "storing a module twice keeps the first"
    );
    assert_eq!(
        extensions
            .get_module(f.realm, &first)
            .await
            .unwrap()
            .map(|m| m.bytes),
        Some(b"\0asm-1".to_vec())
    );

    let settings = ExtensionSettings {
        values: Map::from_iter([("prefix".to_owned(), Value::from("acme-"))]),
        secrets: [("apiKey".to_owned(), Secret::new("s3cr3t"))].into(),
    };
    let mapper = extensions
        .create(RealmExtension {
            settings: settings.clone(),
            ..extension("mapper", &first)
        })
        .await
        .unwrap();
    let audit = extensions.create(extension("audit", &first)).await.unwrap();
    assert_kind(
        extensions.create(extension("mapper", &first)).await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        extensions.create(extension("other", &second)).await,
        ErrorKind::InvalidReference,
    );
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    let extensions = tx.extensions();
    let stored = extensions
        .get_by_name(f.realm, &parse("mapper"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, mapper);
    assert_eq!(stored.settings.secrets["apiKey"].expose(), "s3cr3t");
    assert_eq!(
        extensions
            .list(f.realm)
            .await
            .unwrap()
            .iter()
            .map(|e| e.name.to_string())
            .collect::<Vec<_>>(),
        ["audit", "mapper"]
    );
    assert_eq!(extensions.count(f.realm).await.unwrap(), 2);
    assert_eq!(extensions.module_bytes(f.realm).await.unwrap(), 6);

    extensions
        .put_module(module(&second, b"\0asm-2"))
        .await
        .unwrap();
    assert_eq!(
        extensions.module_bytes(f.realm).await.unwrap(),
        12,
        "every stored module counts, installed or not"
    );
    let updated = extensions
        .update(RealmExtension {
            module: second.clone(),
            enabled: false,
            ..mapper.clone()
        })
        .await
        .unwrap();
    assert_eq!(
        extensions
            .get_by_name(f.realm, &parse("mapper"))
            .await
            .unwrap(),
        Some(updated)
    );
    assert!(
        extensions
            .get_module(f.realm, &first)
            .await
            .unwrap()
            .is_some(),
        "the audit extension still runs the first module"
    );
    assert!(extensions.delete(f.realm, &audit.name).await.unwrap());
    assert!(!extensions.delete(f.realm, &audit.name).await.unwrap());
    assert_eq!(
        extensions.get_module(f.realm, &first).await.unwrap(),
        None,
        "a module no installation runs is deleted"
    );
    assert!(
        extensions
            .get_module(f.realm, &second)
            .await
            .unwrap()
            .is_some()
    );

    let (third, fourth) = (hash('c'), hash('d'));
    let stored_at = |module: ExtensionModule, at| ExtensionModule {
        created_at: at,
        ..module
    };
    extensions
        .put_module(stored_at(
            module(&third, b"\0asm-3"),
            at() - kc_model::TimeDelta::hours(2),
        ))
        .await
        .unwrap();
    extensions
        .put_module(stored_at(module(&fourth, b"\0asm-4"), at()))
        .await
        .unwrap();
    assert_eq!(
        extensions
            .delete_unused_modules(f.realm, at() - kc_model::TimeDelta::hours(1))
            .await
            .unwrap(),
        1,
        "only the unused module stored before the cutoff"
    );
    assert_eq!(extensions.get_module(f.realm, &third).await.unwrap(), None);
    assert!(
        extensions
            .get_module(f.realm, &fourth)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        extensions
            .delete_unused_modules(f.realm, at() + kc_model::TimeDelta::hours(1))
            .await
            .unwrap(),
        1,
        "a later cutoff takes the newer unused module too"
    );
    assert_eq!(extensions.get_module(f.realm, &fourth).await.unwrap(), None);
    assert!(
        extensions
            .get_module(f.realm, &second)
            .await
            .unwrap()
            .is_some(),
        "a module an installation runs stays, however old"
    );

    let other = tx
        .realms()
        .create(Realm::new(RealmId::generate(), f.tenant, parse("other")))
        .await
        .unwrap()
        .context();
    assert_eq!(
        extensions
            .get_by_name(other, &parse("mapper"))
            .await
            .unwrap(),
        None
    );
    assert_eq!(extensions.get_module(other, &second).await.unwrap(), None);
    assert_eq!(extensions.list(other).await.unwrap(), []);
    assert_eq!(extensions.count(other).await.unwrap(), 0);
    assert_eq!(extensions.module_bytes(other).await.unwrap(), 0);
    assert_eq!(extensions.count(f.realm).await.unwrap(), 1);
    assert_eq!(extensions.module_bytes(f.realm).await.unwrap(), 6);
    tx.commit().await.unwrap();
}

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

    extensions
        .put_module(module(&second, b"\0asm-2"))
        .await
        .unwrap();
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
    tx.commit().await.unwrap();
}

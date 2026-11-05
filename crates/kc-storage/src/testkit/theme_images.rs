use std::collections::BTreeSet;

use kc_model::{ImageDigest, ImageType, Realm, RealmId, ThemeImage};

use super::{Fixture, parse};
use crate::Store;

fn digest(letter: char) -> ImageDigest {
    parse(&letter.to_string().repeat(64))
}

pub async fn theme_images(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let image = |digest: &ImageDigest, content: &[u8]| {
        ThemeImage::new(f.realm, digest.clone(), ImageType::Png, content.to_vec())
    };
    let (logo, panel, unknown) = (digest('a'), digest('b'), digest('c'));
    let tx = f.tx(store).await;
    let images = tx.theme_images();
    images.put(image(&logo, b"logo")).await.unwrap();
    images.put(image(&logo, b"other")).await.unwrap();
    images.put(image(&panel, b"panel")).await.unwrap();
    assert_eq!(
        images.get(f.realm, &logo).await.unwrap(),
        Some(image(&logo, b"logo")),
        "storing a digest twice keeps the first"
    );
    assert_eq!(images.get(f.realm, &unknown).await.unwrap(), None);
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    let other = tx
        .realms()
        .create(Realm::new(RealmId::generate(), f.tenant, parse("other")))
        .await
        .unwrap()
        .context();
    assert_eq!(
        tx.theme_images().get(other, &logo).await.unwrap(),
        None,
        "another realm holds images of its own"
    );
    assert_eq!(
        tx.theme_images()
            .retain(other, &BTreeSet::new())
            .await
            .unwrap(),
        0,
        "keeping nothing of a realm without images deletes nothing elsewhere"
    );
    let images = tx.theme_images();
    assert_eq!(
        images
            .retain(f.realm, &BTreeSet::from([panel.clone()]))
            .await
            .unwrap(),
        1
    );
    assert_eq!(images.get(f.realm, &logo).await.unwrap(), None);
    assert_eq!(
        images
            .retain(f.realm, &BTreeSet::from([panel.clone()]))
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    assert!(tx.realms().delete(f.realm).await.unwrap());
    tx.commit().await.unwrap();
    let tx = f.tx(store).await;
    assert_eq!(
        tx.theme_images().get(f.realm, &panel).await.unwrap(),
        None,
        "images go with their realm"
    );
}

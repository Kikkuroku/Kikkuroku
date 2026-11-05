use std::collections::BTreeSet;

use kc_model::{ImageDigest, ImageOwner, ImageType, Realm, RealmId, ThemeImage};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Store};

fn digest(letter: char) -> ImageDigest {
    parse(&letter.to_string().repeat(64))
}

pub async fn theme_images(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let image = |owner: ImageOwner, digest: &ImageDigest, content: &[u8]| {
        ThemeImage::new(
            f.realm,
            owner,
            digest.clone(),
            ImageType::Png,
            content.to_vec(),
        )
    };
    let realm = ImageOwner::Realm;
    let (logo, panel, unknown) = (digest('a'), digest('b'), digest('c'));
    let tx = f.tx(store).await;
    let images = tx.theme_images();
    images.put(image(realm, &logo, b"logo")).await.unwrap();
    images.put(image(realm, &logo, b"other")).await.unwrap();
    images.put(image(realm, &panel, b"panel")).await.unwrap();
    assert_eq!(
        images.get(f.realm, realm, &logo).await.unwrap(),
        Some(image(realm, &logo, b"logo")),
        "storing a digest twice keeps the first"
    );
    assert_eq!(images.get(f.realm, realm, &unknown).await.unwrap(), None);
    let organization = tx
        .organizations()
        .create(f.organization("Acme", "acme"))
        .await
        .unwrap();
    let owned = ImageOwner::Organization(organization.id);
    images.put(image(owned, &logo, b"theirs")).await.unwrap();
    assert_eq!(
        images.get(f.realm, owned, &logo).await.unwrap(),
        Some(image(owned, &logo, b"theirs")),
        "the same digest of another owner is an image of its own"
    );
    let stranger = ImageOwner::Organization(kc_model::OrganizationId::generate());
    assert_kind(
        images.put(image(stranger, &logo, b"nobody's")).await,
        ErrorKind::InvalidReference,
    );
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    let other = tx
        .realms()
        .create(Realm::new(RealmId::generate(), f.tenant, parse("other")))
        .await
        .unwrap()
        .context();
    assert_eq!(
        tx.theme_images().get(other, realm, &logo).await.unwrap(),
        None,
        "another realm holds images of its own"
    );
    assert_eq!(
        tx.theme_images()
            .retain(other, realm, &BTreeSet::new())
            .await
            .unwrap(),
        0,
        "keeping nothing of a realm without images deletes nothing elsewhere"
    );
    let images = tx.theme_images();
    assert_eq!(
        images
            .retain(f.realm, realm, &BTreeSet::from([panel.clone()]))
            .await
            .unwrap(),
        1,
        "only the realm's own"
    );
    assert_eq!(images.get(f.realm, realm, &logo).await.unwrap(), None);
    assert!(images.get(f.realm, owned, &logo).await.unwrap().is_some());
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    assert!(
        tx.organizations()
            .delete(f.realm, organization.id)
            .await
            .unwrap()
    );
    assert_eq!(
        tx.theme_images().get(f.realm, owned, &logo).await.unwrap(),
        None,
        "an organization's images go with it"
    );
    assert!(tx.realms().delete(f.realm).await.unwrap());
    tx.commit().await.unwrap();
    let tx = f.tx(store).await;
    assert_eq!(
        tx.theme_images().get(f.realm, realm, &panel).await.unwrap(),
        None,
        "images go with their realm"
    );
}

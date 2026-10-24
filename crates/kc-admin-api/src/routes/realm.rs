use kc_model::AdminResource;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::Body;
use crate::representation::RealmRepresentation;
use crate::request::{AdminRequest, Change, ManageRealm, REALM_PATH, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::tag;

pub(super) fn routes() -> Api {
    Api::new(tag::REALMS).route(
        &realm_route(&[]),
        get(
            read,
            Doc::new("Read the realm")
                .ok::<RealmRepresentation>()
                .versioned(),
        )
        .put(
            update,
            Doc::new("Update the realm's identity and switches")
                .body::<RealmRepresentation>()
                .ok::<RealmRepresentation>()
                .versioned(),
        )
        .delete(
            super::realms::remove,
            Doc::new("Delete the realm with everything in it").no_content(),
        ),
    )
}

async fn read(
    request: AdminRequest<ViewRealm>,
) -> Result<Versioned<RealmRepresentation>, AdminError> {
    let realm = RealmRepresentation::from(&request.realm);
    request.close().await?;
    Versioned::new(realm)
}

async fn update(
    request: AdminRequest<ManageRealm>,
    precondition: Precondition,
    Body(body): Body<RealmRepresentation>,
) -> Result<Versioned<RealmRepresentation>, AdminError> {
    precondition.check(&RealmRepresentation::from(&request.realm))?;
    let updated = body.apply(request.realm.clone())?;
    let stored = request.tx.realms().update(updated).await?;
    let response = RealmRepresentation::from(&stored);
    request
        .with_realm(stored)
        .commit([Change::update(AdminResource::Realm, &REALM_PATH).with_representation(&response)])
        .await?;
    Versioned::new(response)
}

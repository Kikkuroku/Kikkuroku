//! Theme settings beside the realm's settings groups: images and organizations' themes.

mod drawing;
mod organization;
mod realm;
mod upload;

use crate::api::Api;

pub(super) fn routes() -> Api {
    realm::routes().merge(organization::routes())
}

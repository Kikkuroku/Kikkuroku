use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use kc_saml::IdentityProvider;
use kc_saml::vocabulary::METADATA_MEDIA_TYPE;
use kc_xmlsec::serialize;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::SAML;
use crate::state::AppState;

/// The realm's SAML identity provider metadata; requests and responses of every binding go to
/// the realm's SAML endpoint.
pub(crate) async fn descriptor(
    State(state): State<AppState>,
    request: RealmRequest,
) -> Result<impl IntoResponse, ApiError> {
    let keys = state
        .oidc()
        .keys
        .key_ring(request.tx.as_ref(), request.realm.context())
        .await?;
    let issuer = state.issuer(&request.tenant, &request.realm);
    let endpoint = [issuer.as_str(), SAML].concat();
    let idp = IdentityProvider {
        entity_id: &issuer,
        single_sign_on: &endpoint,
        single_logout: &endpoint,
        keys: &keys,
    };
    Ok((
        [(CONTENT_TYPE, METADATA_MEDIA_TYPE)],
        serialize(&idp.descriptor()),
    ))
}

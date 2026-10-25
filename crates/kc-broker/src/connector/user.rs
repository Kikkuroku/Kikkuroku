use kc_model::Secret;
use kc_oidc::Claims;
use url::Url;

use crate::error::{BrokerError, BrokerResult};
use crate::http::{HttpClient, HttpRequest, bearer};

/// What the provider's endpoint at `url` answers about the user `access_token` belongs to: a
/// JSON object.
pub(super) async fn about_user(
    http: &dyn HttpClient,
    url: &Url,
    access_token: &Secret,
) -> BrokerResult<Claims> {
    let response = http
        .send(HttpRequest::Get {
            url: url.clone(),
            authorization: Some(bearer(access_token)),
        })
        .await?;
    if !response.is_success() {
        return Err(BrokerError::unavailable(format!(
            "the user endpoint answered {}",
            response.status
        )));
    }
    serde_json::from_slice(&response.body)
        .map_err(|err| BrokerError::invalid_response(format!("invalid user answer: {err}")))
}

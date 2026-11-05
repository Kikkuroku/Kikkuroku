use axum::extract::rejection::RawFormRejection;
use axum::extract::{RawForm, State};
use axum::http::HeaderMap;
use axum::response::Response;
use kc_model::GrantType;
use kc_oidc::vocabulary::{exchanged_token_type, param};
use kc_oidc::{OAuthResult, Params};

use super::form;
use super::token::answer;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::oidc;
use crate::state::AppState;

/// A token exchange impersonating the user `target` names, answered like the token endpoint.
pub(crate) async fn impersonate(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<Response, ApiError> {
    let params = form(body).and_then(as_exchange);
    answer(&state, request, &headers, params, oidc::IMPERSONATE).await
}

/// The exchange of the access token `subject_token` for one of the user `target` names.
fn as_exchange(params: Params) -> OAuthResult<Params> {
    let target = params.require(param::TARGET)?.to_owned();
    Ok(params
        .without(param::TARGET)
        .with(param::GRANT_TYPE, GrantType::TokenExchange.as_str())
        .with(
            param::SUBJECT_TOKEN_TYPE,
            exchanged_token_type::ACCESS_TOKEN,
        )
        .with(param::REQUESTED_SUBJECT, target))
}

#[cfg(test)]
mod tests {
    use kc_oidc::Reason;

    use super::*;

    const TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.e30.c2lnbmF0dXJl";
    const BOB: &str = "bob";
    const ALICE: &str = "alice";
    const ORDERS: &str = "orders";

    fn params(pairs: &[(&str, &str)]) -> Params {
        Params::parse(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
        .unwrap()
    }

    #[test]
    fn the_target_becomes_the_requested_subject_of_a_token_exchange() {
        let exchange = as_exchange(params(&[
            (param::SUBJECT_TOKEN, TOKEN),
            (param::TARGET, BOB),
            (param::AUDIENCE, ORDERS),
        ]))
        .unwrap();
        assert_eq!(
            exchange,
            params(&[
                (param::GRANT_TYPE, GrantType::TokenExchange.as_str()),
                (param::SUBJECT_TOKEN, TOKEN),
                (
                    param::SUBJECT_TOKEN_TYPE,
                    exchanged_token_type::ACCESS_TOKEN
                ),
                (param::REQUESTED_SUBJECT, BOB),
                (param::AUDIENCE, ORDERS),
            ])
        );
    }

    #[test]
    fn what_the_caller_says_of_the_exchange_itself_is_replaced() {
        let exchange = as_exchange(params(&[
            (param::GRANT_TYPE, GrantType::ClientCredentials.as_str()),
            (param::SUBJECT_TOKEN_TYPE, exchanged_token_type::ID_TOKEN),
            (param::REQUESTED_SUBJECT, ALICE),
            (param::TARGET, BOB),
        ]))
        .unwrap();
        assert_eq!(
            exchange.get(param::GRANT_TYPE),
            Some(GrantType::TokenExchange.as_str())
        );
        assert_eq!(
            exchange.get(param::SUBJECT_TOKEN_TYPE),
            Some(exchanged_token_type::ACCESS_TOKEN)
        );
        assert_eq!(exchange.get(param::REQUESTED_SUBJECT), Some(BOB));
    }

    #[test]
    fn a_request_without_a_target_is_refused() {
        let refused = as_exchange(params(&[
            (param::SUBJECT_TOKEN, TOKEN),
            (param::REQUESTED_SUBJECT, BOB),
        ]))
        .unwrap_err();
        assert_eq!(refused.reason(), &Reason::MissingParameter(param::TARGET));
    }
}

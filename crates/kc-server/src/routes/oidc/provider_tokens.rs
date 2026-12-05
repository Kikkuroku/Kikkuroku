use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::RawFormRejection;
use axum::extract::{Path, RawForm, State};
use axum::http::{HeaderMap, Method};
use axum::response::IntoResponse;
use kc_broker::ProviderTokens;
use kc_broker::vocabulary::path as broker_path;
use kc_model::{Alias, EventKind, Timestamp};
use kc_oidc::dpop::ProofTarget;
use kc_oidc::endpoint::{Presented, presented_access_token};
use kc_oidc::vocabulary::{exchanged_token_type, param};
use kc_oidc::{OAuthResult, Reason};
use serde::Serialize;

use super::{Protocol, counted, dpop_proof, form, no_store, realm_labels};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{oidc, param as path_param};
use crate::state::AppState;

/// A user's access token of an identity provider; its refresh and ID tokens stay with the
/// realm.
#[derive(Serialize)]
struct RetrievedToken {
    access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    issued_token_type: &'static str,
}

impl RetrievedToken {
    fn of(tokens: ProviderTokens, now: Timestamp) -> Self {
        Self {
            access_token: tokens.access_token.expose().to_owned(),
            expires_in: tokens.expires_in(now),
            token_type: tokens.token_type,
            scope: tokens.scope,
            issued_token_type: exchanged_token_type::ACCESS_TOKEN,
        }
    }
}

/// The stored tokens of the identity provider in the path, for the user of the access token
/// in `token`, presented as its binding requires.
pub(crate) async fn provider_tokens(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let protocol = Protocol::load(&state, &request).await?;
    let result = async {
        let params = form(body)?;
        let client = protocol
            .client(&state, &request, &headers, &params, oidc::TOKEN)
            .await?;
        let alias = path
            .get(path_param::ALIAS)
            .and_then(|alias| Alias::parse(alias).ok())
            .ok_or(Reason::UnknownIdentityProvider)?;
        let url = [
            protocol.issuer.as_str(),
            broker_path::BROKER,
            broker_path::SEPARATOR,
            alias.as_str(),
            broker_path::TOKEN,
        ]
        .concat();
        let target = ProofTarget {
            method: Method::POST.as_str(),
            url: &url,
        };
        let ctx = protocol.context(&state, &request);
        let presented = presented(&headers, params.require(param::TOKEN)?, target)?;
        let key = protocol.proof_key(&state, &request, presented).await?;
        let token = presented_access_token(
            &ctx,
            key.as_ref().map_or(presented, |key| presented.proven(key)),
            request
                .client_certificate
                .as_ref()
                .map(|chain| chain.leaf().thumbprint()),
        )
        .await?;
        state
            .oidc()
            .login
            .provider_tokens(&ctx, &client, &alias, &token)
            .await
    }
    .await;
    let realm = realm_labels(&state, &request);
    counted(
        EventKind::RetrieveProviderToken,
        realm,
        protocol
            .settle(&state, request.tenant.context(), request.tx, result)
            .await,
    )
    .map(|tokens| no_store(Json(RetrievedToken::of(tokens, protocol.now))))
}

/// `token` with the request's DPoP proof, if it has one.
fn presented<'a>(
    headers: &'a HeaderMap,
    token: &'a str,
    target: ProofTarget<'a>,
) -> OAuthResult<Presented<'a>> {
    Ok(match dpop_proof(headers)? {
        Some(proof) => Presented::Dpop {
            token,
            proof,
            target,
        },
        None => Presented::Bearer(token),
    })
}

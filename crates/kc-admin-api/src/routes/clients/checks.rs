use kc_model::realm::UpdaterContext;
use kc_model::validation::{FieldPath, Refused};
use kc_model::{Client, Invalid, SamlSettings, SecretHash};
use kc_oidc::client_policy::{self, Setup};
use kc_storage::{ClientQuery, Page};

use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::violation::Refusal;
use crate::vocabulary::field;

/// `client` set up as the realm's client policies demand for an administrator; they may
/// replace its secret with `fresh_secret`. A policy refusing it is a field error on `oidc`.
pub(super) async fn by_policies<P>(
    request: &AdminRequest<P>,
    client: Client,
    fresh_secret: &SecretHash,
) -> Result<Client, AdminError> {
    client_policy::configured(
        request.tx.as_ref(),
        &request.realm,
        client,
        Setup {
            context: UpdaterContext::Administrator,
            now: request.now,
            fresh_secret,
        },
    )
    .await
    .map_err(|err| {
        AdminError::validation(vec![Refused::new(
            field::OIDC,
            Refusal::ClientPolicy {
                reason: err.description(),
            },
        )])
    })
}

/// Refused at `saml.idpInitiated.name` when another client's IdP-initiated logins go by the
/// name `client`'s do.
pub(super) async fn unique_idp_initiated<P>(
    request: &AdminRequest<P>,
    client: &Client,
) -> Result<(), AdminError> {
    let Some(name) = client.saml().and_then(SamlSettings::idp_initiated_name) else {
        return Ok(());
    };
    let query = ClientQuery {
        idp_initiated: Some(name.clone()),
        ..ClientQuery::default()
    };
    let taken = request
        .tx
        .clients()
        .search(request.context(), &query, Page::ALL)
        .await?
        .iter()
        .any(|other| other.id != client.id);
    if taken {
        Err(AdminError::validation(vec![Refused::new(
            FieldPath::member(field::SAML)
                .at(field::IDP_INITIATED)
                .at(field::NAME),
            Invalid::Duplicate,
        )]))
    } else {
        Ok(())
    }
}

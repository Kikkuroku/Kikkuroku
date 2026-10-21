use kc_authn::vocabulary::field;
use kc_authn::{Form, Page};
use kc_model::{
    AuthenticationSession, Client, ClientScope, ConsentScreen, Prompt, User, UserConsent,
};
use kc_oidc::{GrantedScopes, ScopeRequest};

use crate::error::LoginResult;
use crate::service::Browser;

/// The scopes shown on consent screens that `user` has not consented to yet for `client`
/// (all of them with `prompt=consent`); empty when the client does not ask for consent.
pub(crate) async fn missing(
    browser: Browser<'_>,
    client: &Client,
    session: &AuthenticationSession,
    user: &User,
) -> LoginResult<Vec<ClientScope>> {
    if !client.consent_required {
        return Ok(Vec::new());
    }
    let context = browser.realm.context();
    let realm_scopes = browser.tx.client_scopes().list(context).await?;
    let granted = GrantedScopes::grant(
        client,
        realm_scopes,
        &ScopeRequest::parse(session.request.scope.as_deref()),
    )?;
    let shown = granted
        .scopes()
        .iter()
        .filter(|scope| scope.consent_screen != ConsentScreen::Hidden);
    if session.request.prompt.contains(&Prompt::Consent) {
        return Ok(shown.cloned().collect());
    }
    let given = browser
        .tx
        .user_consents()
        .get(context, user.id, client.id)
        .await?
        .map(|consent| consent.scopes)
        .unwrap_or_default();
    Ok(shown
        .filter(|scope| !given.contains(&scope.id))
        .cloned()
        .collect())
}

pub(crate) fn accepted(form: &Form) -> bool {
    form.get(field::CONSENT) == Some(field::CONSENT_ACCEPT)
}

pub(crate) fn page(client: &Client, scopes: &[ClientScope]) -> Page {
    Page::Consent {
        client: client
            .name
            .clone()
            .unwrap_or_else(|| client.client_id.to_string()),
        scopes: scopes
            .iter()
            .map(|scope| match &scope.consent_screen {
                ConsentScreen::ShownAs(text) => text.clone(),
                _ => scope
                    .description
                    .clone()
                    .unwrap_or_else(|| scope.name.to_string()),
            })
            .collect(),
    }
}

/// Records consent to `scopes` in addition to what the user consented to before.
pub(crate) async fn grant(
    browser: Browser<'_>,
    client: &Client,
    user: &User,
    scopes: &[ClientScope],
) -> LoginResult<()> {
    let context = browser.realm.context();
    let now = browser.issuer.now;
    let consents = browser.tx.user_consents();
    let ids = scopes.iter().map(|scope| scope.id);
    match consents.get(context, user.id, client.id).await? {
        Some(existing) => consents.update(existing.granting(ids, now)).await?,
        None => {
            consents
                .create(UserConsent::new(context, user.id, client.id, now).granting(ids, now))
                .await?
        }
    };
    Ok(())
}

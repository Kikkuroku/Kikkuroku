use kc_authn::vocabulary::field;
use kc_authn::{ConsentLasting, Form, Message, Page};
use kc_model::vocabulary::scope;
use kc_model::{
    AuthenticationSession, Client, ClientScope, ConsentScreen, Prompt, RegistrationAuth,
    ResourceIndicator, User, UserConsent,
};
use kc_oidc::{GrantedScopes, ScopeRequest};

use crate::error::LoginResult;
use crate::service::Browser;
use crate::vocabulary::consent;

/// What a consent page asks for: the scopes shown on consent screens that `user` has not
/// consented to yet for `client` (all of them with `prompt=consent`) and the delegation scopes,
/// consented to at every login, none when the client does not ask for consent; and how long
/// the access lasts.
pub(crate) struct Missing {
    pub(crate) scopes: Vec<ClientScope>,
    pub(crate) lasting: ConsentLasting,
}

pub(crate) async fn missing(
    browser: Browser<'_>,
    client: &Client,
    session: &AuthenticationSession,
    user: &User,
) -> LoginResult<Missing> {
    if !client.consent_required {
        return Ok(Missing {
            scopes: Vec::new(),
            lasting: ConsentLasting::Session,
        });
    }
    let context = browser.realm.context();
    let realm_scopes = browser.tx.client_scopes().list(context).await?;
    let granted = GrantedScopes::grant(
        client,
        realm_scopes,
        &ScopeRequest::parse(session.request.scope()),
    )?;
    let lasting = if granted.contains(scope::OFFLINE_ACCESS) {
        ConsentLasting::UntilRevoked
    } else {
        ConsentLasting::Session
    };
    let shown = granted
        .scopes()
        .iter()
        .filter(|scope| scope.consent_screen != ConsentScreen::Hidden);
    if session.request.prompt.contains(&Prompt::Consent) {
        return Ok(Missing {
            scopes: shown.cloned().collect(),
            lasting,
        });
    }
    let given = browser
        .tx
        .user_consents()
        .get(context, user.id, client.id)
        .await?
        .map(|consent| consent.scopes)
        .unwrap_or_default();
    Ok(Missing {
        scopes: shown
            .filter(|scope| scope.parameter.delegates() || !given.contains(&scope.id))
            .cloned()
            .collect(),
        lasting,
    })
}

pub(crate) fn accepted(form: &Form) -> bool {
    form.get(field::CONSENT) == Some(field::CONSENT_ACCEPT)
}

/// The consent page for `missing` at `resources`; a delegation scope names the delegate
/// `request` asks for. A client that registered itself without a token comes with a warning:
/// no administrator reviewed it.
pub(crate) fn page<'r>(
    client: &Client,
    missing: &Missing,
    request: &ScopeRequest,
    resources: impl IntoIterator<Item = &'r ResourceIndicator>,
) -> Page {
    Page::Consent {
        client: client
            .name
            .clone()
            .unwrap_or_else(|| client.client_id.to_string()),
        scopes: missing
            .scopes
            .iter()
            .map(|scope| {
                let text = match &scope.consent_screen {
                    ConsentScreen::ShownAs(text) => text.clone(),
                    _ => scope
                        .description
                        .clone()
                        .unwrap_or_else(|| scope.name.to_string()),
                };
                request
                    .arguments(scope)
                    .filter(|_| scope.parameter.delegates())
                    .fold(text, |text, delegate| {
                        [text.as_str(), consent::DELEGATE_SEPARATOR, delegate].concat()
                    })
            })
            .collect(),
        resources: resources
            .into_iter()
            .map(|resource| resource.as_str().to_owned())
            .collect(),
        lasting: missing.lasting,
        message: client
            .registration
            .as_ref()
            .filter(|registration| registration.auth == RegistrationAuth::Anonymous)
            .map(|_| Message::UnreviewedClient),
    }
}

/// Records consent to `scopes` in addition to what the user consented to before; consent to
/// delegation scopes is not kept.
pub(crate) async fn grant(
    browser: Browser<'_>,
    client: &Client,
    user: &User,
    scopes: &[ClientScope],
) -> LoginResult<()> {
    let context = browser.realm.context();
    let now = browser.issuer.now;
    let consents = browser.tx.user_consents();
    let ids = scopes
        .iter()
        .filter(|scope| !scope.parameter.delegates())
        .map(|scope| scope.id);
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

#[cfg(test)]
mod tests {
    use kc_model::{ClientId, ClientRegistration, RealmId, SecretHash, TenantContext, TenantId};

    use super::*;

    const ALGORITHM: &str = "sha256";
    const DIGEST: &str = "digest";

    fn client(registration: Option<RegistrationAuth>) -> Client {
        Client {
            registration: registration.map(|auth| ClientRegistration {
                token: SecretHash::from_digest(ALGORITHM, DIGEST),
                auth,
            }),
            ..Client::new(
                ClientId::generate(),
                TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
                "registered".parse().unwrap(),
            )
        }
    }

    fn message(client: &Client) -> Option<Message> {
        let missing = Missing {
            scopes: Vec::new(),
            lasting: ConsentLasting::Session,
        };
        match page(client, &missing, &ScopeRequest::default(), []) {
            Page::Consent { message, .. } => message,
            _ => None,
        }
    }

    #[test]
    fn clients_that_registered_themselves_without_a_token_come_with_a_warning() {
        assert_eq!(
            message(&client(Some(RegistrationAuth::Anonymous))),
            Some(Message::UnreviewedClient)
        );
        assert_eq!(
            message(&client(Some(RegistrationAuth::Authenticated))),
            None
        );
        assert_eq!(message(&client(None)), None);
    }
}

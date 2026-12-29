use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{Client, ClientIdentifier, Locale, UserId, UserSessionId};
use url::Url;

use super::with_query;
use crate::client_policy::{PolicyEvent, enforce};
use crate::endpoint::EndpointContext;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::issue::Issuer;
use crate::params::Params;
use crate::token::{IdToken, verify};
use crate::vocabulary::param;

/// A valid RP-initiated logout request (OpenID Connect RP-Initiated Logout 1.0 section 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutRequest {
    /// The enabled client named by `client_id` or, without it, by the hint.
    pub client: Option<Client>,
    pub hint: Option<IdTokenHint>,
    pub redirect: Option<PostLogoutRedirect>,
    /// The valid tags of `ui_locales`, in the order given.
    pub ui_locales: Vec<Locale>,
}

/// What a verified `id_token_hint` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdTokenHint {
    pub subject: UserId,
    pub session: Option<UserSessionId>,
    pub client: ClientIdentifier,
    /// How fresh the token is: an expired one still names its client and session.
    pub age: HintAge,
}

/// Whether an `id_token_hint` is still within its lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HintAge {
    Current,
    Expired,
}

/// A `post_logout_redirect_uri` registered for the request's client, and its `state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostLogoutRedirect {
    pub uri: Url,
    pub state: Option<String>,
}

/// What to do with a valid request, given the session of the browser's SSO cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutDecision {
    /// End the session without asking: the browser holds it and a hint that has not expired
    /// names it.
    LogOut(UserSessionId),
    /// Ask the user before ending the session: the browser's, when there is no hint, an
    /// expired one or one naming another session; or the one a hint names to a browser that
    /// holds none, which confirming only ends for a browser that holds it by then.
    Confirm(UserSessionId),
    /// There is no session to end.
    NoSession,
}

impl LogoutRequest {
    /// Validates the request's parameters and, when it names a client, checks it against the
    /// realm's client policies. Every error is shown to the user: RP-Initiated Logout 1.0
    /// defines no error redirect, and a `post_logout_redirect_uri` that failed validation must
    /// not be used.
    pub async fn validate(ctx: &EndpointContext<'_>, params: &Params) -> OAuthResult<Self> {
        let hint = params
            .get(param::ID_TOKEN_HINT)
            .map(|token| IdTokenHint::verify(token, &ctx.issuer))
            .transpose()?;
        let client = match requested_client(params.get(param::CLIENT_ID), hint.as_ref())? {
            Some(client_id) => Some(enabled_client(ctx, client_id).await?),
            None => None,
        };
        let redirect = params
            .get(param::POST_LOGOUT_REDIRECT_URI)
            .map(|uri| {
                PostLogoutRedirect::registered(client.as_ref(), uri, params.get(param::STATE))
            })
            .transpose()?;
        if let Some(client) = &client {
            let event = PolicyEvent::Logout {
                client,
                redirect: redirect.as_ref().map(|redirect| &redirect.uri),
            };
            enforce(ctx.tx, ctx.realm, event).await?;
        }
        Ok(Self {
            client,
            hint,
            redirect,
            ui_locales: ui_locales(params.get(param::UI_LOCALES)),
        })
    }

    /// A hint is no authority to end a session: whoever holds an ID token, of any age, would
    /// otherwise sign its user out. Only the browser that holds the session ends it.
    pub fn decide(&self, browser_session: Option<UserSessionId>) -> LogoutDecision {
        let hinted = self.hint.as_ref().and_then(|hint| hint.session);
        let current = self
            .hint
            .as_ref()
            .is_some_and(|hint| hint.age == HintAge::Current);
        match (browser_session, hinted) {
            (Some(browser), Some(hinted)) if browser == hinted && current => {
                LogoutDecision::LogOut(browser)
            }
            (Some(browser), _) => LogoutDecision::Confirm(browser),
            (None, Some(hinted)) => LogoutDecision::Confirm(hinted),
            (None, None) => LogoutDecision::NoSession,
        }
    }
}

impl IdTokenHint {
    /// The hint if `token` is an ID token from `issuer`; expired tokens are accepted.
    pub fn verify(token: &str, issuer: &Issuer<'_>) -> OAuthResult<Self> {
        let invalid = || OAuthError::from(Reason::InvalidIdTokenHint);
        let claims: IdToken = verify(token, issuer.keys).map_err(|_| invalid())?;
        (claims.iss == issuer.url && claims.aud.contains(claims.azp.as_str()))
            .then_some(Self {
                subject: claims.sub,
                session: claims.sid,
                client: claims.azp,
                age: if claims.exp > issuer.now.unix_seconds() {
                    HintAge::Current
                } else {
                    HintAge::Expired
                },
            })
            .ok_or_else(invalid)
    }
}

impl PostLogoutRedirect {
    /// Where the browser goes after logout: `uri` with `state` added to its query.
    pub fn location(&self) -> Url {
        self.state.as_deref().map_or_else(
            || self.uri.clone(),
            |state| with_query(&self.uri, &[(param::STATE, state)]),
        )
    }

    /// `uri` if `client` allows exactly this URI after logout.
    fn registered(client: Option<&Client>, uri: &str, state: Option<&str>) -> OAuthResult<Self> {
        let client = client.ok_or(Reason::PostLogoutRedirectWithoutClient)?;
        client
            .oidc()
            .and_then(|settings| {
                settings
                    .post_logout_uris()
                    .find(|registered| registered.as_str() == uri)
            })
            .map(|uri| Self {
                uri: uri.clone(),
                state: state.map(str::to_owned),
            })
            .ok_or_else(|| Reason::PostLogoutRedirectUriMismatch.into())
    }
}

/// The `client_id` the request is for: the parameter, which must name the hint's client, or
/// else the hint's client.
fn requested_client<'a>(
    client_id: Option<&'a str>,
    hint: Option<&'a IdTokenHint>,
) -> OAuthResult<Option<&'a str>> {
    match (client_id, hint) {
        (Some(client_id), Some(hint)) if hint.client.as_str() != client_id => {
            Err(Reason::LogoutClientMismatch.into())
        }
        (Some(client_id), _) => Ok(Some(client_id)),
        (None, hint) => Ok(hint.map(|hint| hint.client.as_str())),
    }
}

async fn enabled_client(ctx: &EndpointContext<'_>, client_id: &str) -> OAuthResult<Client> {
    let unknown = || OAuthError::from(Reason::UnknownClient);
    let client_id: ClientIdentifier = client_id.parse().map_err(|_| unknown())?;
    ctx.tx
        .clients()
        .get_by_client_id(ctx.realm.context(), &client_id)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(unknown)
}

fn ui_locales(raw: Option<&str>) -> Vec<Locale> {
    raw.into_iter()
        .flat_map(|raw| raw.split(SPACE_DELIMITED))
        .filter_map(|tag| tag.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kc_model::{ClientId, OidcSettings, PostLogoutRedirects, RealmId, TenantContext, TenantId};

    use super::*;

    const LOGGED_OUT: &str = "https://app.example/logged-out";

    fn client() -> Client {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Client::new(ClientId::generate(), realm, "app".parse().unwrap()).with_oidc(OidcSettings {
            post_logout_redirect_uris: BTreeSet::from([Url::parse(LOGGED_OUT).unwrap()]),
            ..OidcSettings::default()
        })
    }

    fn hint(session: Option<UserSessionId>) -> IdTokenHint {
        IdTokenHint {
            subject: UserId::generate(),
            session,
            client: "app".parse().unwrap(),
            age: HintAge::Current,
        }
    }

    fn request(hint: Option<IdTokenHint>) -> LogoutRequest {
        LogoutRequest {
            client: None,
            hint,
            redirect: None,
            ui_locales: Vec::new(),
        }
    }

    fn reason<T: std::fmt::Debug>(result: OAuthResult<T>) -> Reason {
        result.unwrap_err().reason().clone()
    }

    #[test]
    fn client_id_must_name_the_hints_client() {
        let hint = hint(None);
        assert_eq!(requested_client(None, Some(&hint)).unwrap(), Some("app"));
        assert_eq!(
            requested_client(Some("app"), Some(&hint)).unwrap(),
            Some("app")
        );
        assert_eq!(requested_client(Some("web"), None).unwrap(), Some("web"));
        assert_eq!(requested_client(None, None).unwrap(), None);
        assert_eq!(
            reason(requested_client(Some("web"), Some(&hint))),
            Reason::LogoutClientMismatch
        );
    }

    #[test]
    fn redirects_need_a_client_and_an_exactly_registered_uri() {
        let client = client();
        let redirect =
            PostLogoutRedirect::registered(Some(&client), LOGGED_OUT, Some("a b")).unwrap();
        assert_eq!(
            redirect.location().as_str(),
            "https://app.example/logged-out?state=a+b"
        );
        let stateless = PostLogoutRedirect::registered(Some(&client), LOGGED_OUT, None).unwrap();
        assert_eq!(stateless.location().as_str(), LOGGED_OUT);
        assert_eq!(
            reason(PostLogoutRedirect::registered(
                Some(&client),
                "https://app.example/logged-out/",
                None
            )),
            Reason::PostLogoutRedirectUriMismatch
        );
        assert_eq!(
            reason(PostLogoutRedirect::registered(None, LOGGED_OUT, None)),
            Reason::PostLogoutRedirectWithoutClient
        );
    }

    #[test]
    fn redirect_uris_count_after_logout_only_when_the_client_says_so() {
        const CALLBACK: &str = "https://app.example/callback";
        let listed = client().with_oidc(OidcSettings {
            redirect_uris: BTreeSet::from([Url::parse(CALLBACK).unwrap()]),
            ..client().oidc().cloned().unwrap()
        });
        assert_eq!(
            reason(PostLogoutRedirect::registered(
                Some(&listed),
                CALLBACK,
                None
            )),
            Reason::PostLogoutRedirectUriMismatch
        );
        let also = listed.clone().with_oidc(OidcSettings {
            post_logout_redirects: PostLogoutRedirects::AlsoRedirectUris,
            ..listed.oidc().cloned().unwrap()
        });
        assert!(PostLogoutRedirect::registered(Some(&also), CALLBACK, None).is_ok());
        assert!(PostLogoutRedirect::registered(Some(&also), LOGGED_OUT, None).is_ok());
    }

    #[test]
    fn invalid_locale_tags_are_skipped() {
        let tags: Vec<String> = ui_locales(Some("de-CH  fr_FR en"))
            .into_iter()
            .map(|locale| locale.as_str().to_owned())
            .collect();
        assert_eq!(tags, ["de-CH", "en"]);
        assert_eq!(ui_locales(None), Vec::<Locale>::new());
    }

    #[test]
    fn only_the_hinted_session_ends_without_confirmation() {
        let hinted = UserSessionId::generate();
        let other = UserSessionId::generate();
        let with_hint = request(Some(hint(Some(hinted))));
        assert_eq!(
            with_hint.decide(Some(hinted)),
            LogoutDecision::LogOut(hinted)
        );
        assert_eq!(
            with_hint.decide(None),
            LogoutDecision::Confirm(hinted),
            "a hint alone ends no session"
        );
        assert_eq!(
            with_hint.decide(Some(other)),
            LogoutDecision::Confirm(other)
        );
        let expired = request(Some(IdTokenHint {
            age: HintAge::Expired,
            ..hint(Some(hinted))
        }));
        assert_eq!(
            expired.decide(Some(hinted)),
            LogoutDecision::Confirm(hinted),
            "an expired hint never skips the confirmation"
        );
        assert_eq!(expired.decide(None), LogoutDecision::Confirm(hinted));
        let without_sid = request(Some(hint(None)));
        assert_eq!(
            without_sid.decide(Some(other)),
            LogoutDecision::Confirm(other)
        );
        assert_eq!(without_sid.decide(None), LogoutDecision::NoSession);
        let without_hint = request(None);
        assert_eq!(
            without_hint.decide(Some(other)),
            LogoutDecision::Confirm(other)
        );
        assert_eq!(without_hint.decide(None), LogoutDecision::NoSession);
    }
}

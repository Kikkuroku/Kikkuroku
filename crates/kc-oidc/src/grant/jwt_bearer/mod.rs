mod assertion;
mod keys;

use crate::grant::set_up::set_up;
use std::fmt;
use std::iter;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::TimeDelta;
use kc_core::user_session_expiry;
use kc_crypto::{Jwk, UnverifiedJws};
use kc_model::{
    Alias, AssertionTrust, BrokerSession, ClientSession, GrantType, IdentityProvider, KeyAlgorithm,
    SessionKind, SingleUseEntry, Timestamp, User, UserSession, UserSessionId,
};
use kc_storage::Page;

use self::assertion::{Accepted, AssertionClaims, claimed_issuer, refused};
pub use self::keys::{NoProviderKeys, ProviderKeys};
use super::pipeline::{consented, load_subject, mappers, realm_scopes};
use super::{Grant, GrantContext};
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::issue::{Issuance, TokenResponse, access_token_lifespan};
use crate::organization::OrganizationSelection;
use crate::params::Params;
use crate::restriction::{AudienceRestriction, requested_resources};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::single_use;
use crate::vocabulary::grant_assertion::{
    ACCOUNT_NOT_SET_UP, ALGORITHM, AMBIGUOUS_ISSUER, KEYS_UNAVAILABLE, MALFORMED,
    PROVIDER_NOT_ALLOWED, REPLAYED, SIGNATURE, UNKNOWN_ISSUER, UNLINKED_SUBJECT,
};
use crate::vocabulary::param;
use crate::vocabulary::single_use::GRANT_ASSERTION;

/// The JWT bearer grant (RFC 7523 section 2.1): a confidential client presents a JWT that an
/// identity provider of the realm issued about one of its users, and gets an access token, and
/// an ID token with `openid`, for the user linked to that subject. No refresh token is issued;
/// the tokens belong to a session of their own that ends when they expire.
#[derive(Clone)]
pub struct JwtBearerGrant {
    keys: Arc<dyn ProviderKeys>,
    audience_paths: Vec<String>,
}

impl JwtBearerGrant {
    /// Verifying assertions with the keys `keys` fetches; they have to name the issuer as
    /// audience.
    pub fn new(keys: Arc<dyn ProviderKeys>) -> Self {
        Self {
            keys,
            audience_paths: Vec::new(),
        }
    }

    /// Also accepting the issuer followed by `path`, e.g. the token endpoint, as audience.
    #[must_use]
    pub fn with_audience_path(self, path: impl Into<String>) -> Self {
        Self {
            audience_paths: self
                .audience_paths
                .into_iter()
                .chain([path.into()])
                .collect(),
            ..self
        }
    }

    /// What assertions may name as audience at `issuer`.
    fn audiences(&self, issuer: &str) -> Vec<String> {
        iter::once(issuer.to_owned())
            .chain(
                self.audience_paths
                    .iter()
                    .map(|path| [issuer, path.as_str()].concat()),
            )
            .collect()
    }

    /// The claims of `jws`, once it verifies with one of `provider`'s keys under an algorithm
    /// `trust` allows.
    async fn verified(
        &self,
        provider: &IdentityProvider,
        trust: &AssertionTrust<'_>,
        jws: UnverifiedJws,
    ) -> OAuthResult<AssertionClaims> {
        let algorithm = jws.header().alg;
        let allowed = !algorithm.is_symmetric()
            && trust
                .settings
                .signature_algorithm
                .is_none_or(|only| KeyAlgorithm::from(only) == algorithm);
        if !allowed {
            return Err(refused(ALGORITHM));
        }
        let kid = jws.header().kid.clone();
        let key = self.key(provider, kid.as_deref()).await?;
        let payload = jws.verify(&key).map_err(|_| refused(SIGNATURE))?;
        AssertionClaims::parse(&payload)
    }

    /// The provider's signing key named `kid`, its keys fetched again when they lack it.
    async fn key(&self, provider: &IdentityProvider, kid: Option<&str>) -> OAuthResult<Jwk> {
        let unavailable = |_: OAuthError| refused(KEYS_UNAVAILABLE);
        let cached = self.keys.resolve(provider).await.map_err(unavailable)?;
        match cached.signing_key(kid) {
            Some(key) => Ok(key.clone()),
            None => self
                .keys
                .refresh(provider)
                .await
                .map_err(unavailable)?
                .signing_key(kid)
                .cloned()
                .ok_or_else(|| refused(SIGNATURE)),
        }
    }
}

impl Default for JwtBearerGrant {
    /// Without keys of identity providers: every assertion is refused.
    fn default() -> Self {
        Self::new(Arc::new(NoProviderKeys))
    }
}

impl fmt::Debug for JwtBearerGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtBearerGrant")
            .field("audience_paths", &self.audience_paths)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Grant for JwtBearerGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::JwtBearer
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        if ctx.client.is_public() {
            return Err(Reason::PublicClientGrant.into());
        }
        let restriction =
            AudienceRestriction::default().narrowed(requested_resources(params)?, ctx.client)?;
        let jws = UnverifiedJws::parse(params.require(param::ASSERTION)?)
            .map_err(|_| refused(MALFORMED))?;
        let provider = trusting_provider(ctx, &claimed_issuer(&jws)?).await?;
        let allowed = ctx
            .client
            .oidc()
            .is_some_and(|settings| settings.assertion_providers.contains(&provider.alias));
        if !allowed {
            return Err(refused(PROVIDER_NOT_ALLOWED));
        }
        let trust = provider
            .assertion_trust()
            .ok_or_else(|| refused(UNKNOWN_ISSUER))?;
        let accepted = self.verified(&provider, &trust, jws).await?.accepted(
            &trust,
            &self.audiences(ctx.issuer.url),
            ctx.issuer.now,
        )?;
        if let Some(jti) = &accepted.single_use {
            first_use(ctx, &provider, jti, accepted.usable_until).await?;
        }
        let user = linked_user(ctx, &provider.alias, &accepted.subject).await?;
        let granted = GrantedScopes::grant(
            ctx.client,
            realm_scopes(ctx).await?,
            &ScopeRequest::parse(params.get(param::SCOPE)),
        )?;
        if !consented(ctx, &user, &granted).await? {
            return Err(Reason::AssertionConsentMissing.into());
        }
        issue(
            ctx,
            &user,
            &provider.alias,
            accepted,
            (&granted, &restriction),
        )
        .await
    }
}

/// The one enabled provider that accepts assertions of `issuer`.
async fn trusting_provider(ctx: &GrantContext<'_>, issuer: &str) -> OAuthResult<IdentityProvider> {
    let trusting: Vec<IdentityProvider> = ctx
        .tx
        .identity_providers()
        .list(ctx.realm.context(), None, Page::ALL)
        .await?
        .into_iter()
        .filter(|provider| {
            provider
                .assertion_trust()
                .is_some_and(|trust| trust.issuer == issuer)
        })
        .collect();
    <[IdentityProvider; 1]>::try_from(trusting)
        .map(|[provider]| provider)
        .map_err(|others| {
            refused(if others.is_empty() {
                UNKNOWN_ISSUER
            } else {
                AMBIGUOUS_ISSUER
            })
        })
}

/// Refused when `provider`'s assertion `jti` was exchanged before; remembered until `until`.
async fn first_use(
    ctx: &GrantContext<'_>,
    provider: &IdentityProvider,
    jti: &str,
    until: Timestamp,
) -> OAuthResult<()> {
    let entry = SingleUseEntry::new(
        ctx.realm.context(),
        single_use::key(GRANT_ASSERTION, &[&provider.id.to_string(), jti]),
        until,
    );
    if ctx
        .tx
        .single_use()
        .put_if_absent(entry, ctx.issuer.now)
        .await?
    {
        Ok(())
    } else {
        Err(refused(REPLAYED))
    }
}

/// The enabled user linked to `subject` at `provider`, without pending required actions.
async fn linked_user(ctx: &GrantContext<'_>, provider: &Alias, subject: &str) -> OAuthResult<User> {
    let realm = ctx.realm.context();
    let identity = ctx
        .tx
        .federated_identities()
        .get_by_subject(realm, provider, subject)
        .await?
        .ok_or_else(|| refused(UNLINKED_SUBJECT))?;
    let user = ctx
        .tx
        .users()
        .get(realm, identity.user_id)
        .await?
        .filter(|user| user.enabled)
        .ok_or(Reason::UserInactive)?;
    if set_up(&user) {
        Ok(user)
    } else {
        Err(refused(ACCOUNT_NOT_SET_UP))
    }
}

/// An access token kept to `restriction`, and an ID token with `openid`, for `user` in a new
/// session from `provider` that ends when the access token expires.
async fn issue(
    ctx: &GrantContext<'_>,
    user: &User,
    provider: &Alias,
    accepted: Accepted,
    (granted, restriction): (&GrantedScopes, &AudienceRestriction),
) -> OAuthResult<TokenResponse> {
    let now = ctx.issuer.now;
    let lifespan_end = TimeDelta::from_std(access_token_lifespan(ctx.realm, ctx.client))
        .ok()
        .and_then(|lifespan| now.checked_add_signed(lifespan))
        .unwrap_or(now);
    let session_end =
        user_session_expiry(&ctx.realm.sessions, SessionKind::Online, false, now, now);
    let expires_at = accepted
        .tokens_until
        .into_iter()
        .fold(lifespan_end.min(session_end), Timestamp::min);
    let session = ctx
        .tx
        .user_sessions()
        .create(UserSession {
            broker: Some(BrokerSession {
                identity_provider: provider.clone(),
                session_id: None,
                subject: accepted.subject,
            }),
            ..UserSession::new(
                UserSessionId::generate(),
                ctx.realm.context(),
                user.id,
                SessionKind::Online,
                now,
                expires_at,
            )
        })
        .await?;
    let client_session = ctx
        .tx
        .client_sessions()
        .put(ClientSession {
            scopes: granted.ids(),
            ..ClientSession::new(&session, ctx.client.id, now, expires_at)
        })
        .await?;
    let mappers = mappers(ctx.client, granted);
    let subject = load_subject(
        ctx,
        user,
        Some(&session),
        granted,
        &mappers,
        None,
        &OrganizationSelection::Unrestricted,
    )
    .await?;
    let confirmation = ctx.confirmation();
    let issuance = Issuance {
        tx: ctx.tx,
        realm: ctx.realm,
        subject: &subject,
        scopes: granted,
        client_session: Some(&client_session),
        mappers: &mappers,
        registry: ctx.registry,
        requested_audience: restriction,
        confirmation: confirmation.as_ref(),
        actor: None,
    };
    let access = ctx.issuer.access_token(&issuance).await?;
    let id = if granted.openid() {
        Some(
            ctx.issuer
                .id_token(&issuance, None, Some(&access.token), None)
                .await?,
        )
    } else {
        None
    };
    Ok(ctx.issuer.response(access, None, id))
}

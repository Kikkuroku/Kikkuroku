//! What a client would get for a user, computed as the endpoints compute it and issued to no
//! one.

mod attribution;
mod login;

use std::fmt;

use kc_crypto::KeyRing;
use kc_model::vocabulary::claim;
use kc_model::vocabulary::scope::OPENID;
use kc_model::{Client, ClientScope, ProtocolMapper, Realm, Timestamp, TokenTarget, User};
use kc_storage::TenantTransaction;

pub use self::attribution::{PreviewedMapper, PreviewedToken};
use self::attribution::{Source, Trace, attributed};
use self::login::Login;
use crate::claims::{Claims, MappedToken, MapperRegistry, TokenSubject};
use crate::endpoint::{to_claims, token_claims, token_scopes, user_claims};
use crate::error::OAuthResult;
use crate::grant::{GrantContext, UNCHECKED, load_subject};
use crate::issue::{Issuance, Issuer, access_token_target};
use crate::restriction::AudienceRestriction;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::token::AccessToken;

/// Claims only an issued token has.
const ISSUED_ONLY: [&str; 2] = [claim::JWT_ID, claim::SESSION_ID];

/// The tokens to preview: those `client` would get for `user` when it asked for `scope`.
#[derive(Clone, Copy)]
pub struct PreviewRequest<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub user: &'a User,
    pub scope: &'a ScopeRequest,
    /// The realm's issuer identifier.
    pub issuer: &'a str,
    pub registry: &'a MapperRegistry,
    pub now: Timestamp,
}

/// The claims of the tokens and answers, without those only an issued token has.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenPreview {
    pub scopes: GrantedScopes,
    pub access_token: Claims,
    /// `None` when no ID token would be issued: without `openid`, or for a client acting as
    /// its service account.
    pub id_token: Option<Claims>,
    /// `None` without `openid`, when userinfo refuses the access token.
    pub userinfo: Option<Claims>,
    pub introspection: Claims,
    /// The mappers of the granted scopes, then the client's own.
    pub mappers: Vec<PreviewedMapper>,
}

impl fmt::Debug for PreviewRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreviewRequest")
            .field("realm", &self.realm.name)
            .field("client", &self.client.client_id)
            .field("user", &self.user.id)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// Previews the tokens of a login of the user happening now, or of the client credentials
/// grant when the user is the client's service account. Fails as the login does for scopes the
/// client does not have and for organizations the user is not in; a user who would have to
/// choose an organization is shown with all of theirs. Writes nothing.
pub async fn preview(request: &PreviewRequest<'_>) -> OAuthResult<TokenPreview> {
    let keys = KeyRing::default();
    let realm_scopes = request
        .tx
        .client_scopes()
        .list(request.realm.context())
        .await?;
    let asked = request.scope;
    let scopes = GrantedScopes::grant(request.client, realm_scopes.clone(), asked)?;
    let login = Login::of(request, &scopes).await?;
    let previewing = Previewing {
        ctx: GrantContext {
            tx: request.tx,
            realm: request.realm,
            client: request.client,
            issuer: Issuer {
                url: request.issuer,
                keys: &keys,
                now: request.now,
            },
            registry: request.registry,
            dpop: None,
            certificate: None,
            accounts: &UNCHECKED,
        },
        user: request.user,
        login: &login,
        realm_scopes,
    };
    let applying = previewing.applying(&scopes).await?;
    let issued = previewing.issued(&scopes, &applying).await?;
    let introspection = previewing.introspection(&issued.access).await?;
    let userinfo = if scopes.openid() {
        Some(previewing.userinfo(&issued.access.scope).await?)
    } else {
        None
    };
    let traces = [
        (PreviewedToken::Access, Some(&issued.trace)),
        (PreviewedToken::Id, traced(issued.id.as_ref())),
        (PreviewedToken::UserInfo, traced(userinfo.as_ref())),
        (PreviewedToken::Introspection, Some(&introspection.1)),
    ];
    Ok(TokenPreview {
        mappers: attributed(&applying.sources, &traces),
        access_token: without_issued(to_claims(&issued.access)?),
        id_token: issued.id.map(|(claims, _)| without_issued(claims)),
        userinfo: userinfo.map(|(claims, _)| claims),
        introspection: without_issued(introspection.0),
        scopes,
    })
}

/// The claims of a token or answer, and which mappers wrote them.
type Traced = (Claims, Trace);

fn traced(traced: Option<&Traced>) -> Option<&Trace> {
    traced.map(|(_, trace)| trace)
}

fn without_issued(claims: Claims) -> Claims {
    claims
        .into_iter()
        .filter(|(name, _)| !ISSUED_ONLY.contains(&name.as_str()))
        .collect()
}

struct Previewing<'a> {
    ctx: GrantContext<'a>,
    user: &'a User,
    login: &'a Login,
    realm_scopes: Vec<ClientScope>,
}

/// The mappers of some scopes and of the client, and the subject they read.
struct Applying {
    sources: Vec<Source>,
    subject: TokenSubject,
}

/// What the token endpoint would issue.
struct Issued {
    access: AccessToken,
    trace: Trace,
    id: Option<Traced>,
}

impl Previewing<'_> {
    async fn applying(&self, scopes: &GrantedScopes) -> OAuthResult<Applying> {
        let sources = Source::all(self.ctx.client, scopes);
        let subject = load_subject(
            &self.ctx,
            self.user,
            self.login.session(),
            scopes,
            &mappers(&sources),
            None,
            self.login.organizations(),
        )
        .await?;
        Ok(Applying { sources, subject })
    }

    async fn issued(&self, scopes: &GrantedScopes, applying: &Applying) -> OAuthResult<Issued> {
        let restriction = AudienceRestriction::default();
        let mappers = mappers(&applying.sources);
        let issuance = Issuance {
            tx: self.ctx.tx,
            realm: self.ctx.realm,
            subject: &applying.subject,
            scopes,
            client_session: self.login.client_session(),
            mappers: &mappers,
            registry: self.ctx.registry,
            requested_audience: &restriction,
            confirmation: None,
            actor: None,
        };
        let issuer = self.ctx.issuer;
        let target = access_token_target(self.ctx.client);
        let (mapped, trace) = self.trace(applying, target).await?;
        let access = issuer.access_token_of(&issuance, mapped);
        let id = if scopes.openid() && self.login.session().is_some() {
            let (mapped, trace) = self.trace(applying, TokenTarget::IdToken).await?;
            Some((to_claims(&issuer.id_token_of(&issuance, mapped))?, trace))
        } else {
            None
        };
        Ok(Issued { access, trace, id })
    }

    async fn introspection(&self, access: &AccessToken) -> OAuthResult<Traced> {
        let scopes = self.presented(&access.scope, &access.scope)?;
        let applying = self.applying(&scopes).await?;
        let (mapped, trace) = self.trace(&applying, TokenTarget::Introspection).await?;
        let (mapped, _) = mapped.into_parts();
        Ok((token_claims(access.clone(), self.user, mapped)?, trace))
    }

    async fn userinfo(&self, carried: &str) -> OAuthResult<Traced> {
        let scopes = self.presented(carried, OPENID)?;
        let applying = self.applying(&scopes).await?;
        let (mapped, trace) = self.trace(&applying, TokenTarget::UserInfo).await?;
        let (mapped, _) = mapped.into_parts();
        Ok((user_claims(mapped, self.user.id), trace))
    }

    /// The scopes an endpoint asking for `asked` finds behind the access token whose `scope`
    /// claim is `carried`.
    fn presented(&self, carried: &str, asked: &str) -> OAuthResult<GrantedScopes> {
        token_scopes(
            self.ctx.client,
            self.realm_scopes.clone(),
            self.login.client_session().map(|session| &session.scopes),
            carried,
            &ScopeRequest::parse(Some(asked)),
        )
    }

    /// What the mappers contribute to `target`, and which claims each of them wrote.
    async fn trace(
        &self,
        applying: &Applying,
        target: TokenTarget,
    ) -> OAuthResult<(MappedToken, Trace)> {
        let (token, written) = self
            .ctx
            .registry
            .trace_claims(
                self.ctx.tx,
                &mappers(&applying.sources),
                target,
                &applying.subject,
            )
            .await?;
        Ok((token, Trace::of(&applying.sources, written)))
    }
}

fn mappers(sources: &[Source]) -> Vec<&ProtocolMapper> {
    sources.iter().map(|source| &source.mapper).collect()
}

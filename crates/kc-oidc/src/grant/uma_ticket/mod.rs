//! The `uma-ticket` grant without tickets: a resource server's permissions for who asks,
//! answered as a requesting party token, a decision or the granted permissions.

mod claims;
mod request;

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_authz::Identity;
use kc_authz::protection::{Granted, Protection};
use kc_core::{AuthorizationFacts, StoredFacts};
use kc_model::resource_server::{ResourceScope, ResourceServer, ServerContext};
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{
    Client, ClientIdentifier, ClientScopeId, ClientSession, GrantType, ResourceId, ResourceName,
    User, UserSession,
};

use super::pipeline::{consented, granted_within, load_subject, mappers, realm_scopes};
use super::{DecisionAnswer, Grant, GrantContext, TokenAnswer};
use crate::claims::Claims;
use crate::endpoint::{ActiveToken, EndpointContext, active};
use crate::error::{OAuthError, OAuthErrorKind, OAuthResult, Reason};
use crate::issue::{Issuance, TokenResponse};
use crate::organization::OrganizationSelection;
use crate::params::Params;
use crate::restriction::AudienceRestriction;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::token::{Authorization, GrantedPermission};
use crate::vocabulary::{param, permission_request, uma_response_mode};

/// The permissions of the resource server `audience` names (the requesting client by default)
/// for the user of `subject_token`, or without one for the client's service account. A public
/// client asks with tokens issued to itself only. Answers a
/// requesting party token for the requesting client naming the granted permissions, or with
/// `response_mode` the decision or the permissions themselves; nothing granted is refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct UmaTicketGrant;

/// Who asks: a user with the session of their token, or a client's service account.
struct Asking {
    user: User,
    session: Option<UserSession>,
    /// The client the identity's token was issued to.
    client: Client,
    scopes: BTreeSet<String>,
    /// The token of a user, kept for the scopes of a requesting party token.
    token: Option<ActiveToken>,
}

/// What the resource server decided for who asks.
struct Decided {
    asking: Asking,
    server: ClientIdentifier,
    permissions: Vec<GrantedPermission>,
}

#[async_trait]
impl Grant for UmaTicketGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::UmaTicket
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        decided(ctx, params).await?.token(ctx, params).await
    }

    async fn answer(&self, ctx: &GrantContext<'_>, params: &Params) -> OAuthResult<TokenAnswer> {
        match params.get(param::RESPONSE_MODE) {
            None => self.exchange(ctx, params).await.map(TokenAnswer::Tokens),
            Some(uma_response_mode::DECISION) => decided(ctx, params)
                .await
                .map(|_| TokenAnswer::Decision(DecisionAnswer { result: true })),
            Some(uma_response_mode::PERMISSIONS) => decided(ctx, params)
                .await
                .map(|decided| TokenAnswer::Permissions(decided.permissions)),
            Some(_) => Err(Reason::UnsupportedResponseMode.into()),
        }
    }
}

async fn decided(ctx: &GrantContext<'_>, params: &Params) -> OAuthResult<Decided> {
    let (server, settings) = resource_server(ctx, params).await?;
    let asking = asking(ctx, params).await?;
    let realm = ctx.realm.context();
    let at = ServerContext::new(realm, server.id);
    let resources = ctx.tx.resources().list(at).await?;
    let scopes = ctx.tx.resource_scopes().list(at).await?;
    let permissions = ctx.tx.resource_permissions().list(at).await?;
    let policies = ctx.tx.policies().list(realm, at.owner()).await?;
    let requested = request::requested(&params.values(param::PERMISSION), &resources, &scopes)?;
    let names: BTreeMap<ResourceId, _> = resources
        .iter()
        .map(|resource| (resource.id, resource.name.clone()))
        .collect();
    let protection = Protection::compile(settings, resources, permissions, &policies)
        .map_err(|error| {
            tracing::warn!(server = %server.client_id, %error, "the resource server's policies do not compile");
            OAuthError::from(Reason::Internal)
        })?;
    let identity = identity(ctx, &server, &asking).await?;
    let granted = protection.evaluate(&identity, &requested).granted();
    if granted.is_empty() {
        return Err(Reason::RequestDenied.into());
    }
    let with_names =
        params.get(param::RESPONSE_INCLUDE_RESOURCE_NAME) != Some(permission_request::FALSE);
    Ok(Decided {
        asking,
        server: server.client_id,
        permissions: granted
            .iter()
            .map(|granted| permission(granted, &names, &scopes, with_names))
            .collect(),
    })
}

/// The resource server `audience` names, or the requesting client, with its settings.
async fn resource_server(
    ctx: &GrantContext<'_>,
    params: &Params,
) -> OAuthResult<(Client, ResourceServer)> {
    let server = match params.get(param::AUDIENCE) {
        None => Some(ctx.client.clone()),
        Some(audience) => match ClientIdentifier::parse(audience) {
            Ok(client_id) => {
                ctx.tx
                    .clients()
                    .get_by_client_id(ctx.realm.context(), &client_id)
                    .await?
            }
            Err(_) => None,
        },
    };
    server
        .filter(|server| server.enabled)
        .and_then(|server| {
            let settings = server.oidc().and_then(|settings| settings.authorization)?;
            Some((server, settings))
        })
        .ok_or_else(|| Reason::NotResourceServer.into())
}

/// The user of `subject_token`, or the requesting client's service account.
async fn asking(ctx: &GrantContext<'_>, params: &Params) -> OAuthResult<Asking> {
    match params.get(param::SUBJECT_TOKEN) {
        Some(token) => subject(ctx, token).await,
        None => service_account(ctx).await,
    }
}

async fn subject(ctx: &GrantContext<'_>, token: &str) -> OAuthResult<Asking> {
    let endpoint = EndpointContext {
        tx: ctx.tx,
        realm: ctx.realm,
        issuer: ctx.issuer,
        registry: ctx.registry,
    };
    let subject = active(&endpoint, token).await.map_err(|err| {
        if err.kind() == OAuthErrorKind::InvalidToken {
            Reason::InvalidSubjectToken.into()
        } else {
            err
        }
    })?;
    let holder = subject.claims.client_id == ctx.client.client_id;
    if let Some(bound) = &subject.claims.cnf {
        if !holder {
            return Err(Reason::ForeignBoundSubjectToken.into());
        }
        ctx.holds(bound)?;
    }
    let named = subject.claims.aud.contains(ctx.client.client_id.as_str());
    if !holder && (ctx.client.is_public() || !named) {
        return Err(Reason::SubjectTokenNotForClient.into());
    }
    Ok(Asking {
        user: subject.user.clone(),
        session: subject.session.as_ref().map(|(session, _)| session.clone()),
        client: subject.client.clone(),
        scopes: subject
            .claims
            .scope
            .split(SPACE_DELIMITED)
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect(),
        token: Some(subject),
    })
}

async fn service_account(ctx: &GrantContext<'_>) -> OAuthResult<Asking> {
    if ctx.client.is_public() {
        return Err(Reason::PublicClientCredentialsGrant.into());
    }
    let account = ctx
        .tx
        .users()
        .get_service_account(ctx.realm.context(), ctx.client.id)
        .await?
        .filter(|account| account.enabled)
        .ok_or(Reason::NoServiceAccount)?;
    let granted = GrantedScopes::grant(
        ctx.client,
        realm_scopes(ctx).await?,
        &ScopeRequest::parse(None),
    )?;
    Ok(Asking {
        user: account,
        session: None,
        client: ctx.client.clone(),
        scopes: granted
            .scopes()
            .iter()
            .map(|scope| scope.name.to_string())
            .collect(),
        token: None,
    })
}

/// What the policies of `server` know about `asking`: the stored facts, the token's client
/// scopes and the claims `server` reads for the token; a service account has no claims.
async fn identity(
    ctx: &GrantContext<'_>,
    server: &Client,
    asking: &Asking,
) -> OAuthResult<Identity> {
    let realm = ctx.realm.context();
    let claims = match &asking.token {
        Some(token) => claims::policy_claims(ctx, server, token).await?,
        None => Claims::new(),
    };
    let scopes: Vec<ClientScopeId> = realm_scopes(ctx)
        .await?
        .into_iter()
        .filter(|scope| asking.scopes.contains(scope.name.as_str()))
        .map(|scope| scope.id)
        .collect();
    Ok(StoredFacts(ctx.tx)
        .identity(
            realm,
            asking.user.id,
            Some(asking.client.id),
            ctx.issuer.now,
        )
        .await?
        .with_scopes(scopes)
        .with_claims(claims))
}

/// `granted` as the token names it: the resource by id, and by name `with_names`; its scopes by
/// name.
fn permission(
    granted: &Granted,
    names: &BTreeMap<ResourceId, ResourceName>,
    scopes: &[ResourceScope],
    with_names: bool,
) -> GrantedPermission {
    GrantedPermission {
        rsid: granted.resource,
        rsname: names.get(&granted.resource).cloned().filter(|_| with_names),
        scopes: scopes
            .iter()
            .filter(|scope| granted.scopes.contains(&scope.id))
            .map(|scope| scope.name.clone())
            .collect(),
    }
}

impl Decided {
    /// A requesting party token for the requesting client, within the scopes of the user's
    /// token and the organizations its login chose, naming the delegate the token names.
    async fn token(self, ctx: &GrantContext<'_>, params: &Params) -> OAuthResult<TokenResponse> {
        let granted = match &self.asking.token {
            Some(subject) => granted_within(ctx, params, subject).await?,
            None => GrantedScopes::grant(
                ctx.client,
                realm_scopes(ctx).await?,
                &ScopeRequest::parse(params.get(param::SCOPE)),
            )?,
        };
        if self.asking.token.is_some() && !consented(ctx, &self.asking.user, &granted).await? {
            return Err(Reason::ExchangeConsentMissing.into());
        }
        let mappers = mappers(ctx.client, &granted);
        let organizations = self.asking.token.as_ref().map_or(
            OrganizationSelection::Unrestricted,
            ActiveToken::organizations,
        );
        let subject = load_subject(
            ctx,
            &self.asking.user,
            self.asking.session.as_ref(),
            &granted,
            &mappers,
            None,
            &organizations,
        )
        .await?;
        let bounds = self.asking.session.as_ref().map(|session| {
            ClientSession::new(session, ctx.client.id, ctx.issuer.now, session.expires_at)
        });
        let confirmation = ctx.confirmation();
        let access = ctx
            .issuer
            .requesting_party_token(
                &Issuance {
                    tx: ctx.tx,
                    realm: ctx.realm,
                    subject: &subject,
                    scopes: &granted,
                    client_session: bounds.as_ref(),
                    mappers: &mappers,
                    registry: ctx.registry,
                    requested_audience: &AudienceRestriction::default(),
                    confirmation: confirmation.as_ref(),
                    actor: self
                        .asking
                        .token
                        .as_ref()
                        .and_then(|subject| subject.claims.act.as_ref()),
                },
                &self.server,
                Authorization {
                    permissions: self.permissions,
                },
            )
            .await?;
        Ok(ctx.issuer.response(access, None, None))
    }
}

use kc_model::{AccessTokenFormat, AccessTokenProfile, TokenTarget};

use crate::delegation::Delegate;
use crate::error::OAuthResult;
use crate::token::{AccessToken, Actor, TokenUse, unreserved};

use super::{Issuance, Issuer, delegate, new_jti, restricted};

impl Issuer<'_> {
    pub(super) async fn access_claims(&self, issuance: &Issuance<'_>) -> OAuthResult<AccessToken> {
        let subject = issuance.subject;
        let target = match subject
            .client
            .oidc()
            .map(|settings| settings.access_token_format)
        {
            Some(AccessTokenFormat::Lightweight) => TokenTarget::LightweightAccessToken,
            Some(AccessTokenFormat::Full) | None => TokenTarget::AccessToken,
        };
        let (claims, audiences) = issuance
            .registry
            .map_claims(
                issuance.tx,
                issuance.mappers.iter().copied(),
                target,
                subject,
            )
            .await?
            .into_parts();
        let delegate = delegate(issuance);
        let audiences = audiences
            .into_iter()
            .chain(
                delegate
                    .as_ref()
                    .and_then(|delegate| delegate.client.as_ref())
                    .map(ToString::to_string),
            )
            .collect();
        let restriction = issuance.requested_audience;
        let (claims, audiences) = if restriction.is_unrestricted() {
            (claims, audiences)
        } else {
            restricted(claims, restriction.kept(&audiences))
        };
        let compatible = subject.client.oidc().is_some_and(|settings| {
            settings.access_token_profile == AccessTokenProfile::KeycloakCompatible
        });
        Ok(AccessToken {
            iss: self.url.to_owned(),
            aud: audiences,
            exp: self.access_token_expiry(issuance).timestamp(),
            iat: self.now.timestamp(),
            jti: new_jti(),
            client_id: subject.client.client_id.clone(),
            azp: compatible.then(|| subject.client.client_id.clone()),
            typ: compatible.then_some(TokenUse::Bearer),
            sid: subject.session.as_ref().map(|session| session.id),
            scope: issuance.scopes.scope_claim(),
            act: issuance.actor.cloned().or_else(|| {
                subject
                    .session
                    .as_ref()
                    .and_then(|session| session.impersonated_by)
                    .map(|impersonation| Actor {
                        sub: impersonation.actor,
                        client_id: None,
                        act: None,
                    })
            }),
            may_act: delegate.as_ref().map(Delegate::may_act),
            cnf: issuance.confirmation.cloned(),
            authorization: None,
            claims: unreserved(claims, &[]),
        })
    }
}

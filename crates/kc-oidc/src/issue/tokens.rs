use std::collections::BTreeSet;

use kc_crypto::token_hash;
use kc_model::vocabulary::claim;
use kc_model::{ClientSession, KeyAlgorithm, TokenTarget};

use crate::claims::MappedToken;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::restriction::AudienceRestriction;
use crate::token::{AccessToken, IdToken, RefreshToken, unreserved};
use crate::vocabulary::{BEARER, dpop};

use super::{Issuance, Issuer, Signed, TokenResponse, new_jti, signed};

impl Issuer<'_> {
    /// An ID token accompanying `access_token` and, from an authorization response, `code`.
    pub async fn id_token(
        &self,
        issuance: &Issuance<'_>,
        nonce: Option<&str>,
        access_token: Option<&str>,
        code: Option<&str>,
    ) -> OAuthResult<Signed<IdToken>> {
        let key = self.signing_key(issuance)?;
        let mapped = issuance
            .registry
            .map_claims(
                issuance.tx,
                issuance.mappers.iter().copied(),
                TokenTarget::IdToken,
                issuance.subject,
            )
            .await?;
        let hash = |value: &str| token_hash(key.algorithm(), value);
        let claims = IdToken {
            nonce: nonce.map(str::to_owned),
            at_hash: access_token.map(hash),
            c_hash: code.map(hash),
            ..self.id_token_of(issuance, mapped)
        };
        signed(claims, key)
    }

    /// The ID token's claims around what mappers contributed, tied to no request or token.
    pub(crate) fn id_token_of(&self, issuance: &Issuance<'_>, mapped: MappedToken) -> IdToken {
        let subject = issuance.subject;
        let (claims, _) = mapped.into_parts();
        IdToken {
            iss: self.url.to_owned(),
            sub: subject.user.id,
            aud: BTreeSet::from([subject.client.client_id.to_string()]),
            exp: self.access_token_expiry(issuance).unix_seconds(),
            iat: self.now.unix_seconds(),
            jti: new_jti(),
            azp: subject.client.client_id.clone(),
            sid: subject.session.as_ref().map(|session| session.id),
            nonce: None,
            at_hash: None,
            c_hash: None,
            claims: unreserved(claims, &[claim::SUBJECT]),
        }
    }

    /// A refresh token valid as long as the client session; `scope` and `restriction` are the
    /// original grant's.
    /// A refresh token continuing `family`, or starting one of its own.
    pub fn refresh_token(
        &self,
        issuance: &Issuance<'_>,
        client_session: &ClientSession,
        scope: String,
        restriction: AudienceRestriction,
        family: Option<&str>,
    ) -> OAuthResult<Signed<RefreshToken>> {
        let key = self
            .keys
            .signer(KeyAlgorithm::Hs512)
            .ok_or_else(|| OAuthError::from(Reason::NoSigningKey))?;
        let jti = new_jti();
        let claims = RefreshToken {
            iss: self.url.to_owned(),
            sub: issuance.subject.user.id,
            exp: client_session.expires_at.unix_seconds(),
            iat: self.now.unix_seconds(),
            fam: family.map_or_else(|| jti.clone(), str::to_owned),
            jti,
            client_id: issuance.subject.client.client_id.clone(),
            sid: client_session.user_session_id,
            scope,
            acr: issuance.subject.acr.clone(),
            restriction,
            cnf: issuance
                .confirmation
                .filter(|_| issuance.subject.client.is_public())
                .cloned(),
        };
        signed(claims, key)
    }

    /// The response for `access_token` and optional companions.
    pub fn response(
        &self,
        access_token: Signed<AccessToken>,
        refresh_token: Option<Signed<RefreshToken>>,
        id_token: Option<Signed<IdToken>>,
    ) -> TokenResponse {
        let seconds_left = |exp: i64| exp.saturating_sub(self.now.unix_seconds()).max(0);
        TokenResponse {
            expires_in: seconds_left(access_token.claims.exp),
            scope: access_token.claims.scope,
            token_type: if access_token
                .claims
                .cnf
                .as_ref()
                .is_some_and(|cnf| cnf.jkt.is_some())
            {
                dpop::TOKEN_TYPE
            } else {
                BEARER
            },
            access_token: access_token.token,
            refresh_expires_in: refresh_token
                .as_ref()
                .map(|token| seconds_left(token.claims.exp)),
            refresh_token: refresh_token.map(|token| token.token),
            id_token: id_token.map(|token| token.token),
            issued_token_type: None,
        }
    }
}

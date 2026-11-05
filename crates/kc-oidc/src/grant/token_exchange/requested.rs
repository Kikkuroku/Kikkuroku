use kc_model::{Client, ExchangedRefreshTokens, GrantType};

use crate::error::{OAuthResult, Reason};
use crate::params::Params;
use crate::vocabulary::{exchanged_token_type, param};

/// The token an exchange asks for (`requested_token_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Requested {
    Access,
    Refresh,
    Id,
}

impl Requested {
    /// Refresh tokens only for clients that use them and allow them from exchanges.
    pub(super) fn of(client: &Client, params: &Params) -> OAuthResult<Self> {
        let refreshable = client.oidc().is_some_and(|settings| {
            settings.exchanged_refresh_tokens == ExchangedRefreshTokens::SameSession
                && settings.grant_types.contains(&GrantType::RefreshToken)
        });
        match params.get(param::REQUESTED_TOKEN_TYPE) {
            None | Some(exchanged_token_type::ACCESS_TOKEN) => Ok(Self::Access),
            Some(exchanged_token_type::ID_TOKEN) => Ok(Self::Id),
            Some(exchanged_token_type::REFRESH_TOKEN) if refreshable => Ok(Self::Refresh),
            Some(_) => Err(Reason::UnsupportedTokenType.into()),
        }
    }

    pub(super) const fn token_type(self) -> &'static str {
        match self {
            Self::Access => exchanged_token_type::ACCESS_TOKEN,
            Self::Refresh => exchanged_token_type::REFRESH_TOKEN,
            Self::Id => exchanged_token_type::ID_TOKEN,
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{ClientId, OidcSettings, RealmId, TenantContext, TenantId};

    use super::*;

    const BACKEND: &str = "backend";
    const UNKNOWN_TYPE: &str = "urn:example:token-type:unknown";

    fn client(refresh: ExchangedRefreshTokens, grant_types: &[GrantType]) -> Client {
        Client::new(
            ClientId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            BACKEND.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            exchanged_refresh_tokens: refresh,
            grant_types: grant_types.iter().copied().collect(),
            ..OidcSettings::default()
        })
    }

    fn requesting(token_type: Option<&str>) -> Params {
        let params = Params::default();
        match token_type {
            Some(token_type) => params.with(param::REQUESTED_TOKEN_TYPE, token_type),
            None => params,
        }
    }

    fn reason(result: OAuthResult<Requested>) -> Reason {
        result.unwrap_err().reason().clone()
    }

    #[test]
    fn access_tokens_are_the_default_and_id_tokens_are_always_available() {
        let plain = client(ExchangedRefreshTokens::Disabled, &[]);
        assert_eq!(
            Requested::of(&plain, &requesting(None)).unwrap(),
            Requested::Access
        );
        for requested in [Requested::Access, Requested::Id] {
            let params = requesting(Some(requested.token_type()));
            assert_eq!(Requested::of(&plain, &params).unwrap(), requested);
        }
        assert_eq!(
            reason(Requested::of(&plain, &requesting(Some(UNKNOWN_TYPE)))),
            Reason::UnsupportedTokenType
        );
    }

    #[test]
    fn refresh_tokens_need_the_setting_and_the_refresh_grant() {
        let params = requesting(Some(exchanged_token_type::REFRESH_TOKEN));
        let refreshing = client(
            ExchangedRefreshTokens::SameSession,
            &[GrantType::RefreshToken],
        );
        assert_eq!(
            Requested::of(&refreshing, &params).unwrap(),
            Requested::Refresh
        );
        for refused in [
            client(ExchangedRefreshTokens::Disabled, &[GrantType::RefreshToken]),
            client(ExchangedRefreshTokens::SameSession, &[]),
        ] {
            assert_eq!(
                reason(Requested::of(&refused, &params)),
                Reason::UnsupportedTokenType
            );
        }
    }
}

use std::collections::BTreeSet;

use kc_model::{
    ClaimPath, IdentityProviderConfig, OAuth2Endpoints, OAuth2ProviderConfig, OidcProviderConfig,
    ProviderPrompt, ProviderResponseMode, ScopeName, StringMap, TokenParameters, UserClaims,
};
use url::Url;

use super::{PresetClient, PresetError, PresetParameter, ProviderPreset};
use crate::vocabulary::preset::{apple, facebook, github, microsoft};

/// A provider speaking OpenID Connect, configured by its issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OidcIssuer(pub &'static str);

impl ProviderPreset for OidcIssuer {
    fn configure(
        &self,
        client: PresetClient,
        _: &StringMap,
    ) -> Result<IdentityProviderConfig, PresetError> {
        Ok(OidcProviderConfig::new(self.0, client.client_id, client.authentication).into())
    }
}

/// Sign in with Apple, over OpenID Connect with the answer posted back (`form_post`) and no
/// PKCE. Apple wants a client secret signed with a key it issued (`signed_client_secret`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Apple;

impl ProviderPreset for Apple {
    fn configure(
        &self,
        client: PresetClient,
        _: &StringMap,
    ) -> Result<IdentityProviderConfig, PresetError> {
        Ok(OidcProviderConfig {
            scopes: scopes(&apple::SCOPES),
            pkce: false,
            response_mode: ProviderResponseMode::FormPost,
            ..OidcProviderConfig::new(apple::ISSUER, client.client_id, client.authentication)
        }
        .into())
    }
}

/// GitHub over OAuth 2.0; the user's public e-mail address, unverified.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct GitHub;

impl ProviderPreset for GitHub {
    fn configure(
        &self,
        client: PresetClient,
        _: &StringMap,
    ) -> Result<IdentityProviderConfig, PresetError> {
        Ok(oauth2(
            client,
            OAuth2Endpoints {
                authorization: url(github::AUTHORIZATION)?,
                token: url(github::TOKEN)?,
                user: url(github::USER)?,
            },
            &github::SCOPES,
            true,
            UserClaims {
                subject: path(github::ID),
                username: Some(path(github::LOGIN)),
                email: Some(path(github::EMAIL)),
                email_verified: None,
                name: Some(path(github::NAME)),
                given_name: None,
                family_name: None,
            },
        ))
    }
}

/// Microsoft accounts and Entra ID directories over OAuth 2.0, the user read from Microsoft
/// Graph; the `tenant` parameter names the directory (`common` by default). E-mail addresses
/// are unverified.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Microsoft;

const MICROSOFT_PARAMETERS: [PresetParameter; 1] = [PresetParameter {
    name: microsoft::TENANT,
    required: false,
}];

impl ProviderPreset for Microsoft {
    fn parameters(&self) -> &'static [PresetParameter] {
        &MICROSOFT_PARAMETERS
    }

    fn configure(
        &self,
        client: PresetClient,
        parameters: &StringMap,
    ) -> Result<IdentityProviderConfig, PresetError> {
        let tenant = parameters
            .get(microsoft::TENANT)
            .map_or(microsoft::DEFAULT_TENANT, String::as_str);
        let invalid = PresetError::InvalidParameter {
            name: microsoft::TENANT,
            allowed: microsoft::TENANT_CHARACTERS,
        };
        if tenant.is_empty()
            || !tenant
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || microsoft::TENANT_PUNCTUATION.contains(&c))
        {
            return Err(invalid);
        }
        let at_tenant = |path: &str| {
            Url::parse(&[microsoft::LOGIN, tenant, path].concat()).map_err(|_| invalid.clone())
        };
        Ok(oauth2(
            client,
            OAuth2Endpoints {
                authorization: at_tenant(microsoft::AUTHORIZATION_PATH)?,
                token: at_tenant(microsoft::TOKEN_PATH)?,
                user: url(microsoft::USER)?,
            },
            &microsoft::SCOPES,
            true,
            UserClaims {
                subject: path(microsoft::ID),
                username: Some(path(microsoft::USER_PRINCIPAL_NAME)),
                email: Some(path(microsoft::MAIL)),
                email_verified: None,
                name: Some(path(microsoft::DISPLAY_NAME)),
                given_name: Some(path(microsoft::GIVEN_NAME)),
                family_name: Some(path(microsoft::SURNAME)),
            },
        ))
    }
}

/// Facebook Login over OAuth 2.0, the user read from the Graph API; the `version` parameter
/// pins the Graph API version, else the app's default version answers. E-mail addresses are
/// unverified.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Facebook;

const FACEBOOK_PARAMETERS: [PresetParameter; 1] = [PresetParameter {
    name: facebook::VERSION,
    required: false,
}];

impl ProviderPreset for Facebook {
    fn parameters(&self) -> &'static [PresetParameter] {
        &FACEBOOK_PARAMETERS
    }

    fn configure(
        &self,
        client: PresetClient,
        parameters: &StringMap,
    ) -> Result<IdentityProviderConfig, PresetError> {
        let version = match parameters.get(facebook::VERSION) {
            Some(version) if graph_version(version) => {
                [facebook::PATH_SEPARATOR, version.as_str()].concat()
            }
            Some(_) => {
                return Err(PresetError::InvalidParameter {
                    name: facebook::VERSION,
                    allowed: facebook::VERSION_FORMAT,
                });
            }
            None => String::new(),
        };
        let at = |base: &str, path: &str| url(&[base, version.as_str(), path].concat());
        let fields = facebook::USER_FIELDS.join(facebook::FIELD_SEPARATOR);
        let user = Url::parse_with_params(
            at(facebook::GRAPH, facebook::USER_PATH)?.as_str(),
            [(facebook::FIELDS, fields.as_str())],
        )
        .map_err(|_| PresetError::InvalidEndpoint)?;
        Ok(oauth2(
            client,
            OAuth2Endpoints {
                authorization: at(facebook::DIALOG, facebook::AUTHORIZATION_PATH)?,
                token: at(facebook::GRAPH, facebook::TOKEN_PATH)?,
                user,
            },
            &facebook::SCOPES,
            false,
            UserClaims {
                subject: path(facebook::ID),
                username: None,
                email: Some(path(facebook::EMAIL)),
                email_verified: None,
                name: Some(path(facebook::NAME)),
                given_name: Some(path(facebook::FIRST_NAME)),
                family_name: Some(path(facebook::LAST_NAME)),
            },
        ))
    }
}

/// `v<major>.<minor>`.
fn graph_version(version: &str) -> bool {
    version
        .strip_prefix(facebook::VERSION_PREFIX)
        .and_then(|number| number.split_once(facebook::VERSION_SEPARATOR))
        .is_some_and(|(major, minor)| [major, minor].iter().all(|part| digits(part)))
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_digit())
}

fn oauth2(
    client: PresetClient,
    endpoints: OAuth2Endpoints,
    scopes: &[&'static str],
    pkce: bool,
    claims: UserClaims,
) -> IdentityProviderConfig {
    OAuth2ProviderConfig {
        endpoints,
        client_id: client.client_id,
        client_authentication: client.authentication,
        scopes: self::scopes(scopes),
        pkce,
        claims,
        prompt: ProviderPrompt::Unspecified,
        token_parameters: TokenParameters::default(),
    }
    .into()
}

fn scopes(scopes: &[&'static str]) -> BTreeSet<ScopeName> {
    scopes
        .iter()
        .map(|scope| ScopeName::from_builtin(scope))
        .collect()
}

fn url(url: &str) -> Result<Url, PresetError> {
    Url::parse(url).map_err(|_| PresetError::InvalidEndpoint)
}

fn path(path: &'static str) -> ClaimPath {
    ClaimPath::from_builtin(path)
}

#[cfg(test)]
mod tests {
    use kc_model::realm::SignatureAlgorithm;
    use kc_model::{ProviderClientAuthentication, ProviderId};

    use super::*;
    use crate::preset::Presets;
    use crate::vocabulary::preset;

    const CLIENT: &str = "realm";
    const TENANT: &str = "contoso.onmicrosoft.com";
    const MICROSOFT_AUTHORIZATION: &str =
        "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize";
    const MICROSOFT_COMMON_TOKEN: &str =
        "https://login.microsoftonline.com/common/oauth2/v2.0/token";
    const FACEBOOK_VERSION: &str = "v21.0";
    const FACEBOOK_AUTHORIZATION: &str = "https://www.facebook.com/v21.0/dialog/oauth";
    const FACEBOOK_USER: &str =
        "https://graph.facebook.com/v21.0/me?fields=id%2Cname%2Cemail%2Cfirst_name%2Clast_name";
    const FACEBOOK_DEFAULT_TOKEN: &str = "https://graph.facebook.com/oauth/access_token";
    const MALFORMED_TENANT: &str = "contoso/../evil";
    const MALFORMED_VERSION: &str = "21";
    const UNKNOWN: &str = "unknown";

    fn client() -> PresetClient {
        PresetClient {
            client_id: CLIENT.parse().unwrap(),
            authentication: ProviderClientAuthentication::PrivateKeyJwt {
                algorithm: SignatureAlgorithm::Rs256,
            },
        }
    }

    fn configure(
        name: &str,
        parameters: &[(&str, &str)],
    ) -> Result<IdentityProviderConfig, PresetError> {
        let parameters = parameters
            .iter()
            .map(|&(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        Presets::built_in().configure(&ProviderId::parse(name).unwrap(), client(), &parameters)
    }

    #[test]
    fn presets_configure_the_kind_their_provider_speaks() {
        let github = configure(preset::GITHUB, &[]).unwrap();
        let oauth2 = github.oauth2().unwrap();
        assert_eq!(oauth2.endpoints.user.as_str(), github::USER);
        assert_eq!(oauth2.client_id.as_str(), CLIENT);
        let google = configure(preset::GOOGLE, &[]).unwrap();
        assert_eq!(google.oidc().unwrap().issuer, preset::GOOGLE_ISSUER);
    }

    #[test]
    fn microsoft_signs_in_at_the_tenant() {
        let named = configure(preset::MICROSOFT, &[(microsoft::TENANT, TENANT)]).unwrap();
        let named = named.oauth2().unwrap();
        assert_eq!(
            named.endpoints.authorization.as_str(),
            MICROSOFT_AUTHORIZATION
        );
        assert_eq!(named.endpoints.user.as_str(), microsoft::USER);
        let common = configure(preset::MICROSOFT, &[]).unwrap();
        assert_eq!(
            common.oauth2().unwrap().endpoints.token.as_str(),
            MICROSOFT_COMMON_TOKEN
        );
        assert_eq!(
            configure(preset::MICROSOFT, &[(microsoft::TENANT, MALFORMED_TENANT)]),
            Err(PresetError::InvalidParameter {
                name: microsoft::TENANT,
                allowed: microsoft::TENANT_CHARACTERS,
            })
        );
    }

    #[test]
    fn facebook_pins_the_graph_api_version_when_asked() {
        let pinned = configure(preset::FACEBOOK, &[(facebook::VERSION, FACEBOOK_VERSION)]).unwrap();
        let pinned = pinned.oauth2().unwrap();
        assert_eq!(
            pinned.endpoints.authorization.as_str(),
            FACEBOOK_AUTHORIZATION
        );
        assert_eq!(pinned.endpoints.user.as_str(), FACEBOOK_USER);
        assert!(!pinned.pkce);
        let default = configure(preset::FACEBOOK, &[]).unwrap();
        assert_eq!(
            default.oauth2().unwrap().endpoints.token.as_str(),
            FACEBOOK_DEFAULT_TOKEN
        );
        assert_eq!(
            configure(preset::FACEBOOK, &[(facebook::VERSION, MALFORMED_VERSION)]),
            Err(PresetError::InvalidParameter {
                name: facebook::VERSION,
                allowed: facebook::VERSION_FORMAT,
            })
        );
    }

    #[test]
    fn apple_answers_by_form_post_without_pkce() {
        let apple = configure(preset::APPLE, &[]).unwrap();
        let oidc = apple.oidc().unwrap();
        assert_eq!(oidc.issuer, apple::ISSUER);
        assert_eq!(oidc.response_mode, ProviderResponseMode::FormPost);
        assert!(!oidc.pkce);
        assert_eq!(oidc.scopes, scopes(&apple::SCOPES));
    }

    #[test]
    fn unknown_presets_and_parameters_are_refused() {
        assert_eq!(configure(UNKNOWN, &[]), Err(PresetError::UnknownPreset));
        assert_eq!(
            configure(preset::GITHUB, &[(UNKNOWN, TENANT)]),
            Err(PresetError::UnknownParameter(UNKNOWN.to_owned()))
        );
    }

    /// A preset of an extension, needing a tenant.
    struct Directory;

    const DIRECTORY_PARAMETERS: [PresetParameter; 1] = [PresetParameter {
        name: microsoft::TENANT,
        required: true,
    }];

    impl ProviderPreset for Directory {
        fn parameters(&self) -> &'static [PresetParameter] {
            &DIRECTORY_PARAMETERS
        }

        fn configure(
            &self,
            client: PresetClient,
            _: &StringMap,
        ) -> Result<IdentityProviderConfig, PresetError> {
            OidcIssuer(preset::GITLAB_ISSUER).configure(client, &StringMap::new())
        }
    }

    #[test]
    fn extensions_add_presets_whose_required_parameters_are_checked() {
        let name = ProviderId::parse(UNKNOWN).unwrap();
        let presets = Presets::built_in().with(name.clone(), std::sync::Arc::new(Directory));
        assert!(presets.names().any(|found| *found == name));
        assert_eq!(
            presets.configure(&name, client(), &StringMap::new()),
            Err(PresetError::MissingParameter(microsoft::TENANT))
        );
        let parameters = StringMap::from([(microsoft::TENANT.to_owned(), TENANT.to_owned())]);
        assert!(presets.configure(&name, client(), &parameters).is_ok());
    }
}

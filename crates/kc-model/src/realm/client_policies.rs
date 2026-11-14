use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::GrantType;
use crate::duration::days;
use crate::jwe::{ContentEncryptionAlgorithm, KeyManagementAlgorithm};
use crate::names::{AcrValue, Alias, RoleName, ScopeName};
use crate::realm::SignatureAlgorithm;
use crate::serde_util;
use crate::vocabulary::client_profile;

/// Client policies (Keycloak's client policies): profiles of executors, and policies applying
/// profiles to the clients and requests their conditions select.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ClientPolicies {
    pub profiles: Vec<ClientProfile>,
    pub policies: Vec<ClientPolicy>,
}

/// Executors applied together.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientProfile {
    pub name: Alias,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub executors: Vec<Executor>,
}

/// Applies `profiles` where all `conditions` that have a say match.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientPolicy {
    pub name: Alias,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub state: PolicyState,
    pub conditions: Vec<Condition>,
    /// Names of the realm's profiles or of built-in ones.
    pub profiles: Vec<Alias>,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyState {
    #[default]
    Enabled,
    Disabled,
}

/// What selects the clients and requests a policy applies to.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum Condition {
    AnyClient,
    /// Clients of these access types.
    ClientAccessType {
        types: BTreeSet<AccessType>,
    },
    /// Token requests with these grants.
    GrantType {
        grant_types: BTreeSet<GrantType>,
    },
    /// Clients bound to one of these client scopes.
    ClientScopes {
        scopes: BTreeSet<ScopeName>,
    },
    /// Authorization requests asking for one of these `acr` values.
    Acr {
        values: BTreeSet<AcrValue>,
    },
    /// Clients holding a role of their own with one of these names.
    ClientRoles {
        roles: BTreeSet<RoleName>,
    },
    /// Registrations and updates made this way.
    UpdaterContext {
        contexts: BTreeSet<UpdaterContext>,
    },
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessType {
    Confidential,
    Public,
}

/// Who registers or updates a client.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterContext {
    /// Dynamic registration without a token.
    Anonymous,
    /// Dynamic registration with an initial access token.
    InitialAccessToken,
    /// Dynamic client management with a registration access token.
    RegistrationAccessToken,
    /// The admin API.
    Administrator,
}

/// How a client authenticates at the token endpoint.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    None,
    ClientSecret,
    PrivateKeyJwt,
    TlsClientAuth,
    SelfSignedTlsClientAuth,
}

/// What a profile enforces. Executors with `autoConfigure` set the client up on registration
/// and update; without it they refuse clients that are not set up.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum Executor {
    /// PKCE (`S256`) in every authorization request.
    Pkce {
        #[serde(default)]
        auto_configure: bool,
    },
    /// Clients authenticate only in these ways.
    ClientAuthenticator { allowed: BTreeSet<ClientAuthMethod> },
    /// The client's URIs (its pages, redirect and logout URIs, web origins, key and
    /// notification endpoints) and the redirect URIs of requests use `https`; `http` only for
    /// loopback addresses when allowed.
    SecureClientUris {
        #[serde(default)]
        allow_loopback: bool,
    },
    /// Authorization requests are pushed (PAR).
    PushedRequests {
        #[serde(default)]
        auto_configure: bool,
    },
    /// Tokens are bound to a DPoP key.
    Dpop {
        #[serde(default)]
        auto_configure: bool,
    },
    /// Tokens are bound to the client's TLS certificate (RFC 8705 section 3).
    HolderOfKey {
        #[serde(default)]
        auto_configure: bool,
    },
    /// Authorization requests come as signed request objects.
    RequestObjects {
        #[serde(default)]
        auto_configure: bool,
    },
    ConsentRequired {
        #[serde(default)]
        auto_configure: bool,
    },
    FullScopeDisabled {
        #[serde(default)]
        auto_configure: bool,
    },
    /// Only confidential clients.
    ConfidentialClient,
    /// Authorization responses come as signed JWTs (JARM).
    SignedResponses,
    /// Authorization requests, and token requests that start a grant of their own, name the
    /// resource servers (RFC 8707) their tokens are for, so every token's `aud` is exactly those.
    ResourceIndicators,
    /// Clients log out through the back channel; front-channel logout only when allowed.
    SecureLogout {
        #[serde(default)]
        allow_frontchannel: bool,
    },
    /// Tokens, responses and request objects are signed only with these algorithms; with a
    /// `default`, clients naming none get it.
    SigningAlgorithms {
        allowed: BTreeSet<SignatureAlgorithm>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<SignatureAlgorithm>,
    },
    /// ID tokens, user info and request objects are encrypted only with these key management
    /// (`alg`) and content encryption (`enc`) algorithms. A client whose request objects may be
    /// encrypted with any algorithms gets the first of each with `autoConfigure`, and is refused
    /// without it.
    EncryptionAlgorithms {
        key_management: BTreeSet<KeyManagementAlgorithm>,
        content: BTreeSet<ContentEncryptionAlgorithm>,
        #[serde(default)]
        auto_configure: bool,
    },
    /// Client secrets expire `lifespan` (seconds) after registrations and updates first see
    /// them. Registrations and updates replace an expired secret; dynamic client updates also
    /// replace one expiring within `renewal_window`, which stays valid for `grace_period`.
    SecretRotation {
        #[serde(
            rename = "lifespanSeconds",
            with = "serde_util::secs",
            default = "secret_rotation::lifespan"
        )]
        #[cfg_attr(feature = "openapi", schemars(with = "u64"))]
        lifespan: Duration,
        #[serde(
            rename = "gracePeriodSeconds",
            with = "serde_util::secs",
            default = "secret_rotation::grace_period"
        )]
        #[cfg_attr(feature = "openapi", schemars(with = "u64"))]
        grace_period: Duration,
        #[serde(
            rename = "renewalWindowSeconds",
            with = "serde_util::secs",
            default = "secret_rotation::renewal_window"
        )]
        #[cfg_attr(feature = "openapi", schemars(with = "u64"))]
        renewal_window: Duration,
    },
}

/// Defaults of [`Executor::SecretRotation`].
mod secret_rotation {
    use std::time::Duration;

    use super::days;

    const LIFESPAN: Duration = days(29);
    const GRACE_PERIOD: Duration = days(2);
    const RENEWAL_WINDOW: Duration = days(10);

    pub(super) const fn lifespan() -> Duration {
        LIFESPAN
    }

    pub(super) const fn grace_period() -> Duration {
        GRACE_PERIOD
    }

    pub(super) const fn renewal_window() -> Duration {
        RENEWAL_WINDOW
    }
}

/// The algorithms FAPI 2.0 allows (FAPI 2.0 Security Profile section 5.4.1).
const FAPI_ALGORITHMS: [SignatureAlgorithm; 3] = [
    SignatureAlgorithm::Ps256,
    SignatureAlgorithm::Es256,
    SignatureAlgorithm::EdDsa,
];

impl ClientPolicies {
    /// The realm's profile named `name`, else the built-in one.
    #[must_use]
    pub fn profile(&self, name: &Alias) -> Option<ClientProfile> {
        self.profiles
            .iter()
            .find(|profile| profile.name == *name)
            .cloned()
            .or_else(|| {
                built_in_profiles()
                    .into_iter()
                    .find(|profile| profile.name == *name)
            })
    }
}

/// Client authentication FAPI 2.0 and OAuth 2.1 confidential clients may use: `private_key_jwt`
/// and mutual TLS (FAPI 2.0 Security Profile section 5.3.2.1).
const SECURE_AUTHENTICATORS: [ClientAuthMethod; 3] = [
    ClientAuthMethod::PrivateKeyJwt,
    ClientAuthMethod::TlsClientAuth,
    ClientAuthMethod::SelfSignedTlsClientAuth,
];

/// The profiles every realm has (Keycloak's global profiles).
#[must_use]
pub fn built_in_profiles() -> Vec<ClientProfile> {
    let auto = true;
    let mtls = Executor::HolderOfKey {
        auto_configure: auto,
    };
    let dpop = Executor::Dpop {
        auto_configure: auto,
    };
    let fapi = |binding: &Executor| {
        vec![
            Executor::ConfidentialClient,
            Executor::ClientAuthenticator {
                allowed: SECURE_AUTHENTICATORS.into(),
            },
            Executor::SecureClientUris {
                allow_loopback: false,
            },
            Executor::SigningAlgorithms {
                allowed: FAPI_ALGORITHMS.into(),
                default: Some(SignatureAlgorithm::Ps256),
            },
            Executor::ConsentRequired {
                auto_configure: auto,
            },
            Executor::FullScopeDisabled {
                auto_configure: auto,
            },
            Executor::Pkce {
                auto_configure: auto,
            },
            Executor::PushedRequests {
                auto_configure: auto,
            },
            binding.clone(),
        ]
    };
    let signing = |binding: &Executor| {
        [
            fapi(binding),
            vec![Executor::RequestObjects {
                auto_configure: auto,
            }],
        ]
        .concat()
    };
    let profile = |name: &'static str, executors: Vec<Executor>| ClientProfile {
        name: Alias::from_builtin(name),
        description: None,
        executors,
    };
    vec![
        profile(client_profile::FAPI_2_SECURITY, fapi(&mtls)),
        profile(client_profile::FAPI_2_MESSAGE_SIGNING, signing(&mtls)),
        profile(client_profile::FAPI_2_DPOP_SECURITY, fapi(&dpop)),
        profile(client_profile::FAPI_2_DPOP_MESSAGE_SIGNING, signing(&dpop)),
        profile(
            client_profile::OAUTH_2_1_CONFIDENTIAL,
            vec![
                Executor::ConfidentialClient,
                Executor::ClientAuthenticator {
                    allowed: SECURE_AUTHENTICATORS.into(),
                },
                Executor::SecureClientUris {
                    allow_loopback: true,
                },
                Executor::Pkce {
                    auto_configure: auto,
                },
                mtls,
            ],
        ),
        profile(
            client_profile::OAUTH_2_1_PUBLIC,
            vec![
                Executor::SecureClientUris {
                    allow_loopback: true,
                },
                Executor::Pkce {
                    auto_configure: auto,
                },
                dpop,
            ],
        ),
    ]
}

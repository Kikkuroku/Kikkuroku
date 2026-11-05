use std::collections::{BTreeMap, BTreeSet};

use kc_authn::Registry;
use kc_model::{GrantType, KeyAlgorithm};
use schemars::JsonSchema;
use serde::Serialize;

use super::ProviderRepresentation;

/// What the installation runs and supports. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServerInfoRepresentation {
    pub version: &'static str,
    /// Algorithms of realm keys.
    pub key_algorithms: Vec<KeyAlgorithm>,
    /// Grants clients may be allowed.
    pub grant_types: Vec<&'static str>,
    /// Steps of authentication flows, by id.
    pub authenticators: Vec<ProviderRepresentation>,
    /// The ids configuration may name at each extension point.
    pub providers: ProviderCatalog,
}

impl ServerInfoRepresentation {
    pub fn of(authenticators: &Registry, providers: &ProviderCatalog) -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            key_algorithms: KeyAlgorithm::ALL.to_vec(),
            grant_types: GrantType::ALL.into_iter().map(GrantType::as_str).collect(),
            authenticators: ProviderRepresentation::all(authenticators),
            providers: providers.clone(),
        }
    }
}

/// Where the server takes providers that configuration names by id: built-in ones, the
/// extensions' and the operator's components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExtensionPoint {
    /// Steps of authentication flows: authenticators, conditions, forms and form actions.
    Authenticator,
    RequiredAction,
    /// Custom protocol mappers; the built-in mappings are typed.
    ProtocolMapper,
    /// Custom kinds of identity provider; OpenID Connect, OAuth 2.0 and SAML are typed.
    IdentityProvider,
    IdentityProviderPreset,
    /// Custom identity provider mappers; the built-in mappings are typed.
    IdentityProviderMapper,
    /// Custom and awaited validators of the user profile; the built-in rules are typed.
    ProfileValidator,
    HumanCheck,
    UserFederation,
    LdapMapper,
    EventListener,
    EventSink,
    HealthCheck,
    /// Components answering below each realm at `ext/{name}`.
    RealmRoute,
}

/// The ids of the providers at each extension point.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ProviderCatalog(BTreeMap<ExtensionPoint, BTreeSet<String>>);

impl ProviderCatalog {
    /// Also `ids` at `point`.
    #[must_use]
    pub fn with<I: Into<String>>(
        self,
        point: ExtensionPoint,
        ids: impl IntoIterator<Item = I>,
    ) -> Self {
        let at_point: BTreeSet<String> = self
            .ids(point)
            .map(str::to_owned)
            .chain(ids.into_iter().map(Into::into))
            .collect();
        Self(
            self.0
                .into_iter()
                .filter(|(at, _)| *at != point)
                .chain([(point, at_point)])
                .collect(),
        )
    }

    /// The ids at `point`.
    pub fn ids(&self, point: ExtensionPoint) -> impl Iterator<Item = &str> {
        self.0.get(&point).into_iter().flatten().map(String::as_str)
    }
}

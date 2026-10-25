//! Presets: well-known identity providers, configured from the realm's client there.

mod builtin;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_model::{
    ClientIdentifier, IdentityProviderConfig, ProviderClientAuthentication, ProviderId, StringMap,
};

pub use self::builtin::{Apple, Facebook, GitHub, Microsoft, OidcIssuer};
use crate::vocabulary::preset;

/// The realm's client at a preset's provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetClient {
    pub client_id: ClientIdentifier,
    pub authentication: ProviderClientAuthentication,
}

/// A parameter a preset reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PresetParameter {
    pub name: &'static str,
    pub required: bool,
}

/// Why a preset cannot configure a provider.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PresetError {
    /// No preset has the name.
    UnknownPreset,
    /// The preset does not read the parameter.
    UnknownParameter(String),
    MissingParameter(&'static str),
    /// The parameter's value has characters or a form `allowed` describes.
    InvalidParameter {
        name: &'static str,
        allowed: &'static str,
    },
}

/// A well-known identity provider: what the realm needs to sign users in through it follows
/// from the realm's client there and the preset's parameters.
pub trait ProviderPreset: Send + Sync {
    /// The parameters the preset reads; others are refused before it is asked.
    fn parameters(&self) -> &'static [PresetParameter] {
        &[]
    }

    /// The provider's configuration for `client`; `parameters` are declared ones, the
    /// required ones among them.
    fn configure(
        &self,
        client: PresetClient,
        parameters: &StringMap,
    ) -> Result<IdentityProviderConfig, PresetError>;
}

/// Presets by name; extensions add theirs to the built-in ones.
#[derive(Clone, Default)]
pub struct Presets {
    presets: BTreeMap<ProviderId, Arc<dyn ProviderPreset>>,
}

impl Presets {
    /// The presets of the well-known providers this crate knows.
    #[expect(clippy::missing_panics_doc, reason = "built-in preset names are valid")]
    pub fn built_in() -> Self {
        let presets: [(&str, Arc<dyn ProviderPreset>); 7] = [
            (preset::GITHUB, Arc::new(GitHub)),
            (preset::GITLAB, Arc::new(OidcIssuer(preset::GITLAB_ISSUER))),
            (preset::GOOGLE, Arc::new(OidcIssuer(preset::GOOGLE_ISSUER))),
            (
                preset::LINKEDIN,
                Arc::new(OidcIssuer(preset::LINKEDIN_ISSUER)),
            ),
            (preset::MICROSOFT, Arc::new(Microsoft)),
            (preset::FACEBOOK, Arc::new(Facebook)),
            (preset::APPLE, Arc::new(Apple)),
        ];
        presets
            .into_iter()
            .fold(Self::default(), |presets, (name, preset)| {
                presets.with(
                    ProviderId::parse(name).expect("built-in preset names are valid"),
                    preset,
                )
            })
    }

    /// The presets with `preset` under `name`, replacing one of that name.
    #[must_use]
    pub fn with(self, name: ProviderId, preset: Arc<dyn ProviderPreset>) -> Self {
        Self {
            presets: self.presets.into_iter().chain([(name, preset)]).collect(),
        }
    }

    pub fn names(&self) -> impl Iterator<Item = &ProviderId> {
        self.presets.keys()
    }

    /// The configuration the preset `name` makes for `client`, its parameters checked against
    /// those it declares first.
    pub fn configure(
        &self,
        name: &ProviderId,
        client: PresetClient,
        parameters: &StringMap,
    ) -> Result<IdentityProviderConfig, PresetError> {
        let preset = self.presets.get(name).ok_or(PresetError::UnknownPreset)?;
        let declared = preset.parameters();
        if let Some(unknown) = parameters
            .keys()
            .find(|given| !declared.iter().any(|parameter| parameter.name == *given))
        {
            return Err(PresetError::UnknownParameter(unknown.clone()));
        }
        if let Some(missing) = declared
            .iter()
            .find(|parameter| parameter.required && !parameters.contains_key(parameter.name))
        {
            return Err(PresetError::MissingParameter(missing.name));
        }
        preset.configure(client, parameters)
    }
}

impl fmt::Debug for Presets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presets")
            .field("names", &self.presets.keys().collect::<Vec<_>>())
            .finish()
    }
}

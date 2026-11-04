use std::error::Error;
use std::fmt;

use kc_model::ProviderId;

/// Why a custom mapper produced no token.
#[derive(Debug)]
pub struct MapperError {
    /// The mapper, once known.
    provider: Option<ProviderId>,
    source: Box<dyn Error + Send + Sync>,
}

impl MapperError {
    pub fn new(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self {
            provider: None,
            source: source.into(),
        }
    }

    pub(super) fn of(self, provider: &ProviderId) -> Self {
        Self {
            provider: Some(provider.clone()),
            ..self
        }
    }

    pub fn provider(&self) -> Option<&ProviderId> {
        self.provider.as_ref()
    }
}

impl fmt::Display for MapperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.provider {
            Some(provider) => write!(f, "protocol mapper {provider}: {}", self.source),
            None => self.source.fmt(f),
        }
    }
}

impl Error for MapperError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

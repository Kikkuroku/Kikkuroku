use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::StringMap;
use crate::names::ProviderId;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolMapper {
    pub mapper: ProviderId,
    pub config: StringMap,
}

impl ProtocolMapper {
    #[must_use]
    pub fn new(mapper: ProviderId) -> Self {
        Self {
            mapper,
            config: StringMap::new(),
        }
    }

    #[must_use]
    pub fn with(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let config = self
            .config
            .into_iter()
            .chain([(key.into(), value.into())])
            .collect();
        Self { config, ..self }
    }
}

pub type ProtocolMappers = BTreeMap<String, ProtocolMapper>;

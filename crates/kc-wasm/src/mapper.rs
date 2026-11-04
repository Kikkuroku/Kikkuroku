use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use kc_model::StringMap;
use kc_oidc::{CustomMapper, MappedToken, MapperError, TokenSubject};
use serde_json::{Map, Value};

use crate::bindings::plugin::kikkuroku::extension::types::{CallContext, Failure};
use crate::bindings::protocol_mapper::exports::kikkuroku::extension::protocol_mapper::{
    Mapping, Token,
};
use crate::component::{Component, declined};
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;
use crate::subject;

/// A protocol mapper a component implements, run with its installation settings.
pub struct ComponentMapper {
    runtime: Arc<Runtime>,
    component: Arc<Component>,
    installation: String,
}

impl ComponentMapper {
    /// Fails when `installation` are not settings the component takes.
    pub fn new(
        runtime: Arc<Runtime>,
        component: Arc<Component>,
        installation: &Value,
    ) -> WasmResult<Self> {
        component.check_installation(installation)?;
        Ok(Self {
            runtime,
            component,
            installation: installation.to_string(),
        })
    }
}

#[async_trait]
impl CustomMapper for ComponentMapper {
    async fn map(
        &self,
        config: &StringMap,
        token: MappedToken,
        subject: &TokenSubject,
    ) -> Result<MappedToken, MapperError> {
        self.component
            .check_usage(config)
            .map_err(MapperError::new)?;
        let (claims, audiences) = token.into_parts();
        let tenant = subject.user.tenant_id.to_string();
        let mapping = Mapping {
            context: CallContext {
                tenant: tenant.clone(),
                realm: subject.user.realm_id.to_string(),
            },
            installation: self.installation.clone(),
            settings: config
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            subject: subject::document(subject),
            token: Token {
                claims: Value::Object(claims).to_string(),
                audiences: audiences.into_iter().collect(),
            },
        };
        let started = Instant::now();
        let mapped = self
            .component
            .map_claims(&self.runtime, &tenant, &mapping)
            .await
            .and_then(mapped);
        self.component.report(
            &self.runtime,
            (&tenant, &mapping.context.realm),
            ExtensionPoint::ProtocolMapper,
            started,
            &mapped,
        );
        mapped.map_err(MapperError::new)
    }
}

impl fmt::Debug for ComponentMapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentMapper")
            .field("component", &self.component)
            .finish_non_exhaustive()
    }
}

/// The token a component answered, replacing the one it was given.
fn mapped(answer: Result<Token, Failure>) -> WasmResult<MappedToken> {
    let token = answer.map_err(|failure| declined(&failure))?;
    let claims: Map<String, Value> = serde_json::from_str(&token.claims).map_err(|error| {
        WasmError::new(
            WasmErrorKind::Answer,
            format!("the claims are no JSON object: {error}"),
        )
    })?;
    let with_claims = claims
        .into_iter()
        .fold(MappedToken::default(), |token, (name, value)| {
            token.with_value(&name, value)
        });
    Ok(token
        .audiences
        .into_iter()
        .fold(with_claims, MappedToken::with_audience))
}

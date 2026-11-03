use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use kc_broker::{BrokerError, BrokerResult, BrokeredIdentity, CustomIdpMapper, MappedUser};
use kc_model::{Email, RealmContext, StringMap};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::bindings::idp_mapper::exports::kikkuroku::extension::idp_mapper::{Account, Mapping};
use crate::bindings::plugin::kikkuroku::extension::types::CallContext;
use crate::component::{Component, declined};
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;

/// An identity provider mapper a component implements, run with its installation settings. It
/// shapes the account's profile and attributes; roles and groups stay with built-in mappers.
pub struct ComponentIdpMapper {
    runtime: Arc<Runtime>,
    component: Arc<Component>,
    installation: String,
}

impl ComponentIdpMapper {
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
impl CustomIdpMapper for ComponentIdpMapper {
    async fn map(
        &self,
        realm: RealmContext,
        config: &StringMap,
        user: MappedUser,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<MappedUser> {
        self.component.check_usage(config).map_err(failed)?;
        let tenant = realm.tenant_id().to_string();
        let mapping = Mapping {
            context: CallContext {
                tenant: tenant.clone(),
                realm: realm.realm_id().to_string(),
            },
            installation: self.installation.clone(),
            settings: config
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            identity: document(identity),
            account: Account {
                username: user.username.clone(),
                email: user.email.as_ref().map(|email| email.as_str().to_owned()),
                email_verified: user.email_verified,
                first_name: user.first_name.clone(),
                last_name: user.last_name.clone(),
                attributes: user
                    .attributes
                    .iter()
                    .map(|(name, values)| (name.clone(), values.clone()))
                    .collect(),
            },
        };
        let started = Instant::now();
        let applied = self
            .component
            .map_identity(&self.runtime, &tenant, &mapping)
            .await
            .and_then(|answer| answer.map_err(|failure| declined(&failure)))
            .and_then(|account| applied(user, account));
        self.component.report(
            &self.runtime,
            (&tenant, &mapping.context.realm),
            ExtensionPoint::IdpMapper,
            started,
            &applied,
        );
        applied.map_err(failed)
    }
}

impl fmt::Debug for ComponentIdpMapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentIdpMapper")
            .field("component", &self.component)
            .finish_non_exhaustive()
    }
}

/// What the provider said, as components read it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Identity<'a> {
    provider: &'a str,
    subject: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_name: Option<&'a str>,
    claims: &'a Map<String, Value>,
}

fn document(identity: &BrokeredIdentity) -> String {
    serde_json::to_string(&Identity {
        provider: identity.provider.as_str(),
        subject: &identity.subject,
        username: identity.username.as_deref(),
        email: identity.email.as_ref().map(Email::as_str),
        email_verified: identity.email_verified,
        first_name: identity.first_name.as_deref(),
        last_name: identity.last_name.as_deref(),
        claims: &identity.claims,
    })
    .unwrap_or_default()
}

/// `user` with the profile and attributes the component answered.
fn applied(user: MappedUser, account: Account) -> WasmResult<MappedUser> {
    let email = account
        .email
        .as_deref()
        .map(Email::parse)
        .transpose()
        .map_err(|_| {
            WasmError::new(
                WasmErrorKind::Answer,
                "the account's e-mail is no e-mail address",
            )
        })?;
    Ok(MappedUser {
        username: account.username,
        email,
        email_verified: account.email_verified,
        first_name: account.first_name,
        last_name: account.last_name,
        attributes: account.attributes.into_iter().collect(),
        ..user
    })
}

/// A failed call as the broker's error: one that may pass later is `unavailable`, every other
/// one a broken mapper.
fn failed(error: WasmError) -> BrokerError {
    match error.kind() {
        WasmErrorKind::Unavailable | WasmErrorKind::TimedOut => BrokerError::unavailable(error),
        _ => BrokerError::misconfigured(error),
    }
}

use std::collections::BTreeSet;
use std::sync::Arc;

use super::actions::{self, Actions};
use super::run::{instance, matching, trapped, within};
use super::steps::{self, Steps};
use super::{Component, INSTALLING, Loaded};
use crate::bindings::authenticator::AuthenticatorComponentIndices;
use crate::bindings::event_sink::EventSinkComponentIndices;
use crate::bindings::idp_mapper::IdpMapperComponentIndices;
use crate::bindings::plugin::PluginComponentIndices;
use crate::bindings::profile_validator::ProfileValidatorComponentIndices;
use crate::bindings::protocol_mapper::ProtocolMapperComponentIndices;
use crate::bindings::required_action::RequiredActionComponentIndices;
use crate::bindings::route::RouteComponentIndices;
use crate::described;
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::hosts;
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;
use crate::settings::SettingsSchema;

impl Component {
    /// Compiles `bytes` off the async threads, links them to what the server offers, and asks
    /// the component to describe itself.
    pub async fn load(runtime: &Runtime, name: &str, bytes: Vec<u8>) -> WasmResult<Self> {
        let invalid = |error: wasmtime::Error| WasmError::new(WasmErrorKind::Invalid, error);
        let engine = runtime.engine().clone();
        let compiled = tokio::task::spawn_blocking(move || {
            wasmtime::component::Component::new(&engine, &bytes)
        })
        .await
        .map_err(|error| WasmError::new(WasmErrorKind::Host, error))?
        .map_err(invalid)?;
        let pre = runtime
            .linker()
            .instantiate_pre(&compiled)
            .map_err(invalid)?;
        let plugin = PluginComponentIndices::new(&pre).map_err(invalid)?;
        let claims = ProtocolMapperComponentIndices::new(&pre);
        let identities = IdpMapperComponentIndices::new(&pre);
        let values = ProfileValidatorComponentIndices::new(&pre);
        let events = EventSinkComponentIndices::new(&pre);
        let routes = RouteComponentIndices::new(&pre);
        let steps = AuthenticatorComponentIndices::new(&pre);
        let actions = RequiredActionComponentIndices::new(&pre);
        let name: Arc<str> = Arc::from(name);
        let (metadata, requires_user, initiated) = within(runtime, async {
            let (mut store, instance) = instance(runtime, &pre, &name, INSTALLING, None).await?;
            let metadata = plugin
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_plugin()
                .call_describe(&mut store)
                .await
                .map_err(|error| trapped(&error, &store))?;
            let requires_user =
                steps::requires_user(steps.as_ref().ok(), &mut store, &instance).await?;
            let initiated =
                actions::initiated(actions.as_ref().ok(), &mut store, &instance).await?;
            Ok((metadata, requires_user, initiated))
        })
        .await?;
        described::checked(&metadata)?;
        let declared: BTreeSet<ExtensionPoint> =
            metadata.points.iter().copied().map(Into::into).collect();
        let exports = |point: ExtensionPoint| match point {
            ExtensionPoint::ProtocolMapper => claims.as_ref().err(),
            ExtensionPoint::IdpMapper => identities.as_ref().err(),
            ExtensionPoint::ProfileValidator => values.as_ref().err(),
            ExtensionPoint::EventSink => events.as_ref().err(),
            ExtensionPoint::Route => routes.as_ref().err(),
            ExtensionPoint::Authenticator => steps.as_ref().err(),
            ExtensionPoint::RequiredAction => actions.as_ref().err(),
        };
        matching(&declared, exports)?;
        let schema = |text: Option<String>| text.as_deref().map(SettingsSchema::parse).transpose();
        let installation = schema(metadata.installation_schema)?;
        hosts::checked(&metadata.hosts, installation.as_ref())?;
        Ok(Self {
            name,
            loaded: Arc::new(Loaded {
                installation,
                usage: metadata
                    .usage_schema
                    .as_deref()
                    .map(SettingsSchema::parse_usage)
                    .transpose()?,
                declared_name: metadata.name,
                version: metadata.version,
                pre,
                claims: claims.ok(),
                identities: identities.ok(),
                values: values.ok(),
                events: events.ok(),
                routes: routes.ok(),
                steps: steps.ok().map(|indices| Steps {
                    indices,
                    requires_user,
                }),
                actions: actions.ok().map(|indices| Actions {
                    indices,
                    initiated_by_applications: initiated,
                }),
                hosts: metadata.hosts.into(),
                points: declared,
            }),
        })
    }
}

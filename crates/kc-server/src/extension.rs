//! Compiled-in extensions: what they add to the server's registries, their routes under each
//! realm, and their configuration sections.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use axum::Router;
use axum::routing::MethodRouter;
use kc_admin_api::AdminAuthorizer;
use kc_authn::builtin::with_human_checks;
use kc_authn::{
    HumanCheck, HumanChecks, Provider, Registry, RequiredActionProvider, RequiredActions,
};
use kc_broker::{
    Connectors, CustomIdpMapper, IdentityProviderConnector, IdpMappers, Presets, ProviderPreset,
};
use kc_core::user_profile::{AsyncValidator, CustomValidator, ValidatorRegistry};
use kc_core::{EventListener, EventPublisher, EventSink};
use kc_crypto::{HashVerifier, HashVerifiers};
use kc_federation::{Federations, UserFederation};
use kc_federation_ldap::{LdapMappers, LdapUserFederation, MapperKind};
use kc_model::vocabulary::component;
use kc_model::{ProviderId, TenantLimits};
use kc_oidc::{CustomMapper, MapperRegistry};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::config::ServerConfig;
use crate::health::HealthCheck;
use crate::paths::{EXTENSIONS, realm_route};
use crate::state::AppState;
use crate::telemetry::passwords::MeasuredVerifier;
use crate::transfer::ImportProviders;

/// A compiled-in extension of the server.
pub trait Extension: Send + Sync {
    /// Names the extension and its configuration section: `[extensions.<name>]` in the file,
    /// `KC_EXTENSIONS__<NAME>__<KEY>` in the environment.
    fn name(&self) -> &str;

    /// `extensions` with what this extension provides, as its configuration section says.
    fn register(
        &self,
        extensions: Extensions,
        config: &ExtensionConfig,
    ) -> Result<Extensions, ExtensionError>;
}

/// An extension's configuration section; empty when the configuration has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionConfig(Value);

impl ExtensionConfig {
    /// The section read as `T`.
    pub fn parse<T: DeserializeOwned>(&self) -> Result<T, ExtensionError> {
        serde_json::from_value(self.0.clone()).map_err(ExtensionError::new)
    }
}

/// An extension could not be set up.
#[derive(Debug)]
pub struct ExtensionError {
    /// The extension, once known.
    extension: Option<String>,
    source: Box<dyn Error + Send + Sync>,
}

impl ExtensionError {
    pub fn new(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self {
            extension: None,
            source: source.into(),
        }
    }

    fn of(self, extension: &str) -> Self {
        Self {
            extension: Some(extension.to_owned()),
            ..self
        }
    }
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.extension {
            Some(extension) => write!(f, "extension {extension}: {}", self.source),
            None => self.source.fmt(f),
        }
    }
}

impl Error for ExtensionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// What extensions add to the server. A provider registered under the id of a built-in one
/// replaces it.
#[derive(Clone, Default)]
pub struct Extensions {
    authenticators: Vec<(ProviderId, Provider)>,
    required_actions: Vec<(ProviderId, Arc<dyn RequiredActionProvider>)>,
    protocol_mappers: Vec<(ProviderId, Arc<dyn CustomMapper>)>,
    idp_mappers: Vec<(ProviderId, Arc<dyn CustomIdpMapper>)>,
    connectors: Vec<(ProviderId, Arc<dyn IdentityProviderConnector>)>,
    presets: Vec<(ProviderId, Arc<dyn ProviderPreset>)>,
    listeners: Vec<(ProviderId, Arc<dyn EventListener>)>,
    sinks: Vec<(ProviderId, Sink)>,
    validators: Vec<(ProviderId, Arc<dyn CustomValidator>)>,
    awaited_validators: Vec<(ProviderId, Arc<dyn AsyncValidator>)>,
    human_checks: Vec<(ProviderId, Arc<dyn HumanCheck>)>,
    user_federations: Vec<(ProviderId, Arc<dyn UserFederation>)>,
    ldap_mappers: Vec<(ProviderId, Arc<dyn MapperKind>)>,
    password_verifiers: Vec<Arc<dyn HashVerifier>>,
    authorizer: Option<Arc<dyn AdminAuthorizer>>,
    routes: Vec<(String, MethodRouter<AppState>)>,
    health_checks: Vec<(ProviderId, Arc<dyn HealthCheck>)>,
}

impl Extensions {
    /// A flow step: an authenticator, condition, form or form action.
    #[must_use]
    pub fn with_authenticator(self, id: ProviderId, provider: Provider) -> Self {
        Self {
            authenticators: with(self.authenticators, id, provider),
            ..self
        }
    }

    #[must_use]
    pub fn with_required_action(
        self,
        id: ProviderId,
        action: Arc<dyn RequiredActionProvider>,
    ) -> Self {
        Self {
            required_actions: with(self.required_actions, id, action),
            ..self
        }
    }

    /// A protocol mapper for `Mapping::Custom` mappings naming `id`.
    #[must_use]
    pub fn with_protocol_mapper(self, id: ProviderId, mapper: Arc<dyn CustomMapper>) -> Self {
        Self {
            protocol_mappers: with(self.protocol_mappers, id, mapper),
            ..self
        }
    }

    /// An identity provider mapper for custom mappings naming `id`.
    #[must_use]
    pub fn with_idp_mapper(self, id: ProviderId, mapper: Arc<dyn CustomIdpMapper>) -> Self {
        Self {
            idp_mappers: with(self.idp_mappers, id, mapper),
            ..self
        }
    }

    /// The connector of identity providers configured as `{"type": "custom", "provider": id}`.
    #[must_use]
    pub fn with_connector(
        self,
        id: ProviderId,
        connector: Arc<dyn IdentityProviderConnector>,
    ) -> Self {
        Self {
            connectors: with(self.connectors, id, connector),
            ..self
        }
    }

    /// A preset identity providers may be configured from.
    #[must_use]
    pub fn with_preset(self, name: ProviderId, preset: Arc<dyn ProviderPreset>) -> Self {
        Self {
            presets: with(self.presets, name, preset),
            ..self
        }
    }

    /// A listener realms send their events to when they name `id` among their listeners.
    #[must_use]
    pub fn with_event_listener(self, id: ProviderId, listener: Arc<dyn EventListener>) -> Self {
        Self {
            listeners: with(self.listeners, id, listener),
            ..self
        }
    }

    /// A sink realms queue their events for when they name `id` among their listeners.
    #[must_use]
    pub fn with_event_sink(self, id: ProviderId, sink: Arc<dyn EventSink>) -> Self {
        Self {
            sinks: with(self.sinks, id, Sink::Named(sink)),
            ..self
        }
    }

    /// A sink every realm queues its events for, whatever the realm names.
    #[must_use]
    pub fn with_event_sink_everywhere(self, id: ProviderId, sink: Arc<dyn EventSink>) -> Self {
        Self {
            sinks: with(self.sinks, id, Sink::Everywhere(sink)),
            ..self
        }
    }

    /// A validator user profile attributes name with a `custom` validation of `id`.
    #[must_use]
    pub fn with_profile_validator(
        self,
        id: ProviderId,
        validator: Arc<dyn CustomValidator>,
    ) -> Self {
        Self {
            validators: with(self.validators, id, validator),
            ..self
        }
    }

    /// A validator that is awaited, e.g. a WebAssembly component, for attributes with a
    /// `custom` validation of `id`; profiles fetch its verdicts before their rules run.
    #[must_use]
    pub fn with_awaited_validator(
        self,
        id: ProviderId,
        validator: Arc<dyn AsyncValidator>,
    ) -> Self {
        Self {
            awaited_validators: with(self.awaited_validators, id, validator),
            ..self
        }
    }

    /// A human check, e.g. a vendor's CAPTCHA, that the `human-check` and
    /// `registration-human-check` steps run when their configuration names `id`.
    #[must_use]
    pub fn with_human_check(self, id: ProviderId, check: Arc<dyn HumanCheck>) -> Self {
        Self {
            human_checks: with(self.human_checks, id, check),
            ..self
        }
    }

    /// A kind of user federation provider: the providers whose components name `id`.
    #[must_use]
    pub fn with_user_federation(self, id: ProviderId, kind: Arc<dyn UserFederation>) -> Self {
        Self {
            user_federations: with(self.user_federations, id, kind),
            ..self
        }
    }

    /// A kind of LDAP mapper: the mappers whose components name `id`.
    #[must_use]
    pub fn with_ldap_mapper(self, id: ProviderId, kind: Arc<dyn MapperKind>) -> Self {
        Self {
            ldap_mappers: with(self.ldap_mappers, id, kind),
            ..self
        }
    }

    /// A verifier of stored password hashes, e.g. of an algorithm another system hashed the
    /// passwords it handed over with. The built-in verifiers come first: a verifier handling
    /// Argon2 or PBKDF2 is not asked. Logins replace such hashes with Argon2id ones.
    #[must_use]
    pub fn with_password_verifier(self, verifier: Arc<dyn HashVerifier>) -> Self {
        Self {
            password_verifiers: self
                .password_verifiers
                .into_iter()
                .chain([verifier])
                .collect(),
            ..self
        }
    }

    /// The built-in password verifiers and the extensions', each counting the passwords it
    /// checks.
    pub fn password_verifiers(&self) -> HashVerifiers {
        self.password_verifiers
            .iter()
            .cloned()
            .fold(HashVerifiers::built_in(), HashVerifiers::with)
            .wrapped(|verifier| Arc::new(MeasuredVerifier(verifier)))
    }

    /// The built-in LDAP federation with the built-in and the extensions' mappers, and the
    /// extensions' kinds of provider, which replace those of the same id.
    pub fn federations(&self) -> Federations {
        let mappers = self
            .ldap_mappers
            .iter()
            .cloned()
            .fold(LdapMappers::built_in(), |mappers, (id, kind)| {
                mappers.with(id.as_str(), kind)
            });
        self.user_federations.iter().cloned().fold(
            Federations::default()
                .with(component::LDAP, Arc::new(LdapUserFederation::new(mappers))),
            |federations, (id, kind)| federations.with(id.as_str(), kind),
        )
    }

    /// A dependency readiness waits for, reported under `id`.
    #[must_use]
    pub fn with_health_check(self, id: ProviderId, check: Arc<dyn HealthCheck>) -> Self {
        Self {
            health_checks: with(self.health_checks, id, check),
            ..self
        }
    }

    pub(crate) fn health_checks(&self) -> &[(ProviderId, Arc<dyn HealthCheck>)] {
        &self.health_checks
    }

    /// Decides admin requests instead of the role-based authorization.
    #[must_use]
    pub fn with_admin_authorizer(self, authorizer: Arc<dyn AdminAuthorizer>) -> Self {
        Self {
            authorizer: Some(authorizer),
            ..self
        }
    }

    /// `route` at `…/realms/{realm}/ext/{path}` of every realm; handlers take the realm with
    /// [`RealmRequest`](crate::RealmRequest), a bearer with
    /// [`RealmBearer`](crate::RealmBearer).
    #[must_use]
    pub fn with_realm_route(self, path: &str, route: MethodRouter<AppState>) -> Self {
        Self {
            routes: self
                .routes
                .into_iter()
                .chain([(path.to_owned(), route)])
                .collect(),
            ..self
        }
    }

    /// `base` with the steps running the human checks and the extensions' steps.
    pub(crate) fn registry(&self, base: Registry) -> Registry {
        let checks = self
            .human_checks
            .iter()
            .cloned()
            .fold(HumanChecks::default(), |checks, (id, check)| {
                checks.with(id, check)
            });
        self.authenticators.iter().cloned().fold(
            with_human_checks(base, checks),
            |registry, (id, provider)| registry.with(id, provider),
        )
    }

    pub(crate) fn required_actions(&self, base: RequiredActions) -> RequiredActions {
        self.required_actions
            .iter()
            .cloned()
            .fold(base, |actions, (id, action)| actions.with(id, action))
    }

    pub(crate) fn protocol_mappers(&self, base: MapperRegistry) -> MapperRegistry {
        self.protocol_mappers
            .iter()
            .cloned()
            .fold(base, |mappers, (id, mapper)| {
                mappers.with_custom(id, mapper)
            })
    }

    pub(crate) fn idp_mappers(&self, base: IdpMappers) -> IdpMappers {
        self.idp_mappers
            .iter()
            .cloned()
            .fold(base, |mappers, (id, mapper)| {
                mappers.with_custom(id, mapper)
            })
    }

    pub(crate) fn connectors(&self, base: Connectors) -> Connectors {
        self.connectors
            .iter()
            .cloned()
            .fold(base, |connectors, (id, connector)| {
                connectors.with_custom(id, connector)
            })
    }

    /// The built-in presets and the extensions'.
    pub fn presets(&self) -> Presets {
        self.presets
            .iter()
            .cloned()
            .fold(Presets::built_in(), |presets, (name, preset)| {
                presets.with(name, preset)
            })
    }

    /// The ids the extensions provide something under, which realms' components cannot take.
    pub fn provider_ids(&self) -> std::collections::BTreeSet<ProviderId> {
        provider_ids_of(&self.authenticators)
            .chain(provider_ids_of(&self.required_actions))
            .chain(provider_ids_of(&self.protocol_mappers))
            .chain(provider_ids_of(&self.idp_mappers))
            .chain(provider_ids_of(&self.connectors))
            .chain(provider_ids_of(&self.presets))
            .chain(provider_ids_of(&self.listeners))
            .chain(provider_ids_of(&self.sinks))
            .chain(provider_ids_of(&self.validators))
            .chain(provider_ids_of(&self.awaited_validators))
            .chain(provider_ids_of(&self.human_checks))
            .chain(provider_ids_of(&self.user_federations))
            .chain(provider_ids_of(&self.ldap_mappers))
            .chain(provider_ids_of(&self.health_checks))
            .collect()
    }

    /// The user profile's validators: the built-in ones and the extensions' custom and awaited
    /// ones.
    pub fn validators(&self) -> ValidatorRegistry {
        let with_custom = self
            .validators
            .iter()
            .cloned()
            .fold(ValidatorRegistry::new(), |registry, (id, validator)| {
                registry.with_custom(id, validator)
            });
        self.awaited_validators
            .iter()
            .cloned()
            .fold(with_custom, |registry, (id, validator)| {
                registry.with_awaited(id, validator)
            })
    }

    /// What imports build identity providers from and check user profiles with; tenants
    /// without limits of their own are unlimited.
    pub fn import_providers(&self) -> ImportProviders {
        ImportProviders {
            presets: self.presets(),
            validators: self.validators(),
            verifiers: self.password_verifiers(),
            default_limits: TenantLimits::default(),
        }
    }

    /// `base` with the extensions' listeners and sinks, which replace those of the same id.
    pub(crate) fn events(&self, base: EventPublisher) -> EventPublisher {
        let with_listeners = self
            .listeners
            .iter()
            .cloned()
            .fold(base, |events, (id, listener)| {
                events.with_listener(id, listener)
            });
        self.sinks
            .iter()
            .cloned()
            .fold(with_listeners, |events, (id, sink)| match sink {
                Sink::Named(sink) => events.with_sink(id, sink),
                Sink::Everywhere(sink) => events.with_sink_everywhere(id, sink),
            })
    }

    pub(crate) fn authorizer(&self) -> Option<Arc<dyn AdminAuthorizer>> {
        self.authorizer.clone()
    }

    pub(crate) fn realm_routes(&self) -> Router<AppState> {
        self.routes
            .iter()
            .cloned()
            .fold(Router::new(), |router, (path, route)| {
                router.route(&realm_route(&[EXTENSIONS, &path]), route)
            })
    }
}

impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extensions")
            .field("authenticators", &ids(&self.authenticators))
            .field("presets", &ids(&self.presets))
            .field("listeners", &ids(&self.listeners))
            .field("sinks", &ids(&self.sinks))
            .field("validators", &ids(&self.validators))
            .field("awaited_validators", &ids(&self.awaited_validators))
            .field("human_checks", &ids(&self.human_checks))
            .field("health_checks", &ids(&self.health_checks))
            .field(
                "routes",
                &self.routes.iter().map(|(path, _)| path).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

fn ids<T>(entries: &[(ProviderId, T)]) -> Vec<String> {
    entries.iter().map(|(id, _)| id.to_string()).collect()
}

/// An extension's event sink and the realms it receives events of.
#[derive(Clone)]
enum Sink {
    /// The realms that name it.
    Named(Arc<dyn EventSink>),
    Everywhere(Arc<dyn EventSink>),
}

fn provider_ids_of<T>(entries: &[(ProviderId, T)]) -> impl Iterator<Item = ProviderId> + '_ {
    entries.iter().map(|(id, _)| id.clone())
}

fn with<T>(entries: Vec<(ProviderId, T)>, id: ProviderId, entry: T) -> Vec<(ProviderId, T)> {
    entries.into_iter().chain([(id, entry)]).collect()
}

/// What `extensions` add, each set up from its section of `config`; a section naming no
/// extension is refused, so that misspelt names do not go unnoticed, and so are two extensions
/// of one name.
pub fn configure(
    config: &ServerConfig,
    extensions: &[&dyn Extension],
) -> Result<Extensions, ExtensionError> {
    if let Some(repeated) = extensions
        .iter()
        .enumerate()
        .find_map(|(index, extension)| {
            extensions
                .iter()
                .skip(index.saturating_add(1))
                .any(|other| other.name() == extension.name())
                .then(|| extension.name())
        })
    {
        return Err(ExtensionError::new(format!(
            "two extensions are named {repeated}"
        )));
    }
    if let Some(unknown) = config
        .extensions
        .keys()
        .find(|name| !extensions.iter().any(|extension| extension.name() == *name))
    {
        return Err(ExtensionError::new(format!(
            "the configuration has a section for the unknown extension {unknown}"
        )));
    }
    extensions
        .iter()
        .try_fold(Extensions::default(), |configured, extension| {
            let section = config
                .extensions
                .get(extension.name())
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            extension
                .register(configured, &ExtensionConfig(section))
                .map_err(|err| err.of(extension.name()))
        })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use chrono::Utc;
    use kc_model::{AdminEvent, EventId, EventKind, LoginEvent, Realm, RealmId, Tenant, TenantId};
    use kc_storage::Store;
    use kc_storage_memory::MemoryStore;

    use super::*;

    const LISTENER: &str = "counting";
    const TENANT: &str = "acme";
    const REALM: &str = "main";

    #[derive(Default)]
    struct Counting(AtomicUsize);

    #[async_trait]
    impl EventListener for Counting {
        async fn on_login_event(&self, _: &LoginEvent) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        async fn on_admin_event(&self, _: &AdminEvent) {}
    }

    #[tokio::test]
    async fn realms_send_their_events_to_the_listeners_they_name() {
        let counting = Arc::new(Counting::default());
        let id = ProviderId::parse(LISTENER).unwrap();
        let extensions = Extensions::default().with_event_listener(id.clone(), counting.clone());
        let store = MemoryStore::new();
        let system = store.begin_system().await.unwrap();
        let tenant = system
            .tenants()
            .create(Tenant::new(
                TenantId::generate(),
                TENANT.parse().unwrap(),
                Utc::now(),
            ))
            .await
            .unwrap()
            .context();
        system.commit().await.unwrap();
        let tx = store.begin(tenant).await.unwrap();
        let realm = Realm::new(RealmId::generate(), tenant, REALM.parse().unwrap());
        let listening = Realm {
            events: kc_model::realm::EventSettings {
                listeners: [id].into(),
                ..realm.events.clone()
            },
            ..realm.clone()
        };
        for realm in [&listening, &realm] {
            let event = LoginEvent::new(
                EventId::generate(),
                realm.context(),
                EventKind::Login,
                Utc::now(),
            );
            extensions
                .events(EventPublisher::default())
                .record_login(tx.as_ref(), realm, event)
                .await
                .unwrap()
                .send()
                .await;
        }
        assert_eq!(counting.0.load(Ordering::SeqCst), 1);
    }

    const VALIDATOR: &str = "anything-goes";
    const VALUE: &str = "value";

    struct Accepting;

    impl CustomValidator for Accepting {
        fn check(
            &self,
            _: &kc_model::StringMap,
            _: &str,
        ) -> Result<(), kc_core::user_profile::CustomViolation> {
            Ok(())
        }
    }

    #[test]
    fn profile_validators_join_the_built_in_ones_and_reach_imports() {
        let id = ProviderId::parse(VALIDATOR).unwrap();
        let validation = kc_model::realm::Validation::Custom {
            validator: id.clone(),
            config: kc_model::StringMap::new(),
        };
        let accepts = |registry: &ValidatorRegistry| registry.rule(&validation).keeps(VALUE);
        let extensions = Extensions::default().with_profile_validator(id, Arc::new(Accepting));
        assert!(accepts(&extensions.validators()));
        assert!(accepts(&extensions.import_providers().validators));
        assert!(
            !accepts(&Extensions::default().validators()),
            "unregistered validators refuse every value"
        );
    }
}

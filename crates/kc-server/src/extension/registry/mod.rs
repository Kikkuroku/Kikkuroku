mod catalog;
mod routes;

use std::fmt;
use std::sync::Arc;

use axum::Router;
use axum::routing::MethodRouter;
use kc_admin_api::AdminAuthorizer;
use kc_authn::builtin::{self, with_human_checks};
use kc_authn::{
    HumanCheck, HumanChecks, Provider, Registry, RequiredActionProvider, RequiredActions,
};
use kc_broker::{
    Connectors, CustomIdpMapper, IdentityProviderConnector, IdpMappers, Presets, ProviderPreset,
    with_first_login_steps, with_link_action,
};
use kc_core::user_profile::{AsyncValidator, CustomValidator, ValidatorRegistry};
use kc_core::{EventListener, EventPublisher, EventSink};
use kc_crypto::{HashVerifier, HashVerifiers};
use kc_federation::{Federations, UserFederation};
use kc_federation_ldap::{LdapMappers, LdapUserFederation, MapperKind};
use kc_model::ProviderId;
use kc_model::vocabulary::component;
use kc_net::Destinations;
use kc_oidc::{CustomMapper, MapperRegistry};

use crate::components::{ComponentCalls, RouteHandler};
use crate::health::HealthCheck;
use crate::paths::{EXTENSIONS, realm_route};
use crate::state::AppState;
use crate::telemetry::passwords::MeasuredVerifier;
use crate::transfer::ImportProviders;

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
    component_routes: Vec<(ProviderId, Arc<dyn RouteHandler>)>,
    health_checks: Vec<(ProviderId, Arc<dyn HealthCheck>)>,
    component_calls: ComponentCalls,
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

    /// The built-in LDAP federation with the built-in and the extensions' mappers, reaching
    /// directories at the addresses `destinations` allow, and the extensions' kinds of
    /// provider, which replace those of the same id.
    pub fn federations(&self, destinations: &Destinations) -> Federations {
        self.user_federations.iter().cloned().fold(
            Federations::default().with(
                component::LDAP,
                Arc::new(
                    LdapUserFederation::new(self.ldap_mappers())
                        .with_destinations(destinations.clone()),
                ),
            ),
            |federations, (id, kind)| federations.with(id.as_str(), kind),
        )
    }

    /// The built-in LDAP mappers and the extensions'.
    fn ldap_mappers(&self) -> LdapMappers {
        self.ldap_mappers
            .iter()
            .cloned()
            .fold(LdapMappers::built_in(), |mappers, (id, kind)| {
                mappers.with(id.as_str(), kind)
            })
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

    /// Counts the calls of the server's components in `calls`.
    #[must_use]
    pub(crate) fn with_component_calls(self, component_calls: ComponentCalls) -> Self {
        Self {
            component_calls,
            ..self
        }
    }

    /// Where the calls of the server's components are counted.
    pub(crate) fn component_calls(&self) -> &ComponentCalls {
        &self.component_calls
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

    /// Every step of authentication flows: the built-in ones, the first broker login's, those
    /// running the human checks and the extensions'.
    pub(crate) fn flow_steps(&self) -> Registry {
        self.registry(with_first_login_steps(builtin::built_in()))
    }

    /// Every required action: the built-in ones, linking a brokered account and the
    /// extensions'.
    pub(crate) fn all_required_actions(&self) -> RequiredActions {
        self.required_actions(with_link_action(RequiredActions::built_in()))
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
            .chain(provider_ids_of(&self.component_routes))
            .chain(self.route_ids())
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
            ..ImportProviders::default()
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

    /// Routes of a component every realm serves below `…/realms/{realm}/ext/{id}`.
    #[must_use]
    pub fn with_component_routes(self, id: ProviderId, routes: Arc<dyn RouteHandler>) -> Self {
        Self {
            component_routes: with(self.component_routes, id, routes),
            ..self
        }
    }

    pub(crate) fn component_routes(&self, id: &ProviderId) -> Option<Arc<dyn RouteHandler>> {
        self.component_routes
            .iter()
            .rev()
            .find(|(registered, _)| registered == id)
            .map(|(_, routes)| Arc::clone(routes))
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
            .field("component_routes", &ids(&self.component_routes))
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

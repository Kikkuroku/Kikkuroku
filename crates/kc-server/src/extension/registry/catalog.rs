use kc_admin_api::representation::{ExtensionPoint, ProviderCatalog};
use kc_model::ProviderId;
use kc_net::Destinations;

use super::Extensions;

impl Extensions {
    /// The ids configuration may name at each extension point: the built-in providers, the
    /// extensions' and the operator's components'. Event listeners and sinks are only the
    /// extensions' here; [`AppState::provider_catalog`](crate::AppState::provider_catalog) adds
    /// the built-in ones the server runs.
    pub fn catalog(&self) -> ProviderCatalog {
        let steps = self.flow_steps();
        let actions = self.all_required_actions();
        let presets = self.presets();
        let federations = self.federations(&Destinations::default());
        let ldap_mappers = self.ldap_mappers();
        ProviderCatalog::default()
            .with(
                ExtensionPoint::Authenticator,
                steps.providers().map(|(id, _)| id.as_str()),
            )
            .with(
                ExtensionPoint::RequiredAction,
                actions.ids().map(ProviderId::as_str),
            )
            .with(ExtensionPoint::ProtocolMapper, ids(&self.protocol_mappers))
            .with(ExtensionPoint::IdentityProvider, ids(&self.connectors))
            .with(
                ExtensionPoint::IdentityProviderPreset,
                presets.names().map(ProviderId::as_str),
            )
            .with(
                ExtensionPoint::IdentityProviderMapper,
                ids(&self.idp_mappers),
            )
            .with(
                ExtensionPoint::ProfileValidator,
                ids(&self.validators).chain(ids(&self.awaited_validators)),
            )
            .with(ExtensionPoint::HumanCheck, ids(&self.human_checks))
            .with(ExtensionPoint::UserFederation, federations.kinds())
            .with(ExtensionPoint::LdapMapper, ldap_mappers.kinds())
            .with(ExtensionPoint::EventListener, ids(&self.listeners))
            .with(ExtensionPoint::EventSink, ids(&self.sinks))
            .with(ExtensionPoint::HealthCheck, ids(&self.health_checks))
            .with(ExtensionPoint::RealmRoute, ids(&self.component_routes))
    }
}

fn ids<T>(entries: &[(ProviderId, T)]) -> impl Iterator<Item = &str> {
    entries.iter().map(|(id, _)| id.as_str())
}

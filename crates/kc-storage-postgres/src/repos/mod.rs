mod authentication;
mod authentication_session;
mod authz;
mod client;
mod client_scope;
mod component;
mod consent;
mod credential;
mod ephemeral;
mod event;
mod extension;
mod federated_identity;
mod group;
mod guard;
mod identity_provider;
mod identity_provider_mapper;
mod instance;
mod invitation;
mod job;
mod key;
mod localization;
mod login_failure;
mod organization;
mod outbox;
mod realm;
mod registration;
mod resource_server;
mod revocation;
mod role;
mod server_policy;
mod session;
mod tenant;
mod theme_image;
mod tree;
mod user;

use crate::sealing::SecretColumn;

/// The columns whose values hold secrets.
pub(crate) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    [
        realm::secret_columns(),
        identity_provider::secret_columns(),
        component::secret_columns(),
        extension::secret_columns(),
        credential::secret_columns(),
        key::secret_columns(),
        federated_identity::secret_columns(),
        outbox::secret_columns(),
        authentication_session::secret_columns(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

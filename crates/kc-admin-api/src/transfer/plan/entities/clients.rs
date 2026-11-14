use kc_model::resource_server::ServerContext;
use kc_model::validation::{FieldPath, Refused, Validated, all, both, within};
use kc_model::{Client, ClientId, ClientScopeId, MapperContainer, RoleContainer, ScopeContainer};

use super::super::authorization::PlannedAuthorization;
use super::super::written::Written;
use crate::representation::ClientRepresentation;
use crate::transfer::document::{AuthorizationDocument, ClientDocument, RoleDocument};
use crate::violation::Refusal;
use crate::vocabulary::document as member;

use super::shared::{stored_secret, verified};
use super::{Context, PlannedClient};

impl Context<'_> {
    pub(in crate::transfer::plan) fn client(
        &self,
        field: &FieldPath,
        document: &ClientDocument,
        roles: &[(FieldPath, &RoleDocument)],
    ) -> Validated<PlannedClient> {
        let current = self.snapshot.clients.get(&document.client_id).cloned();
        let base = current
            .clone()
            .unwrap_or_else(|| self.client_base(document));
        let id = base.id;
        let scopes = document
            .client_scopes
            .as_ref()
            .map(|scopes| {
                let at = field.at(member::CLIENT_SCOPES);
                all(scopes
                    .iter()
                    .map(|(name, binding)| self.names.scope(name, &at).map(|id| (id, *binding))))
                .map(|scopes| scopes.into_iter().collect())
            })
            .transpose();
        let hash = document.authentication.secret_hash();
        let representation = ClientRepresentation {
            id: None,
            client_id: document.client_id.clone(),
            name: document.name.clone(),
            description: document.description.clone(),
            enabled: document.enabled,
            authentication: document.authentication.representation(),
            oidc: document.oidc.clone(),
            saml: document.saml.clone(),
            root_url: document.root_url.clone(),
            home_url: document.home_url.clone(),
            consent_required: document.consent_required,
            full_scope_allowed: document.full_scope_allowed,
            client_scopes: scopes.clone().ok().flatten(),
            browser_flow: base.browser_flow,
            revoked_before: base.revoked_before,
        };
        let applied = verified(field, hash).and_then(|()| {
            representation
                .apply(base, hash)
                .map(|applied| match hash {
                    Some(hash) => applied.with_authentication(stored_secret(hash)),
                    None => applied,
                })
                .map_err(|errors| within(field, errors))
        });
        let service_account = applied
            .as_ref()
            .ok()
            .map(|client| self.service_account(field, document, client))
            .transpose()
            .map(Option::flatten);
        let mappers = self.names.mappers(
            &document.protocol_mappers,
            &field.at(member::PROTOCOL_MAPPERS),
        );
        let scope_mappings = self
            .names
            .roles(&document.scope_mappings, &field.at(member::SCOPE_MAPPINGS));
        let roles = all(roles.iter().map(|(role_field, role)| {
            let key = (Some(document.client_id.clone()), role.name.clone());
            self.role(role_field, role, &key, RoleContainer::Client(id))
        }));
        let authorization = self.client_authorization(field, document, id);
        let (((_, applied), (service_account, mappers)), ((scope_mappings, roles), authorization)) =
            both(
                both(both(scopes, applied), both(service_account, mappers)),
                both(both(scope_mappings, roles), authorization),
            )?;
        let unlinked = applied.with_protocol_mappers(mappers).with_authorization(
            document
                .authorization
                .as_ref()
                .map(AuthorizationDocument::settings),
        );
        Ok(PlannedClient {
            client: Written {
                complete: unlinked.clone().with_scope_mappings(scope_mappings),
                bare: unlinked,
                current,
            },
            roles,
            service_account,
            authorization,
        })
    }

    /// The authorization of the client `id` as `document` describes it, replacing what its
    /// resource server held; only OpenID Connect clients have one.
    fn client_authorization(
        &self,
        field: &FieldPath,
        document: &ClientDocument,
        id: ClientId,
    ) -> Validated<PlannedAuthorization> {
        let at = field.at(member::AUTHORIZATION);
        if document.saml.is_some() && document.authorization.is_some() {
            return Err(vec![Refused::new(at, Refusal::NotOpenIdConnect)]);
        }
        let held = self.snapshot.servers.get(&id).cloned().unwrap_or_default();
        self.authorization(
            &at,
            ServerContext::new(self.realm(), id),
            &document.authorization.clone().unwrap_or_default(),
            &held,
        )
    }

    /// A new client with the realm's default client scopes, as the admin API creates one.
    fn client_base(&self, document: &ClientDocument) -> Client {
        let id = self
            .names
            .clients
            .get(&document.client_id)
            .copied()
            .unwrap_or_else(ClientId::generate);
        self.snapshot.realm.defaults.client_scopes.iter().fold(
            Client::new(id, self.realm(), document.client_id.clone()),
            |client, (scope, binding): (&ClientScopeId, _)| client.with_scope(*scope, *binding),
        )
    }
}

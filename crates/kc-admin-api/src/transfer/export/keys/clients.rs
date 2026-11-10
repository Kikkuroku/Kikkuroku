use std::collections::BTreeSet;

use kc_model::{Client, ClientAuthentication, MapperContainer, RoleId, ScopeContainer};

use crate::representation::{ClientAuthenticationRepresentation, ClientRepresentation};
use crate::transfer::document::{
    AuthorizationDocument, ClientAuthenticationDocument, ClientDocument, HashedSecret,
    RoleDocument, SecretDocument,
};
use crate::transfer::export::{DanglingReference, Secrets};
use crate::vocabulary::{document as member, separator};

use super::Keys;

pub(super) fn authentication(
    client: &Client,
    representation: ClientAuthenticationRepresentation,
    secrets: Secrets,
) -> ClientAuthenticationDocument {
    match (representation, &client.authentication, secrets) {
        (ClientAuthenticationRepresentation::Public, ..) => ClientAuthenticationDocument::Public,
        (ClientAuthenticationRepresentation::PrivateKeyJwt { jwks_uri, jwks }, ..) => {
            ClientAuthenticationDocument::PrivateKeyJwt { jwks_uri, jwks }
        }
        (ClientAuthenticationRepresentation::TlsClientAuth { identity }, ..) => {
            ClientAuthenticationDocument::TlsClientAuth { identity }
        }
        (ClientAuthenticationRepresentation::SelfSignedTlsClientAuth { jwks_uri, jwks }, ..) => {
            ClientAuthenticationDocument::SelfSignedTlsClientAuth { jwks_uri, jwks }
        }
        (_, ClientAuthentication::ClientSecret(secret), Secrets::Included) => {
            ClientAuthenticationDocument::ClientSecret {
                secret: Some(SecretDocument::Hashed(HashedSecret {
                    hash: secret.current.hash.clone(),
                })),
            }
        }
        (ClientAuthenticationRepresentation::ClientSecret { .. }, ..) => {
            ClientAuthenticationDocument::ClientSecret { secret: None }
        }
    }
}

impl Keys {
    pub(in crate::transfer::export) fn client(
        &self,
        client: &Client,
        roles: Vec<RoleDocument>,
        account: Option<&BTreeSet<RoleId>>,
        secrets: Secrets,
        authorization: Option<AuthorizationDocument>,
    ) -> Result<ClientDocument, DanglingReference> {
        let representation = ClientRepresentation::from(client);
        let at = [member::CLIENTS, client.client_id.as_str()].join(separator::PATH);
        let client_scopes = client
            .client_scopes
            .iter()
            .filter_map(|(id, binding)| Some((self.scopes.get(id)?.clone(), (*binding).into())))
            .collect();
        Ok(ClientDocument {
            client_id: representation.client_id,
            name: representation.name,
            description: representation.description,
            enabled: representation.enabled,
            authentication: authentication(client, representation.authentication, secrets),
            oidc: representation.oidc,
            saml: representation.saml,
            root_url: representation.root_url,
            home_url: representation.home_url,
            consent_required: representation.consent_required,
            full_scope_allowed: representation.full_scope_allowed,
            client_scopes: Some(client_scopes),
            protocol_mappers: self.mappers(client.protocol_mappers(), &at)?,
            scope_mappings: self.role_refs(client.scope_mappings()),
            roles,
            service_account_roles: account
                .map(|roles| self.role_refs(roles))
                .unwrap_or_default(),
            authorization,
        })
    }
}

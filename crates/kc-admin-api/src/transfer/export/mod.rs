//! A realm's document, the inverse of an import: entities refer to each other by natural key,
//! and the blueprint's entities show up only once they were changed.

mod authorization;
mod contents;
mod extensions;
mod keys;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use kc_core::{AdminUi, Administration, RealmBlueprint};
use kc_model::{Client, ClientScope, Realm, Role, RoleContainer, TenantContext, Violation};

pub use self::authorization::ServerContents;
pub use self::contents::{Contents, UserContents, users_after};
use self::keys::Keys;
use super::document::{
    AuthorizationDocument, FormatVersion, IdentityProviderDocument, RealmDocument, RoleDocument,
    SettingsDocument, UserDocument,
};
use crate::representation::RealmRepresentation;
use crate::vocabulary::violation::{key, template};

/// Whether an export shows the realm's local users.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Users {
    #[default]
    Omitted,
    Included,
}

/// Whether an export shows secrets: client secrets and passwords hashed, the secrets the realm
/// authenticates to identity providers with and the secret settings of its components in plain
/// text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Secrets {
    #[default]
    Omitted,
    Included,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportOptions {
    pub users: Users,
    pub secrets: Secrets,
}

/// A mapper referring to a role or client, or an identity provider referring to a flow, that no
/// longer exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DanglingReference {
    /// The mapper or provider, e.g. `clients/web/protocolMappers/audience`.
    pub at: String,
}

impl Violation for DanglingReference {
    fn key(&self) -> Cow<'_, str> {
        Cow::Borrowed(key::DANGLING_REFERENCE)
    }

    fn arguments(&self) -> Vec<String> {
        vec![self.at.clone()]
    }

    fn template(&self) -> Cow<'_, str> {
        Cow::Borrowed(template::DANGLING_REFERENCE)
    }
}

impl fmt::Display for DanglingReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

/// The document of the realm `contents` shows, entities sorted by natural key.
pub fn export(
    contents: &Contents,
    options: ExportOptions,
) -> Result<RealmDocument, DanglingReference> {
    let keys = Keys::of(contents);
    let pristine = Pristine::of(&contents.realm, contents.administration);
    let client_scopes = sorted(
        contents
            .scopes
            .iter()
            .filter(|scope| !pristine.scope(scope))
            .map(|scope| keys.scope(scope))
            .collect::<Result<Vec<_>, _>>()?,
        |scope| scope.name.clone(),
    );
    let roles = sorted(
        contents
            .roles
            .iter()
            .filter(|role| role.container == RoleContainer::Realm && !pristine.role(role))
            .map(|role| keys.role(role))
            .collect(),
        |role| role.name.clone(),
    );
    let clients = sorted(
        contents
            .clients
            .iter()
            .filter_map(|client| {
                let roles = client_roles(contents, client, &pristine, &keys);
                let shown = !pristine.client(client) || !roles.is_empty();
                shown.then(|| {
                    let account = contents.service_accounts.get(&client.id);
                    let authorization = client_authorization(contents, &keys, client);
                    keys.client(client, roles, account, options.secrets, authorization)
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        |client| client.client_id.clone(),
    );
    let users = sorted(
        contents.users.iter().map(|user| keys.user(user)).collect(),
        |user| user.username.clone(),
    );
    let identity_providers = identity_providers(contents, &keys, options.secrets)?;
    let organizations = sorted(
        contents
            .organizations
            .iter()
            .map(|organization| keys.organization(organization, &contents.organization_groups))
            .collect::<Result<Vec<_>, _>>()?,
        |organization| organization.alias.clone(),
    );
    Ok(RealmDocument {
        schema: None,
        version: FormatVersion::V1,
        realm: RealmRepresentation {
            id: None,
            ..RealmRepresentation::from(&contents.realm)
        },
        settings: pristine.settings(&contents.realm),
        localization: contents
            .localization
            .iter()
            .map(|texts| (texts.locale.clone(), texts.texts.clone()))
            .collect(),
        extensions: extensions::installations(contents, options.secrets),
        client_scopes,
        roles,
        clients,
        groups: keys.groups(&contents.groups, None),
        users,
        identity_providers,
        organizations,
        policies: sorted(
            contents
                .policies
                .iter()
                .map(|policy| keys.policy(policy))
                .collect(),
            |policy| policy.name.clone(),
        ),
        permissions: sorted(
            contents
                .permissions
                .iter()
                .map(|permission| keys.permission(permission))
                .collect(),
            |permission| permission.name.clone(),
        ),
        extension_modules: extensions::modules(contents),
    })
}

fn identity_providers(
    contents: &Contents,
    keys: &Keys,
    secrets: Secrets,
) -> Result<Vec<IdentityProviderDocument>, DanglingReference> {
    let documents = contents
        .identity_providers
        .iter()
        .map(|provider| {
            let mappers = contents
                .idp_mappers
                .iter()
                .filter(|mapper| mapper.identity_provider == provider.alias);
            keys.identity_provider(provider, mappers, secrets)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(sorted(documents, |provider| provider.alias.clone()))
}

/// Writes users as documents, naming what they refer to by natural key as a realm's contents
/// hold it; exports users page by page next to the realm's document.
#[derive(Debug)]
pub struct UserExporter {
    keys: Keys,
}

impl UserExporter {
    pub fn of(contents: &Contents) -> Self {
        Self {
            keys: Keys::of(contents),
        }
    }

    pub fn document(&self, user: &UserContents) -> UserDocument {
        self.keys.user(user)
    }
}

/// The roles of `client` a document shows: all of them, or only the changed ones of a
/// blueprint client.
fn client_roles(
    contents: &Contents,
    client: &Client,
    pristine: &Pristine,
    keys: &Keys,
) -> Vec<RoleDocument> {
    sorted(
        contents
            .roles
            .iter()
            .filter(|role| role.container == RoleContainer::Client(client.id))
            .filter(|role| !pristine.role(role))
            .map(|role| keys.role(role))
            .collect(),
        |role| role.name.clone(),
    )
}

/// The document of `client`'s authorization, if it acts as resource server.
fn client_authorization(
    contents: &Contents,
    keys: &Keys,
    client: &Client,
) -> Option<AuthorizationDocument> {
    client
        .oidc()
        .and_then(|oidc| oidc.authorization)
        .map(|settings| {
            let held = contents
                .servers
                .get(&client.id)
                .cloned()
                .unwrap_or_default();
            authorization::authorization(keys, settings, &held)
        })
}

fn sorted<T, K: Ord>(items: Vec<T>, key: impl Fn(&T) -> K) -> Vec<T> {
    items
        .into_iter()
        .map(|item| (key(&item), item))
        .collect::<BTreeMap<K, T>>()
        .into_values()
        .collect()
}

/// The blueprint's entities and the realm's settings as a new realm holds them.
struct Pristine {
    blueprint: RealmBlueprint,
}

impl Pristine {
    fn of(realm: &Realm, administration: Administration) -> Self {
        let new = Realm::new(
            realm.id,
            TenantContext::new(realm.tenant_id),
            realm.name.clone(),
        );
        Self {
            blueprint: RealmBlueprint::administering(new, administration),
        }
    }

    fn settings(&self, realm: &Realm) -> SettingsDocument {
        SettingsDocument::changed(realm, &self.blueprint.realm)
    }

    fn scope(&self, scope: &ClientScope) -> bool {
        self.blueprint.client_scopes.contains(scope)
    }

    fn role(&self, role: &Role) -> bool {
        self.blueprint.roles.contains(role)
    }

    /// The server's configuration sets the URIs of the `admin-ui` client, so they never count
    /// as a change.
    fn client(&self, client: &Client) -> bool {
        self.blueprint
            .clients
            .contains(&AdminUi::default().configure(client.clone()))
    }
}

#[cfg(test)]
mod tests;

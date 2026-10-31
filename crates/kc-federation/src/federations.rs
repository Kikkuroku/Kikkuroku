use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use kc_model::vocabulary::{attribute, component};
use kc_model::{
    Component, Email, FederationEditMode, FederationLink, GrantOwner, ProviderId, Realm, Timestamp,
    User, UserEmail, UserId, UserOrigin,
};
use kc_storage::{ComponentParent, ComponentQuery, TenantTransaction};

use crate::error::{FederationError, FederationErrorKind, FederationResult};
use crate::provider::{
    FederatedUser, FederationProvider, Lookup, ProviderSettings, UserFederation,
};

/// The kinds of federation provider the server knows, by provider id, and what a realm does
/// with their users: looking them up, importing them, refreshing their imported copies and
/// checking their passwords.
#[derive(Clone, Default)]
pub struct Federations {
    kinds: BTreeMap<String, Arc<dyn UserFederation>>,
}

/// A provider of the realm with its mappers and settings.
struct Configured {
    component: Component,
    mappers: Vec<Component>,
    settings: ProviderSettings,
}

impl Configured {
    fn provider(&self) -> FederationProvider<'_> {
        FederationProvider {
            component: &self.component,
            mappers: &self.mappers,
        }
    }
}

impl Federations {
    /// `self` reaching the providers of the kind `provider` through `kind`.
    #[must_use]
    pub fn with(self, provider: impl Into<String>, kind: Arc<dyn UserFederation>) -> Self {
        Self {
            kinds: self
                .kinds
                .into_iter()
                .chain([(provider.into(), kind)])
                .collect(),
        }
    }

    fn kind(&self, component: &Component) -> Option<&dyn UserFederation> {
        self.kinds.get(component.provider()).map(AsRef::as_ref)
    }

    /// The kind and settings of the provider `component` configures, when the kind is
    /// installed and knows the settings.
    fn known(&self, component: &Component) -> Option<(&dyn UserFederation, ProviderSettings)> {
        self.kind(component)
            .and_then(|kind| kind.settings(component).map(|settings| (kind, settings)))
    }

    fn installed(&self, component: &Component) -> FederationResult<&dyn UserFederation> {
        self.kind(component).ok_or_else(|| {
            FederationError::new(
                FederationErrorKind::Misconfigured,
                format!("no {} user federation is installed", component.provider()),
            )
        })
    }

    /// The realm's enabled providers of known kinds, in ascending priority.
    async fn providers(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
    ) -> FederationResult<Vec<Configured>> {
        let provider_type = ProviderId::parse(component::USER_FEDERATION)
            .map_err(|err| FederationError::new(FederationErrorKind::Misconfigured, err))?;
        let query = ComponentQuery {
            provider_type: Some(provider_type),
            ..ComponentQuery::default()
        };
        let mut enabled: Vec<(Component, ProviderSettings)> = tx
            .components()
            .list(realm.context(), &query)
            .await?
            .into_iter()
            .filter_map(|component| {
                self.known(&component)
                    .map(|(_, settings)| (component, settings))
            })
            .filter(|(_, settings)| settings.enabled)
            .collect();
        enabled.sort_by_key(|(_, settings)| settings.priority);
        let mut providers = Vec::with_capacity(enabled.len());
        for (component, settings) in enabled {
            providers.push(configured(tx, realm, component, settings).await?);
        }
        Ok(providers)
    }

    /// The user the first of `lookups` names at the realm's first provider that has one,
    /// imported into the realm, or their imported copy refreshed; none when no provider has
    /// one. Unreachable providers are passed over.
    pub async fn import(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        lookups: &[Lookup<'_>],
        now: Timestamp,
    ) -> FederationResult<Option<User>> {
        for provider in self.providers(tx, realm).await? {
            let kind = self.installed(&provider.component)?;
            for lookup in lookups {
                match kind.find(provider.provider(), *lookup).await {
                    Ok(Some(found)) => {
                        return imported(tx, realm, &provider, found, now).await.map(Some);
                    }
                    Ok(None) => {}
                    Err(err) if err.kind() == FederationErrorKind::Unavailable => {
                        tracing::warn!(provider = %provider.component.name, error = %err, "user federation provider unavailable");
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(None)
    }

    /// `user`, refreshed from the provider they were imported from; local users as they are.
    /// None once the provider no longer has them, after their imported copy is deleted. The
    /// users of disabled providers stay as they are.
    pub async fn refresh(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: User,
    ) -> FederationResult<Option<User>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(Some(user));
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(Some(user));
        };
        let Some((kind, settings)) = self.known(&component) else {
            return Ok(Some(user));
        };
        if !settings.enabled {
            return Ok(Some(user));
        }
        let provider = configured(tx, realm, component, settings).await?;
        if let Some(found) = kind.get(provider.provider(), &link.external_id).await? {
            updated(tx, realm, &provider, user, found).await.map(Some)
        } else {
            tx.users().delete(realm.context(), user.id).await?;
            Ok(None)
        }
    }

    /// Whether `password` is the imported `user`'s at their provider. None for users the realm
    /// checks itself: local ones, and those of an unsynced provider with a `local_password`.
    /// The users of disabled or deleted providers have no valid password.
    pub async fn authenticate(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
        (password, local_password): (&str, bool),
    ) -> FederationResult<Option<bool>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(None);
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(Some(false));
        };
        let kind = self.installed(&component)?;
        let Some(settings) = kind
            .settings(&component)
            .filter(|settings| settings.enabled)
        else {
            return Ok(Some(false));
        };
        if settings.edit_mode == FederationEditMode::Unsynced && local_password {
            return Ok(None);
        }
        let provider = FederationProvider {
            component: &component,
            mappers: &[],
        };
        kind.authenticate(provider, &link.external_id, password)
            .await
            .map(Some)
    }

    /// Whether the provider `component` configures can be reached with its settings.
    pub async fn check(&self, component: &Component) -> FederationResult<()> {
        self.installed(component)?
            .check(FederationProvider {
                component,
                mappers: &[],
            })
            .await
    }
}

impl fmt::Debug for Federations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Federations")
            .field("kinds", &self.kinds.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// `component` with its mappers.
async fn configured(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    component: Component,
    settings: ProviderSettings,
) -> FederationResult<Configured> {
    let mappers = tx
        .components()
        .list(
            realm.context(),
            &ComponentQuery {
                parent: ComponentParent::Component(component.id),
                ..ComponentQuery::default()
            },
        )
        .await?;
    Ok(Configured {
        component,
        mappers,
        settings,
    })
}

/// The imported copy of `found`, the user of `provider`: created, or refreshed when the
/// realm has one already.
async fn imported(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    found: FederatedUser,
    now: Timestamp,
) -> FederationResult<User> {
    let link = FederationLink {
        provider: provider.component.id,
        external_id: found.external_id.clone(),
    };
    if let Some(user) = tx.users().get_federated(realm.context(), &link).await? {
        updated(tx, realm, provider, user, found).await
    } else {
        let user = User::new(
            UserId::generate(),
            realm.context(),
            found.username.clone(),
            now,
        )
        .with_origin(UserOrigin::Federated(link));
        let user = tx
            .users()
            .create(profiled(user, provider.settings, &found))
            .await?;
        granted(tx, realm, provider, &user, &found).await?;
        Ok(user)
    }
}

/// `user` with the profile and grants of `found`, stored when the profile changed.
async fn updated(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    user: User,
    found: FederatedUser,
) -> FederationResult<User> {
    let refreshed = profiled(user.clone(), provider.settings, &found);
    let user = if refreshed == user {
        user
    } else {
        tx.users().update(refreshed).await?
    };
    granted(tx, realm, provider, &user, &found).await?;
    Ok(user)
}

/// Makes the roles and groups `provider` grants `user` those of `found` that still exist.
async fn granted(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    user: &User,
    found: &FederatedUser,
) -> FederationResult<()> {
    let context = realm.context();
    let owner = GrantOwner::Federation {
        provider: provider.component.id,
    };
    let roles: BTreeSet<_> = tx
        .roles()
        .get_many(context, &found.roles)
        .await?
        .into_iter()
        .map(|role| role.id)
        .collect();
    let groups: BTreeSet<_> = tx
        .groups()
        .get_many(context, &found.groups)
        .await?
        .into_iter()
        .map(|group| group.id)
        .collect();
    if roles.len() < found.roles.len() || groups.len() < found.groups.len() {
        tracing::warn!(provider = %provider.component.name, "user federation mappers name missing roles or groups");
    }
    tx.users()
        .replace_owned_roles(context, user.id, &owner, &roles)
        .await?;
    tx.users()
        .replace_owned_groups(context, user.id, &owner, &groups)
        .await?;
    Ok(())
}

/// `user` with the username and the attributes of `found`.
fn profiled(user: User, settings: ProviderSettings, found: &FederatedUser) -> User {
    found.attributes.iter().fold(
        User {
            username: found.username.clone(),
            ..user
        },
        |user, (name, values)| with_attribute(user, settings, name, values),
    )
}

/// `user` with the attribute `name` set to `values`: the e-mail and names go to their
/// fields, taking the first value. The e-mail is verified when the provider's addresses are
/// trusted, else when it is the address the user had verified.
fn with_attribute(user: User, settings: ProviderSettings, name: &str, values: &[String]) -> User {
    let first = values.first().filter(|value| !value.is_empty()).cloned();
    match name {
        attribute::EMAIL => {
            let email = first
                .and_then(|value| Email::parse(&value).ok())
                .map(|address| UserEmail {
                    verified: settings.trust_email
                        || user
                            .email
                            .as_ref()
                            .is_some_and(|email| email.verified && email.address == address),
                    address,
                });
            User { email, ..user }
        }
        attribute::FIRST_NAME => User {
            first_name: first,
            ..user
        },
        attribute::LAST_NAME => User {
            last_name: first,
            ..user
        },
        _ => {
            let attributes = user
                .attributes
                .iter()
                .filter(|(existing, _)| existing.as_str() != name)
                .map(|(existing, values)| (existing.clone(), values.clone()))
                .chain((!values.is_empty()).then(|| (name.to_owned(), values.to_vec())))
                .collect();
            User { attributes, ..user }
        }
    }
}

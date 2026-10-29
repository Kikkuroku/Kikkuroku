use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_model::vocabulary::component;
use kc_model::{
    Component, FederationEditMode, FederationLink, LdapFederation, ProviderId, Realm, Timestamp,
    User, UserEmail, UserId, UserOrigin,
};
use kc_storage::{ComponentQuery, TenantTransaction};

use crate::error::{FederationError, FederationErrorKind, FederationResult};
use crate::provider::{FederatedUser, Lookup, UserFederation};

/// The kinds of federation provider the server knows, by provider id, and what a realm does
/// with their users: looking them up, importing them, refreshing their imported copies and
/// checking their passwords.
#[derive(Clone, Default)]
pub struct Federations {
    kinds: BTreeMap<String, Arc<dyn UserFederation>>,
}

/// What every federation provider's settings say, whatever its kind.
#[derive(Debug, Clone, Copy)]
struct Settings {
    enabled: bool,
    priority: i32,
    edit_mode: FederationEditMode,
    trust_email: bool,
}

impl Settings {
    fn of(component: &Component) -> Option<Self> {
        component
            .config
            .ldap_federation()
            .map(|federation: &LdapFederation| Self {
                enabled: federation.enabled,
                priority: federation.priority,
                edit_mode: federation.edit_mode,
                trust_email: federation.trust_email,
            })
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

    /// The realm's enabled providers of known kinds with their settings, in ascending
    /// priority.
    async fn providers(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
    ) -> FederationResult<Vec<(Component, Settings)>> {
        let provider_type = ProviderId::parse(component::USER_FEDERATION)
            .map_err(|err| FederationError::new(FederationErrorKind::Misconfigured, err))?;
        let query = ComponentQuery {
            provider_type: Some(provider_type),
            ..ComponentQuery::default()
        };
        let mut providers: Vec<(Component, Settings)> = tx
            .components()
            .list(realm.context(), &query)
            .await?
            .into_iter()
            .filter(|component| self.kind(component).is_some())
            .filter_map(|component| Settings::of(&component).map(|settings| (component, settings)))
            .filter(|(_, settings)| settings.enabled)
            .collect();
        providers.sort_by_key(|(_, settings)| settings.priority);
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
        for (component, settings) in self.providers(tx, realm).await? {
            let Some(kind) = self.kind(&component) else {
                continue;
            };
            for lookup in lookups {
                match kind.find(&component, *lookup).await {
                    Ok(Some(found)) => {
                        return imported(tx, realm, &component, settings, found, now)
                            .await
                            .map(Some);
                    }
                    Ok(None) => {}
                    Err(err) if err.kind() == FederationErrorKind::Unavailable => {
                        tracing::warn!(provider = %component.name, error = %err, "user federation provider unavailable");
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
        let (Some(settings), Some(kind)) = (Settings::of(&component), self.kind(&component)) else {
            return Ok(Some(user));
        };
        if !settings.enabled {
            return Ok(Some(user));
        }
        if let Some(found) = kind.get(&component, &link.external_id).await? {
            updated(tx, user, settings, found).await.map(Some)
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
        let Some(settings) = Settings::of(&component).filter(|settings| settings.enabled) else {
            return Ok(Some(false));
        };
        if settings.edit_mode == FederationEditMode::Unsynced && local_password {
            return Ok(None);
        }
        let kind = self.kind(&component).ok_or_else(|| {
            FederationError::new(
                FederationErrorKind::Misconfigured,
                format!("no {} user federation is installed", component.provider()),
            )
        })?;
        kind.authenticate(&component, &link.external_id, password)
            .await
            .map(Some)
    }

    /// Whether the provider `component` configures can be reached with its settings.
    pub async fn check(&self, component: &Component) -> FederationResult<()> {
        self.kind(component)
            .ok_or_else(|| {
                FederationError::new(
                    FederationErrorKind::Misconfigured,
                    format!("no {} user federation is installed", component.provider()),
                )
            })?
            .check(component)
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

/// The imported copy of `found`, `component`'s user: created, or refreshed when the realm has
/// one already.
async fn imported(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    component: &Component,
    settings: Settings,
    found: FederatedUser,
    now: Timestamp,
) -> FederationResult<User> {
    let link = FederationLink {
        provider: component.id,
        external_id: found.external_id.clone(),
    };
    if let Some(user) = tx.users().get_federated(realm.context(), &link).await? {
        updated(tx, user, settings, found).await
    } else {
        let user = User::new(
            UserId::generate(),
            realm.context(),
            found.username.clone(),
            now,
        )
        .with_origin(UserOrigin::Federated(link));
        Ok(tx.users().create(profiled(user, settings, found)).await?)
    }
}

/// `user` with the profile of `found`, stored when it changed.
async fn updated(
    tx: &dyn TenantTransaction,
    user: User,
    settings: Settings,
    found: FederatedUser,
) -> FederationResult<User> {
    let refreshed = profiled(user.clone(), settings, found);
    if refreshed == user {
        Ok(user)
    } else {
        Ok(tx.users().update(refreshed).await?)
    }
}

/// `user` with the username, e-mail and names of `found`. The e-mail is verified when the
/// provider's addresses are trusted, else when it is the address the user had verified.
fn profiled(user: User, settings: Settings, found: FederatedUser) -> User {
    let email = found.email.map(|address| UserEmail {
        verified: settings.trust_email
            || user
                .email
                .as_ref()
                .is_some_and(|email| email.verified && email.address == address),
        address,
    });
    User {
        username: found.username,
        email,
        first_name: found.first_name,
        last_name: found.last_name,
        ..user
    }
}

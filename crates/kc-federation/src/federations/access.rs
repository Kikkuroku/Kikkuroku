use std::collections::BTreeSet;

use kc_model::vocabulary::attribute;
use kc_model::{FederationEditMode, Realm, User, UserOrigin};
use kc_storage::TenantTransaction;

use crate::error::FederationResult;
use crate::provider::{FederationProvider, PasswordCheck};

use super::{DirectoryStatus, Federations, Locked, PasswordHandling, configured};

impl Federations {
    /// What the imported `user`'s provider says of `password`. None for users the realm checks
    /// itself: local ones, and those of an unsynced provider with a `local_password`, whom the
    /// provider is still asked about: disabled, locked or gone there, their password is
    /// invalid. The users of disabled or deleted providers have no valid password; an expired
    /// password is invalid unless the provider is writable, the realm then letting the user
    /// change it there.
    pub async fn authenticate(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
        (password, local_password): (&str, bool),
    ) -> FederationResult<Option<PasswordCheck>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(None);
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(Some(PasswordCheck::Invalid));
        };
        let kind = self.installed(&component)?;
        let Some(settings) = kind
            .settings(&component)
            .filter(|settings| settings.enabled)
        else {
            return Ok(Some(PasswordCheck::Invalid));
        };
        if settings.edit_mode == FederationEditMode::Unsynced && local_password {
            return Ok(match self.status(tx, realm, user).await? {
                Some(DirectoryStatus::Disabled | DirectoryStatus::Gone) => {
                    Some(PasswordCheck::Invalid)
                }
                Some(DirectoryStatus::Active) | None => None,
            });
        }
        let provider = FederationProvider {
            component: &component,
            mappers: &[],
        };
        let check = kind
            .authenticate(provider, &link.external_id, password)
            .await?;
        Ok(Some(match check {
            PasswordCheck::Expired if settings.edit_mode != FederationEditMode::Writable => {
                PasswordCheck::Invalid
            }
            check => check,
        }))
    }

    /// What the realm may not change of `user` itself, their provider owning it, and where
    /// their password goes. A read-only provider owns the username, the attributes its mappers
    /// set and the password; a writable one the username and the attributes it does not write
    /// back, and takes the password; an unsynced one owns nothing. Local users and the users of
    /// deleted providers have nothing locked.
    pub async fn locked(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<Locked> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(Locked::default());
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(Locked::default());
        };
        let Some((kind, settings)) = self.known(&component) else {
            return Ok(Locked::default());
        };
        if settings.edit_mode == FederationEditMode::Unsynced {
            return Ok(Locked::default());
        }
        let provider = configured(tx, realm, component, settings).await?;
        let managed = kind.managed(provider.provider())?;
        let (written, password) = match settings.edit_mode {
            FederationEditMode::Writable => (
                kind.written(provider.provider())?,
                PasswordHandling::Provider,
            ),
            _ => (BTreeSet::new(), PasswordHandling::Locked),
        };
        Ok(Locked {
            attributes: [attribute::USERNAME.to_owned()]
                .into_iter()
                .chain(managed.difference(&written).cloned())
                .collect(),
            password,
        })
    }
}

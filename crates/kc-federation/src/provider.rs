use async_trait::async_trait;
use kc_model::{Component, Email, Username};

use crate::error::FederationResult;

/// A user as a federation provider has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedUser {
    /// The provider's stable id of the user.
    pub external_id: String,
    pub username: Username,
    pub email: Option<Email>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
}

/// What a login names a user by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup<'a> {
    Username(&'a Username),
    Email(&'a Email),
}

/// One kind of federation provider (Keycloak's user storage providers), operating on the
/// component that configures one provider of the kind.
#[async_trait]
pub trait UserFederation: Send + Sync {
    /// The user `lookup` names at `provider`, if it has one.
    async fn find(
        &self,
        provider: &Component,
        lookup: Lookup<'_>,
    ) -> FederationResult<Option<FederatedUser>>;

    /// The user `provider` has under `external_id`, if it still has one.
    async fn get(
        &self,
        provider: &Component,
        external_id: &str,
    ) -> FederationResult<Option<FederatedUser>>;

    /// Whether `password` is the password of `provider`'s user `external_id`.
    async fn authenticate(
        &self,
        provider: &Component,
        external_id: &str,
        password: &str,
    ) -> FederationResult<bool>;

    /// Whether `provider` can be reached with its settings.
    async fn check(&self, provider: &Component) -> FederationResult<()>;
}

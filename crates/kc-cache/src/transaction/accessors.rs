use async_trait::async_trait;
use kc_model::TenantContext;
use kc_storage::{
    AdminPermissionRepository, AuthenticationFlowRepository, AuthenticationSessionRepository,
    ClientInitialAccessRepository, ClientRepository, ClientScopeRepository,
    ClientSessionRepository, ComponentRepository, CredentialRepository, EventRepository,
    ExtensionRepository, FederatedIdentityRepository, GroupRepository, GuardKey,
    IdentityProviderMapperRepository, IdentityProviderRepository, KeyRepository,
    LocalizationRepository, LoginFailureRepository, OrganizationInvitationRepository,
    OrganizationRepository, OutgoingEmailRepository, OutgoingEventRepository, PolicyRepository,
    RealmRepository, RequiredActionRepository, ResourcePermissionRepository, ResourceRepository,
    ResourceScopeRepository, RevokedTokenRepository, RoleRepository, SingleUseRepository,
    StorageResult, TenantTransaction, ThemeImageRepository, UserConsentRepository, UserRepository,
    UserSessionRepository,
};

use super::CachedTenantTransaction;

#[async_trait]
impl TenantTransaction for CachedTenantTransaction {
    fn tenant(&self) -> TenantContext {
        self.inner.tenant()
    }

    fn realms(&self) -> &dyn RealmRepository {
        self
    }

    fn clients(&self) -> &dyn ClientRepository {
        self
    }

    fn client_scopes(&self) -> &dyn ClientScopeRepository {
        self
    }

    fn roles(&self) -> &dyn RoleRepository {
        self
    }

    fn groups(&self) -> &dyn GroupRepository {
        self
    }

    fn users(&self) -> &dyn UserRepository {
        self
    }

    fn credentials(&self) -> &dyn CredentialRepository {
        self.inner.credentials()
    }

    fn federated_identities(&self) -> &dyn FederatedIdentityRepository {
        self.inner.federated_identities()
    }

    fn user_consents(&self) -> &dyn UserConsentRepository {
        self.inner.user_consents()
    }

    fn identity_providers(&self) -> &dyn IdentityProviderRepository {
        self
    }

    fn identity_provider_mappers(&self) -> &dyn IdentityProviderMapperRepository {
        self
    }

    fn organizations(&self) -> &dyn OrganizationRepository {
        self
    }

    fn organization_invitations(&self) -> &dyn OrganizationInvitationRepository {
        self.inner.organization_invitations()
    }

    fn authentication_flows(&self) -> &dyn AuthenticationFlowRepository {
        self
    }

    fn required_actions(&self) -> &dyn RequiredActionRepository {
        self
    }

    fn components(&self) -> &dyn ComponentRepository {
        self
    }

    fn extensions(&self) -> &dyn ExtensionRepository {
        self
    }

    fn client_initial_access(&self) -> &dyn ClientInitialAccessRepository {
        self.inner.client_initial_access()
    }

    fn revoked_tokens(&self) -> &dyn RevokedTokenRepository {
        self
    }

    fn localizations(&self) -> &dyn LocalizationRepository {
        self
    }

    fn theme_images(&self) -> &dyn ThemeImageRepository {
        self.inner.theme_images()
    }

    fn keys(&self) -> &dyn KeyRepository {
        self
    }

    fn user_sessions(&self) -> &dyn UserSessionRepository {
        self.inner.user_sessions()
    }

    fn client_sessions(&self) -> &dyn ClientSessionRepository {
        self.inner.client_sessions()
    }

    fn single_use(&self) -> &dyn SingleUseRepository {
        self.inner.single_use()
    }

    fn login_failures(&self) -> &dyn LoginFailureRepository {
        self.inner.login_failures()
    }

    fn events(&self) -> &dyn EventRepository {
        self.inner.events()
    }

    fn authentication_sessions(&self) -> &dyn AuthenticationSessionRepository {
        self.inner.authentication_sessions()
    }

    fn policies(&self) -> &dyn PolicyRepository {
        self
    }

    fn admin_permissions(&self) -> &dyn AdminPermissionRepository {
        self.inner.admin_permissions()
    }

    fn resource_scopes(&self) -> &dyn ResourceScopeRepository {
        self
    }

    fn resources(&self) -> &dyn ResourceRepository {
        self
    }

    fn resource_permissions(&self) -> &dyn ResourcePermissionRepository {
        self
    }

    fn outgoing_emails(&self) -> &dyn OutgoingEmailRepository {
        self.inner.outgoing_emails()
    }

    fn outgoing_events(&self) -> &dyn OutgoingEventRepository {
        self.inner.outgoing_events()
    }

    async fn guard(&self, key: GuardKey) -> StorageResult<()> {
        self.inner.guard(key).await
    }

    async fn commit(self: Box<Self>) -> StorageResult<()> {
        let scopes = self.written_scopes();
        self.inner.commit().await?;
        self.shared.committed(&scopes).await;
        Ok(())
    }

    async fn rollback(self: Box<Self>) -> StorageResult<()> {
        self.inner.rollback().await
    }
}

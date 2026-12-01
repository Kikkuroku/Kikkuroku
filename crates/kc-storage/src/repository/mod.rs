//! Repository traits.
//!
//! Contract shared by every backend (checked by the `testkit` conformance suite):
//! - Repositories only see data of their transaction's tenant. A context or entity of another
//!   tenant fails with `TenantMismatch`; an entity of another realm behaves like a missing one.
//! - `create` fails with `Duplicate` on uniqueness violations and with `InvalidReference` when a
//!   referenced entity does not exist in the same realm.
//! - `update` replaces the entity with the same id in the same realm (`NotFound` otherwise) and
//!   re-checks uniqueness and references.
//! - `delete` returns `false` when there was nothing to delete and applies the documented
//!   cascades, leaving no dangling references.
//! - Lists are sorted as documented (byte-wise string order), then paged.

mod authentication;
mod authentication_session;
mod authz;
mod client;
mod component;
mod ephemeral;
mod event;
mod extension;
mod group;
mod group_walks;
mod identity_provider;
mod instance;
mod invitation;
mod job;
mod key;
mod localization;
mod organization;
mod outbox;
mod realm;
mod registration;
mod resource_server;
mod revocation;
mod role;
mod session;
mod tenant;
mod theme_image;
mod user;

pub use self::authentication::{AuthenticationFlowRepository, RequiredActionRepository};
pub use self::authentication_session::AuthenticationSessionRepository;
pub use self::authz::{AdminPermissionRepository, PolicyRepository};
pub use self::client::{ClientRepository, ClientScopeRepository};
pub use self::component::ComponentRepository;
pub use self::ephemeral::{LoginFailureRepository, SingleUseRepository};
pub use self::event::EventRepository;
pub use self::extension::ExtensionRepository;
pub use self::group::GroupRepository;
pub use self::identity_provider::{IdentityProviderMapperRepository, IdentityProviderRepository};
pub use self::instance::InstanceReportRepository;
pub use self::invitation::OrganizationInvitationRepository;
pub use self::job::JobLeaseRepository;
pub use self::key::KeyRepository;
pub use self::localization::LocalizationRepository;
pub use self::organization::OrganizationRepository;
pub use self::outbox::{OutgoingEmailRepository, OutgoingEventRepository};
pub use self::realm::RealmRepository;
pub use self::registration::ClientInitialAccessRepository;
pub use self::resource_server::{
    ResourcePermissionRepository, ResourceRepository, ResourceScopeRepository,
};
pub use self::revocation::RevokedTokenRepository;
pub use self::role::RoleRepository;
pub use self::session::{ClientSessionRepository, UserSessionRepository};
pub use self::tenant::TenantRepository;
pub use self::theme_image::ThemeImageRepository;
pub use self::user::{
    CredentialRepository, FederatedIdentityRepository, UserConsentRepository, UserRepository,
};

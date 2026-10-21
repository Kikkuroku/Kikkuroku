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
mod client;
mod component;
mod group;
mod identity_provider;
mod invitation;
mod key;
mod localization;
mod organization;
mod realm;
mod registration;
mod revocation;
mod role;
mod tenant;
mod user;

pub use self::authentication::{AuthenticationFlowRepository, RequiredActionRepository};
pub use self::client::{ClientRepository, ClientScopeRepository};
pub use self::component::ComponentRepository;
pub use self::group::GroupRepository;
pub use self::identity_provider::{IdentityProviderMapperRepository, IdentityProviderRepository};
pub use self::invitation::OrganizationInvitationRepository;
pub use self::key::KeyRepository;
pub use self::localization::LocalizationRepository;
pub use self::organization::OrganizationRepository;
pub use self::realm::RealmRepository;
pub use self::registration::ClientInitialAccessRepository;
pub use self::revocation::RevokedTokenRepository;
pub use self::role::RoleRepository;
pub use self::tenant::TenantRepository;
pub use self::user::{
    CredentialRepository, FederatedIdentityRepository, UserConsentRepository, UserRepository,
};

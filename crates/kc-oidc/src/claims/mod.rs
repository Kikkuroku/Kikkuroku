mod builtin;
mod failure;
mod mapped;
mod mapper;
mod realm;
mod subject;
mod value;

pub use builtin::allowed_origins;
pub use failure::MapperError;
pub use mapped::MappedToken;
pub use mapper::{ClaimMapper, CustomMapper, MapperRegistry, RoleGrant, RoleMapper};
pub use realm::RealmMappers;
pub(crate) use subject::organizations;
pub use subject::{
    GrantedRole, RoleOwner, SubjectData, SubjectOrganization, SubjectRequest, TokenSubject,
};
pub use value::{Claims, claim_value, coerce, with_claim};

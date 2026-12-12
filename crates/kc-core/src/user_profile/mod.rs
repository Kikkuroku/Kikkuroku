//! The user profile engine: which attributes a context shows, lets edit and requires, and
//! validation of submitted changes against the realm's
//! [`UserProfileConfig`](kc_model::realm::UserProfileConfig). Pure; nothing is stored.

mod access;
mod changes;
mod claims;
mod context;
mod error;
mod identities;
mod member_domains;
mod options;
mod profile;
mod resolve;
mod rules;
mod values;
mod vocabulary;

pub use self::access::Access;
pub use self::changes::AttributeChanges;
pub use self::claims::{Claimed, release_unverified};
pub use self::context::{NewUser, ProfileContext, ProfileTarget};
pub use self::error::{CustomViolation, FieldError, FieldErrorKind};
pub use self::identities::{addressed, crossed_identities, named, taken_identities};
pub use self::member_domains::MemberDomains;
pub use self::options::offered_options;
pub use self::profile::{ProfileAttribute, ProfileUpdate, UserProfile, validate_profile};
pub use self::rules::{
    AsyncValidator, CustomValidator, RealmValidators, ValidatorRegistry, ValueRule,
};

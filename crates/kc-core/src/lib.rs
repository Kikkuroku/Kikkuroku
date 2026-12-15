#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod admin_grants;
mod admin_ui;
pub mod authorization;
pub mod blueprint;
pub mod breached_passwords;
pub mod brute_force;
mod client_scopes;
mod common_passwords;
mod event_sink;
pub mod events;
pub mod holders;
pub mod keys;
pub mod malware;
pub mod password_change;
pub mod password_check;
pub mod password_policy;
mod password_work;
pub mod pattern;
pub mod provisioning;
pub mod quotas;
pub mod recipient_limit;
pub mod references;
pub mod registration;
mod role_origins;
pub mod roles;
pub mod security_log;
pub mod service_account;
pub mod sessions;
pub mod user_profile;
mod vocabulary;

pub use admin_grants::{admin_groups_among, admin_roles_among};
pub use admin_ui::{AdminUiChange, configure_admin_ui};
pub use authorization::{AuthorizationFacts, StoredFacts, lineage_of, may_delegate};
pub use blueprint::{
    AdminUi, Administration, RealmBlueprint, built_in_client, built_in_client_role, built_in_role,
    built_in_scope, first_broker_login_flow, is_admin_ui,
};
pub use breached_passwords::{BreachSource, BreachedPasswords, NoBreachSource, breach_violation};
pub use brute_force::{Factor, Verdict, after_success, counted_since, record_failure};
pub use client_scopes::requested_scopes;
pub use event_sink::{EventSink, RealmSinks, SinkError, SinkErrorKind};
pub use events::{Dispatch, EventListener, EventPublisher, LoggingListener};
pub use holders::{
    Breadth, ExpansionError, GroupMembers, Holders, RoleHolding, group_subtree, member_groups,
    role_holders,
};
pub use keys::{Rotation, active_keys_lost, imported_key, new_key, priority_above, rotation};
pub use password_change::{
    ChosenBy, MAX_PASSWORD_HISTORY, PasswordChange, PasswordChangeError, change_password,
    hash_password, hash_password_in_bulk, import_password_hash, password_expired,
};
pub use password_check::{PasswordSubject, PasswordVerdict, UncheckedRule, check_password};
pub use password_policy::{MAX_PASSWORD_CHARS, PolicyViolation, password_violations};
pub use password_work::{
    PasswordWorkLoad, bulk_password_work, limit_password_work, password_work, password_work_load,
};
pub use pattern::{
    MAX_PATTERN_CHARS, Pattern, PatternError, PatternErrorKind, password_pattern, profile_pattern,
};
pub use provisioning::{
    FirstAdmin, TenantProvisioning, appoint_admin, create_realm, default_keys, provision,
    provision_tenant,
};
pub use quotas::{QuotaReached, Usage, usage, within_quota};
pub use recipient_limit::{InvitationLimits, RecipientLimit};
pub use references::{Reference, References, unknown};
pub use registration::redeem;
pub use role_origins::{ORIGINS_PER_ROLE, RoleOrigin, RoleSource, role_origins};
pub use roles::{
    conferred_roles, effective_roles, expand_composites, expand_roles, group_roles,
    supervised_roles,
};
pub use service_account::service_account;
pub use sessions::{client_session_expiry, refresh_worth_writing, user_session_expiry};
pub use user_profile::{
    Access, AttributeChanges, FieldError, FieldErrorKind, MemberDomains, ProfileAttribute,
    ProfileContext, ProfileTarget, ProfileUpdate, UserProfile, taken_identities, validate_profile,
};

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unreachable,
    clippy::arithmetic_side_effects,
    reason = "tests fail by panicking"
)]

mod account_settings;
mod admin_step_up;
mod authentication;
mod authorization;
mod authorization_matrix;
mod authorization_transfers;
mod caller;
mod clients;
mod cluster;
mod common;
mod credentials;
mod delegated_power;
mod document_schema;
mod email_settings;
mod entity_history;
mod escalation;
mod extensions;
mod fine_grained;
mod groups;
mod identity_providers;
mod impersonation_links;
mod initial_access;
mod invitations;
mod keys;
mod localization;
mod openapi;
mod organization_admins;
mod organization_groups;
mod organization_theme;
mod organizations;
mod password_policy;
mod permissions;
mod protocol_mappers;
mod quotas;
mod realm;
mod realm_settings;
mod realms;
mod resource_servers;
mod role_origins;
mod roles;
mod saml_metadata;
mod server_info;
mod sessions;
mod settings_transfers;
mod subgroup_attributes;
mod subtree_delegation;
mod supervision;
mod takeovers;
mod tenant_transfers;
mod tenants;
mod theme_settings;
mod token_preview;
mod transfers;
mod user_federation;
mod user_federation_creation;
mod user_federation_errors;
mod user_federation_guards;
mod user_profile;
mod user_queries;
mod users;
mod versions;

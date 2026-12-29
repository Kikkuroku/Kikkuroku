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

mod account_api;
mod admin;
mod admin_ui;
#[cfg(feature = "postgres")]
mod aws_kms;
#[cfg(feature = "postgres")]
mod azure_key_vault;
mod brokering;
mod browser;
mod ciba;
mod common;
mod component_references;
mod component_steps;
mod components;
mod delegation;
mod domains;
mod event_outbox;
mod extensions;
mod failover;
mod federation_sync;
#[cfg(feature = "postgres")]
mod gcp_kms;
mod http;
mod impersonation;
mod impersonation_links;
mod instances;
mod invitations;
mod journeys;
mod jwt_bearer;
#[cfg(feature = "postgres")]
mod key_encryption;
mod keycloak_compat;
mod limits;
mod listener;
mod logout;
mod mail_flows;
mod observability;
mod oidc;
mod organization_scope;
mod outbox;
mod pages;
mod purge;
mod realm_components;
mod registration;
mod saml;
mod saml_brokering;
mod saml_interop;
mod storage;
#[cfg(feature = "postgres")]
mod storage_outage;
mod tls_requirement;
mod transfer;
mod upstream_tenant;
mod user_mails;

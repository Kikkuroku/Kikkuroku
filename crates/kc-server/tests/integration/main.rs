//! The crate's integration tests in one binary, so that it is linked once.

mod account_api;
mod admin;
mod brokering;
mod browser;
mod domains;
mod extensions;
mod http;
mod invitations;
mod journeys;
mod keycloak_compat;
mod logout;
mod mail_flows;
mod observability;
mod oidc;
mod organization_scope;
mod outbox;
mod storage;
mod transfer;
mod upstream_tenant;
mod user_mails;

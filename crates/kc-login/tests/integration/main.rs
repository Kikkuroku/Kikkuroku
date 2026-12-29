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

mod action_links;
mod application_actions;
mod broker_login;
mod browser_login;
mod common;
mod disabled_users;
mod headless_transport;
mod id_token_hint;
mod impersonation_links;
mod invitations;
mod locales;
mod login_actions;
mod organization_login;
mod password_change;
mod session_limits;
mod silent_login;
mod step_up;
mod switching_users;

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

mod access;
mod action_events;
mod another_way;
mod browser_flow;
mod common;
mod component_actions;
mod component_steps;
mod conditions;
mod delete_actions;
mod federation;
mod identity_first;
mod identity_provider;
mod levels;
mod lockouts;
mod otp_choice;
mod realm_steps;
mod recovery_codes;
mod registration;
mod required_actions;
mod reset_credentials;
mod session_limits;
mod update_email;
mod update_locale;
mod update_profile;
mod verify_email;
mod verify_profile;
mod webauthn;
mod x509;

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

mod admin_ui;
mod events;
mod holders;
mod password_change;
mod provisioning;
mod quotas;
mod supervision;
mod user_profile;

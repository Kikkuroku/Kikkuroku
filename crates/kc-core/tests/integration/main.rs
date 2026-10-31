#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::unreachable,
    reason = "tests fail by panicking"
)]

mod events;
mod holders;
mod password_change;
mod provisioning;
mod supervision;
mod user_profile;

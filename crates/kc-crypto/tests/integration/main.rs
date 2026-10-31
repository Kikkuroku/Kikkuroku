#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unreachable,
    reason = "tests fail by panicking"
)]

mod encryption_keys;
mod jose;
mod webauthn;
mod x509;

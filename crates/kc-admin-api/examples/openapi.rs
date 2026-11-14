//! Prints the admin API's OpenAPI document:
//! `cargo run -q -p kc-admin-api --example openapi > admin-v1.json`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    reason = "a development example stops at its first failure"
)]

use std::io::{self, Write};

fn main() -> io::Result<()> {
    let document = serde_json::to_string_pretty(&kc_admin_api::openapi()?)?;
    writeln!(io::stdout().lock(), "{document}")
}

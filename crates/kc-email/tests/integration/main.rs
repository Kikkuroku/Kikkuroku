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

use kc_email::SmtpSenders;
use kc_net::Destinations;

mod mailpit;
mod smtp;
mod templates;

/// Senders reaching the test servers on the loopback interface.
fn local() -> SmtpSenders {
    SmtpSenders {
        destinations: Destinations::new([
            "127.0.0.0/8".parse().unwrap(),
            "::1/128".parse().unwrap(),
        ]),
        ..SmtpSenders::default()
    }
}

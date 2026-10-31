//! Rebuilds the crate when a migration is added, changed or removed: `sqlx::migrate!` embeds
//! the migrations directory without telling Cargo.

const MIGRATIONS: &str = "migrations";

fn main() {
    println!("cargo:rerun-if-changed={MIGRATIONS}");
}

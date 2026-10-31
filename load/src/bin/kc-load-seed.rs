//! Writes the tenant documents of `KC_LOAD_TENANTS` tenants with `KC_LOAD_USERS` users each
//! into the directory given as argument, one file per tenant, for `kc-server import --file`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use kc_load::documents::tenant_document;
use kc_load::mix::{Mix, tenant};

const USAGE: &str = "usage: kc-load-seed <directory>";
const EXTENSION: &str = "json";

#[tokio::main]
async fn main() -> ExitCode {
    let Some(directory) = env::args().nth(1).map(PathBuf::from) else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let mix = Mix::from_env();
    match write(&directory, mix).await {
        Ok(()) => {
            println!(
                "{} tenants with {} users each in {}",
                mix.tenants,
                mix.users,
                directory.display()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn write(directory: &std::path::Path, mix: Mix) -> std::io::Result<()> {
    tokio::fs::create_dir_all(directory).await?;
    for index in 0..mix.tenants {
        let document = serde_json::to_vec_pretty(&tenant_document(mix, index))?;
        let path = directory.join(tenant(index)).with_extension(EXTENSION);
        tokio::fs::write(path, document).await?;
    }
    Ok(())
}

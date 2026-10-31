//! Writes what `KC_LOAD_TENANTS` tenants with `KC_LOAD_USERS` users each are seeded with into the
//! directory given as argument, one file per tenant: tenant documents for `kc-server import
//! --file`, or with `KC_LOAD_SERVER=keycloak` realm representations for `--import-realm`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use kc_load::mix::{Mix, tenant};
use kc_load::server::{self, Server};

const USAGE: &str = "usage: kc-load-seed <directory>";

#[tokio::main]
async fn main() -> ExitCode {
    let Some(directory) = env::args().nth(1).map(PathBuf::from) else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let mix = Mix::from_env();
    let server = match server::from_env() {
        Ok(server) => server,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    match write(&directory, server, mix).await {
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

async fn write(directory: &std::path::Path, server: &dyn Server, mix: Mix) -> std::io::Result<()> {
    tokio::fs::create_dir_all(directory).await?;
    for index in 0..mix.tenants {
        let document = serde_json::to_vec_pretty(&server.seed(mix, index))?;
        let path = directory.join(server.seed_file(&tenant(index)));
        tokio::fs::write(path, document).await?;
    }
    Ok(())
}

//! The OpenAPI documents of the HTTP APIs from the command line, e.g. to publish with a release.

use clap::{Args, ValueEnum};
use serde_json::Value;

use super::{BoxError, print};

#[derive(Debug, Args)]
pub(super) struct OpenapiArgs {
    /// The API to describe.
    #[arg(value_enum)]
    api: Api,
}

/// An HTTP API with an OpenAPI document.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum Api {
    /// The admin API, `/admin/v1`.
    Admin,
    /// The account API, `/account/v1`.
    Account,
}

impl Api {
    /// The document without `servers`, which a running server fills in from its public URL.
    fn document(self) -> Result<Value, serde_json::Error> {
        match self {
            Self::Admin => kc_admin_api::openapi(),
            Self::Account => kc_account_api::openapi(),
        }
    }
}

pub(super) async fn openapi(args: OpenapiArgs) -> Result<(), BoxError> {
    print(&args.api.document()?).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_api_has_an_openapi_document_without_servers() {
        for api in [Api::Admin, Api::Account] {
            let document = api.document().unwrap();
            assert!(document["openapi"].as_str().unwrap().starts_with("3.1"));
            assert!(
                document["paths"]
                    .as_object()
                    .is_some_and(|paths| !paths.is_empty())
            );
            assert!(document.get("servers").is_none());
        }
    }
}

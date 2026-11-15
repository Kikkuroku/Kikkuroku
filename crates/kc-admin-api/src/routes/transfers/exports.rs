use kc_model::{User, Username};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::error::AdminError;
use crate::extract::Params;
use crate::negotiation::{Accepted, Formatted};
use crate::paging::{CursorPage, CursorParams, Keyset, LISTING, cursor};
use crate::request::{AdminRequest, TransferRealm};
use crate::transfer::{
    Contents, ExportOptions, RealmDocument, Secrets, UserContents, UserDocument, UserExporter,
    Users, export_realm, users_after,
};

use super::ExportParams;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct UserExportParams {
    /// Include the hashes of the users' passwords.
    #[serde(default)]
    secrets: bool,
}

/// The realm's local users after the cursor, as the realm's document would show them; the cursor
/// continues after the last user read, which may be one the document leaves out.
pub(super) async fn export_users(
    request: AdminRequest<TransferRealm>,
    Params(params): Params<UserExportParams>,
    Params(page): Params<CursorParams>,
    Accepted(format): Accepted,
) -> Result<Formatted<CursorPage<UserDocument>>, AdminError> {
    if params.secrets {
        request.only_realm_admins()?;
    }
    let keyset: Keyset<Username> = page.keyset(LISTING)?;
    let secrets = if params.secrets {
        Secrets::Included
    } else {
        Secrets::Omitted
    };
    let tx = request.tx.as_ref();
    let realm = &request.realm;
    let administration = request
        .state
        .tenancy()
        .administration(&request.tenant.name, &realm.name);
    let options = ExportOptions {
        users: Users::Omitted,
        secrets,
    };
    let contents = Contents::load(tx, realm.clone(), administration, options).await?;
    let read = users_after(tx, realm.context(), keyset.after.clone(), keyset.probe()).await?;
    let more = read.len() > keyset.max();
    let read: Vec<User> = read.into_iter().take(keyset.max()).collect();
    let next = read
        .last()
        .filter(|_| more)
        .map(|user| cursor(&user.username))
        .transpose()?;
    let users = UserContents::of_local(tx, realm.context(), read, secrets).await?;
    let exporter = UserExporter::of(&contents);
    let items = users.iter().map(|user| exporter.document(user)).collect();
    request.close().await?;
    Ok(Formatted(
        format,
        CursorPage {
            items,
            cursor: next,
        },
    ))
}

/// What the realm holds as a document another realm can import.
pub(super) async fn export_document(
    request: AdminRequest<TransferRealm>,
    Params(params): Params<ExportParams>,
    Accepted(format): Accepted,
) -> Result<Formatted<RealmDocument>, AdminError> {
    if params.secrets {
        request.only_realm_admins()?;
    }
    let administration = request
        .state
        .tenancy()
        .administration(&request.tenant.name, &request.realm.name);
    let document = export_realm(
        request.tx.as_ref(),
        request.realm.clone(),
        administration,
        params.options(),
    )
    .await?;
    request.close().await?;
    Ok(Formatted(format, document))
}

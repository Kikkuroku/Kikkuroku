use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, Locale, LocalizedTexts};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{LocalizedTextRepresentation, LocalizedTextsRepresentation};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct LocalePath {
    locale: Locale,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MessagePath {
    message: String,
}

pub(super) fn routes() -> Api {
    let localization = |rest: &[&str]| realm_route(&[&[segment::LOCALIZATION], rest].concat());
    Api::new(tag::LOCALIZATION)
        .route(
            &localization(&[]),
            get(
                locales,
                Doc::new("List the locales the realm has texts for").ok::<Vec<Locale>>(),
            ),
        )
        .route(
            &localization(&[capture::LOCALE]),
            get(
                read,
                Doc::new("Read the realm's texts of a locale")
                    .ok::<LocalizedTextsRepresentation>()
                    .versioned(),
            )
            .put(
                replace,
                Doc::new("Replace the realm's texts of a locale; no texts remove the locale")
                    .body::<LocalizedTextsRepresentation>()
                    .ok::<LocalizedTextsRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Remove the realm's texts of a locale").no_content(),
            ),
        )
        .route(
            &localization(&[capture::LOCALE, capture::MESSAGE]),
            put(
                set_text,
                Doc::new("Set one text of a locale")
                    .body::<LocalizedTextRepresentation>()
                    .no_content(),
            )
            .delete(
                remove_text,
                Doc::new("Remove one text of a locale").no_content(),
            ),
        )
}

/// The resource path of the texts of `locale` below the realm, followed by `rest`.
fn texts_path(locale: &Locale, rest: &[&str]) -> Vec<String> {
    [segment::LOCALIZATION, locale.as_str()]
        .into_iter()
        .chain(rest.iter().copied())
        .map(str::to_owned)
        .collect()
}

/// The realm's texts of `locale`; none when it has none.
async fn stored<P>(
    request: &AdminRequest<P>,
    locale: &Locale,
) -> Result<LocalizedTexts, AdminError> {
    Ok(request
        .tx
        .localizations()
        .get(request.context(), locale)
        .await?
        .unwrap_or_else(|| LocalizedTexts::new(request.context(), locale.clone())))
}

/// Writes `texts`, or removes the locale when they are empty.
async fn written<P>(request: &AdminRequest<P>, texts: LocalizedTexts) -> Result<(), AdminError> {
    if texts.texts.is_empty() {
        request
            .tx
            .localizations()
            .delete(request.context(), &texts.locale)
            .await?;
    } else {
        request.tx.localizations().put(texts).await?;
    }
    Ok(())
}

/// Sorted.
async fn locales(request: AdminRequest<ViewRealm>) -> Result<Json<Vec<Locale>>, AdminError> {
    let locales = request
        .tx
        .localizations()
        .locales(request.context())
        .await?;
    request.close().await?;
    Ok(Json(locales.into_iter().collect()))
}

/// Empty for a locale the realm has no texts for.
async fn read(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<LocalePath>,
) -> Result<Versioned<LocalizedTextsRepresentation>, AdminError> {
    let texts = stored(&request, &path.locale).await?;
    request.close().await?;
    Versioned::new(LocalizedTextsRepresentation::from(&texts))
}

async fn replace(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<LocalePath>,
    precondition: Precondition,
    Body(body): Body<LocalizedTextsRepresentation>,
) -> Result<Versioned<LocalizedTextsRepresentation>, AdminError> {
    let existing = stored(&request, &path.locale).await?;
    precondition.check(&LocalizedTextsRepresentation::from(&existing))?;
    let texts = body.apply(existing)?;
    let representation = LocalizedTextsRepresentation::from(&texts);
    written(&request, texts).await?;
    let change = Change::update(
        AdminResource::RealmLocalization,
        &texts_path(&path.locale, &[]),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

async fn remove(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<LocalePath>,
) -> Result<StatusCode, AdminError> {
    if !request
        .tx
        .localizations()
        .delete(request.context(), &path.locale)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let change = Change::delete(
        AdminResource::RealmLocalization,
        &texts_path(&path.locale, &[]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Idempotent.
async fn set_text(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<LocalePath>,
    Ids(message): Ids<MessagePath>,
    Body(body): Body<LocalizedTextRepresentation>,
) -> Result<StatusCode, AdminError> {
    let existing = stored(&request, &path.locale).await?;
    let changed = existing.clone().with(message.message.clone(), body.text);
    let texts = LocalizedTextsRepresentation::from(&changed).apply(existing)?;
    written(&request, texts).await?;
    let change = Change::update(
        AdminResource::RealmLocalization,
        &texts_path(&path.locale, &[&message.message]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_text(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<LocalePath>,
    Ids(message): Ids<MessagePath>,
) -> Result<StatusCode, AdminError> {
    let existing = stored(&request, &path.locale).await?;
    if existing.text(&message.message).is_none() {
        return Err(AdminError::not_found());
    }
    let texts = existing
        .texts
        .iter()
        .filter(|(key, _)| **key != message.message)
        .map(|(key, text)| (key.clone(), text.clone()))
        .collect();
    written(&request, LocalizedTexts { texts, ..existing }).await?;
    let change = Change::delete(
        AdminResource::RealmLocalization,
        &texts_path(&path.locale, &[&message.message]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

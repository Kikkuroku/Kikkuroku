use axum::http::{HeaderValue, Method};
use futures::future::BoxFuture;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::CompatError;
use crate::vocabulary::{NATIVE_PAGE_SIZE, param};

use super::{CursorPage, Native, Page, Read};

impl Native {
    /// The representation at `path` with its version, to replace it with [`Native::replace`].
    pub(crate) async fn read<T: DeserializeOwned>(
        &self,
        path: &[&str],
    ) -> Result<Read<T>, CompatError> {
        let answer = self.call(Method::GET, path, &[], None::<&()>).await?;
        if answer.status.is_success() {
            Ok(Read {
                value: serde_json::from_value(answer.body).map_err(CompatError::internal)?,
                version: answer.version,
            })
        } else {
            Err(CompatError::from_native(&answer))
        }
    }

    /// Replaces the representation at `path` with `body`, unless it changed since it was read
    /// at `version`.
    pub(crate) async fn replace(
        &self,
        path: &[&str],
        body: &impl Serialize,
        version: Option<&HeaderValue>,
    ) -> Result<(), CompatError> {
        let answer = self
            .call_if(Method::PUT, path, &[], Some(body), version)
            .await?;
        if answer.status.is_success() {
            Ok(())
        } else {
            Err(CompatError::from_native(&answer))
        }
    }

    /// Every item of a paged native listing from `first`, at most `max`.
    pub(crate) fn collect<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        first: u32,
        max: Option<u32>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        let wanted = max.map_or(usize::MAX, |max| usize::try_from(max).unwrap_or(usize::MAX));
        self.pages(path, filters, Some(first), wanted, Vec::new())
    }

    /// Every entry of the native keyset listing at `path` from the `first`th on, at most `max`:
    /// Keycloak pages by offset, so the entries before `first` are read and dropped.
    pub(crate) fn collect_listed<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        first: u32,
        max: Option<u32>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        let skipped = usize::try_from(first).unwrap_or(usize::MAX);
        let wanted = max.map_or(usize::MAX, |max| usize::try_from(max).unwrap_or(usize::MAX));
        Box::pin(async move {
            let listed = self
                .cursor_pages(
                    path,
                    filters,
                    None,
                    skipped.saturating_add(wanted),
                    Vec::new(),
                )
                .await?;
            Ok(listed.into_iter().skip(skipped).take(wanted).collect())
        })
    }

    fn cursor_pages<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        cursor: Option<String>,
        wanted: usize,
        collected: Vec<T>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        Box::pin(async move {
            let query: Vec<(&str, String)> = filters
                .iter()
                .cloned()
                .chain([(param::MAX, NATIVE_PAGE_SIZE.to_string())])
                .chain(cursor.map(|cursor| (param::CURSOR, cursor)))
                .collect();
            let page: CursorPage<T> = self.expect(Method::GET, path, &query, None::<&()>).await?;
            let collected: Vec<T> = collected.into_iter().chain(page.items).collect();
            match page.cursor.filter(|_| collected.len() < wanted) {
                Some(cursor) => {
                    self.cursor_pages(path, filters, Some(cursor), wanted, collected)
                        .await
                }
                None => Ok(collected),
            }
        })
    }

    fn pages<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        next: Option<u32>,
        wanted: usize,
        collected: Vec<T>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        Box::pin(async move {
            let Some(offset) = next.filter(|_| collected.len() < wanted) else {
                return Ok(collected.into_iter().take(wanted).collect());
            };
            let query: Vec<(&str, String)> = filters
                .iter()
                .cloned()
                .chain([
                    (param::FIRST, offset.to_string()),
                    (param::MAX, NATIVE_PAGE_SIZE.to_string()),
                ])
                .collect();
            let page: Page<T> = self.expect(Method::GET, path, &query, None::<&()>).await?;
            let collected = collected.into_iter().chain(page.items).collect();
            self.pages(path, filters, page.next, wanted, collected)
                .await
        })
    }
}

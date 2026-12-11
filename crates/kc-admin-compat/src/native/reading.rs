use axum::http::{HeaderValue, Method};
use futures::future::BoxFuture;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::CompatError;
use crate::vocabulary::{NATIVE_PAGE_SIZE, param};

use super::{CursorPage, Native, Page, Read};
use crate::window::Window;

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

    /// The entries of the paged native listing at `path` that `window` asks for, read as one
    /// native page.
    pub(crate) async fn collect<T: DeserializeOwned + Send>(
        &self,
        path: &[&str],
        filters: &[(&'static str, String)],
        window: Window,
    ) -> Result<Vec<T>, CompatError> {
        if window.max() == 0 {
            return Ok(Vec::new());
        }
        let query: Vec<(&str, String)> = filters
            .iter()
            .cloned()
            .chain([
                (param::FIRST, window.first().to_string()),
                (param::MAX, window.max().to_string()),
            ])
            .collect();
        let page: Page<T> = self.expect(Method::GET, path, &query, None::<&()>).await?;
        Ok(page.items.into_iter().take(window.wanted()).collect())
    }

    /// Every entry of the paged native listing at `path`, for what the profile itself has to
    /// read as a whole; never for a listing a caller pages.
    pub(crate) fn every<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        self.pages(path, filters, Some(0), Vec::new())
    }

    /// The entries of the native keyset listing at `path` that `window` asks for: Keycloak
    /// pages by offset, so the entries before the window are read and dropped page by page.
    pub(crate) fn collect_listed<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        window: Window,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        let kept = Kept {
            skipped: window.skipped(),
            wanted: window.wanted(),
            entries: Vec::new(),
        };
        self.cursor_pages(path, filters, None, kept)
    }

    fn cursor_pages<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        cursor: Option<String>,
        kept: Kept<T>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        Box::pin(async move {
            if kept.full() {
                return Ok(kept.entries);
            }
            let query: Vec<(&str, String)> = filters
                .iter()
                .cloned()
                .chain([(param::MAX, NATIVE_PAGE_SIZE.to_string())])
                .chain(cursor.map(|cursor| (param::CURSOR, cursor)))
                .collect();
            let page: CursorPage<T> = self.expect(Method::GET, path, &query, None::<&()>).await?;
            let kept = kept.with(page.items);
            match page.cursor.filter(|_| !kept.full()) {
                Some(cursor) => self.cursor_pages(path, filters, Some(cursor), kept).await,
                None => Ok(kept.entries),
            }
        })
    }

    fn pages<'a, T: DeserializeOwned + Send + 'a>(
        &'a self,
        path: &'a [&'a str],
        filters: &'a [(&'static str, String)],
        next: Option<u32>,
        collected: Vec<T>,
    ) -> BoxFuture<'a, Result<Vec<T>, CompatError>> {
        Box::pin(async move {
            let Some(offset) = next else {
                return Ok(collected);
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
            self.pages(path, filters, page.next, collected).await
        })
    }
}

/// The entries of a window read so far: those before it are counted, not held.
struct Kept<T> {
    skipped: usize,
    wanted: usize,
    entries: Vec<T>,
}

impl<T> Kept<T> {
    fn full(&self) -> bool {
        self.entries.len() >= self.wanted
    }

    /// With the entries of the next page: the window's part of them.
    fn with(self, page: Vec<T>) -> Self {
        let read = page.len();
        let missing = self.wanted.saturating_sub(self.entries.len());
        let entries = self
            .entries
            .into_iter()
            .chain(page.into_iter().skip(self.skipped).take(missing))
            .collect();
        Self {
            skipped: self.skipped.saturating_sub(read),
            entries,
            ..self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_before_the_window_are_dropped_and_none_beyond_it_is_kept() {
        let kept = Kept {
            skipped: 5,
            wanted: 3,
            entries: Vec::new(),
        };
        let first = kept.with((0..4).collect());
        assert!(first.entries.is_empty() && !first.full());
        let second = first.with((4..8).collect());
        assert_eq!(second.entries, [5, 6, 7]);
        assert!(second.full());
        let third = second.with((8..12).collect());
        assert_eq!(third.entries, [5, 6, 7]);
        let empty = Kept::<u32> {
            skipped: 0,
            wanted: 0,
            entries: Vec::new(),
        };
        assert!(empty.full());
    }
}

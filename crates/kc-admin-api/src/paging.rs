use kc_crypto::{base64url, from_base64url};
use kc_model::{Invalid, Range, Refused, Rule};
use kc_storage::Page;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::AdminError;
use crate::violation::Refusal;
use crate::vocabulary::field;
use crate::vocabulary::limit::{
    DEFAULT_PAGE_SIZE, DEFAULT_QUERY_PAGE_SIZE, MAX_PAGE_SIZE, MAX_QUERY_PAGE_SIZE, MIN_PAGE_SIZE,
};

/// How long the pages of a listing may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PageSize {
    default: u32,
    max: u32,
}

/// Listings of entities.
pub(crate) const LISTING: PageSize = PageSize {
    default: DEFAULT_PAGE_SIZE,
    max: MAX_PAGE_SIZE,
};

/// User queries, which expand roles and groups.
pub(crate) const QUERY: PageSize = PageSize {
    default: DEFAULT_QUERY_PAGE_SIZE,
    max: MAX_QUERY_PAGE_SIZE,
};

impl PageSize {
    /// `requested`, or the default; anything outside `1..=max` is refused on `max`.
    fn of(self, requested: Option<u32>) -> Result<u32, AdminError> {
        let size = requested.unwrap_or(self.default);
        Range::between(MIN_PAGE_SIZE, self.max)
            .check(&size)
            .map(|()| size)
            .map_err(|_| {
                AdminError::validation(vec![Refused::new(
                    field::MAX,
                    Invalid::OutOfRange {
                        min: MIN_PAGE_SIZE.into(),
                        max: self.max.into(),
                    },
                )])
            })
    }
}

/// `first` (offset, default 0) and `max` (page size, default [`DEFAULT_PAGE_SIZE`], at most
/// [`MAX_PAGE_SIZE`]) query parameters.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PageParams {
    first: Option<u32>,
    max: Option<u32>,
}

/// A validated page request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Paging {
    first: u32,
    max: u32,
}

impl PageParams {
    pub(crate) fn paging(self) -> Result<Paging, AdminError> {
        LISTING.of(self.max).map(|max| Paging {
            first: self.first.unwrap_or_default(),
            max,
        })
    }
}

impl Paging {
    /// The page to read from storage: one item more than requested tells whether another page
    /// follows.
    pub(crate) fn probe(self) -> Page {
        Page::new(self.first, self.max.saturating_add(1))
    }

    /// The requested page of `items`, read with [`Paging::probe`].
    pub(crate) fn finish<T, R>(self, items: Vec<T>, represent: impl Fn(T) -> R) -> Paged<R> {
        let more = items.len() > self.max as usize;
        Paged {
            items: items
                .into_iter()
                .take(self.max as usize)
                .map(represent)
                .collect(),
            next: more.then(|| self.first.saturating_add(self.max)),
        }
    }

    /// The requested page of an in-memory, sorted listing.
    pub(crate) fn of<T, R>(
        self,
        items: impl IntoIterator<Item = T>,
        represent: impl Fn(T) -> R,
    ) -> Paged<R> {
        self.finish(self.probe().apply(items.into_iter()).collect(), represent)
    }
}

/// One page of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(rename = "Paged{T}")]
pub struct Paged<T> {
    pub items: Vec<T>,
    /// `first` of the next page; `None` on the last page.
    pub next: Option<u32>,
}

/// `max` (page size) and `cursor` (continues where a previous page ended) query parameters.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CursorParams {
    max: Option<u32>,
    cursor: Option<String>,
}

/// A validated keyset page request: up to `max` entries listed after `after`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Keyset<P> {
    pub(crate) after: Option<P>,
    max: u32,
}

impl CursorParams {
    /// The page these parameters ask for; a cursor is the position it continues after.
    pub(crate) fn keyset<P: DeserializeOwned>(
        self,
        size: PageSize,
    ) -> Result<Keyset<P>, AdminError> {
        Ok(Keyset {
            after: self.cursor.as_deref().map(decode).transpose()?,
            max: size.of(self.max)?,
        })
    }
}

impl<P> Keyset<P> {
    /// The most entries a page holds.
    pub(crate) fn max(&self) -> usize {
        usize::try_from(self.max).unwrap_or(usize::MAX)
    }
}

impl<P: Serialize> Keyset<P> {
    /// The page to read from storage after `after`: one entry more than requested tells
    /// whether another page follows.
    pub(crate) const fn probe(&self) -> Page {
        Page::first(self.max.saturating_add(1))
    }

    /// The requested page of `items`, read with [`Keyset::probe`]; its cursor is the position
    /// of its last entry while more follow.
    pub(crate) fn finish<T, R>(
        &self,
        items: Vec<T>,
        position: impl Fn(&T) -> P,
        represent: impl Fn(T) -> R,
    ) -> Result<CursorPage<R>, AdminError> {
        let more = items.len() > self.max as usize;
        let page: Vec<T> = items.into_iter().take(self.max as usize).collect();
        let cursor = page
            .last()
            .filter(|_| more)
            .map(|last| cursor(&position(last)))
            .transpose()?;
        Ok(CursorPage {
            items: page.into_iter().map(represent).collect(),
            cursor,
        })
    }
}

/// A position as an opaque cursor: base64url-encoded JSON.
pub(crate) fn cursor<P: Serialize>(position: &P) -> Result<String, AdminError> {
    serde_json::to_vec(position)
        .map(|json| base64url(&json))
        .map_err(|_| AdminError::internal())
}

fn decode<P: DeserializeOwned>(cursor: &str) -> Result<P, AdminError> {
    from_base64url(cursor)
        .ok()
        .and_then(|json| serde_json::from_slice(&json).ok())
        .ok_or_else(|| {
            AdminError::validation(vec![Refused::new(field::CURSOR, Refusal::NotACursor)])
        })
}

/// One page of a keyset listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(rename = "CursorPage{T}")]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    /// Continues the listing after this page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paging(first: Option<u32>, max: Option<u32>) -> Result<Paging, AdminError> {
        PageParams { first, max }.paging()
    }

    #[test]
    fn page_size_is_bounded() {
        assert!(paging(None, Some(0)).is_err());
        assert!(paging(None, Some(MAX_PAGE_SIZE + 1)).is_err());
        assert_eq!(
            paging(None, None).unwrap(),
            Paging {
                first: 0,
                max: DEFAULT_PAGE_SIZE
            }
        );
    }

    #[test]
    fn cursors_continue_after_the_last_entry_while_entries_remain() {
        let first: Keyset<u32> = CursorParams {
            max: Some(2),
            cursor: None,
        }
        .keyset(LISTING)
        .unwrap();
        assert_eq!(first.probe(), Page::first(3));
        let page = first.finish(vec![1, 2, 3], |n| *n, |n| n).unwrap();
        assert_eq!(page.items, [1, 2]);
        let next: Keyset<u32> = CursorParams {
            max: Some(2),
            cursor: page.cursor,
        }
        .keyset(LISTING)
        .unwrap();
        assert_eq!(next.after, Some(2));
        assert_eq!(next.finish(vec![3], |n| *n, |n| n).unwrap().cursor, None);
        let garbled = CursorParams {
            max: None,
            cursor: Some(base64url(b"{")),
        };
        assert!(garbled.keyset::<u32>(LISTING).is_err());
    }

    #[test]
    fn next_points_past_the_page_while_items_remain() {
        let page = paging(Some(2), Some(2)).unwrap();
        assert_eq!(page.probe(), Page::new(2, 3));
        assert_eq!(
            page.of(0..10, |i| i),
            Paged {
                items: vec![2, 3],
                next: Some(4)
            }
        );
        assert_eq!(
            page.of(0..4, |i| i),
            Paged {
                items: vec![2, 3],
                next: None
            }
        );
    }
}

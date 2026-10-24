use kc_storage::Page;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use kc_model::{Invalid, Refused, Rule};

use crate::error::AdminError;
use crate::vocabulary::field;
use crate::vocabulary::limit::{DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, MIN_PAGE_SIZE, PAGE_SIZES};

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
        let max = self.max.unwrap_or(DEFAULT_PAGE_SIZE);
        PAGE_SIZES
            .check(&max)
            .map(|()| Paging {
                first: self.first.unwrap_or_default(),
                max,
            })
            .map_err(|_| {
                AdminError::validation(vec![Refused::new(
                    field::MAX,
                    Invalid::OutOfRange {
                        min: MIN_PAGE_SIZE.into(),
                        max: MAX_PAGE_SIZE.into(),
                    },
                )])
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

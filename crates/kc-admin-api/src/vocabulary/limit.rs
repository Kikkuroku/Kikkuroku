use std::time::Duration;

use kc_model::duration::days;
use kc_model::{Length, Range};

/// The largest realm or tenant document imports take unless the server says otherwise: room for
/// the largest module realms upload by default, in base64, besides the realm.
pub const DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
/// The largest image of a realm's theme: room for a panel's picture.
pub const THEME_IMAGE_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_PAGE_SIZE: u32 = 100;
/// Operations one permission check request asks about: a page of a listing.
pub const PERMISSION_CHECKS: usize = 100;
pub const MIN_PAGE_SIZE: u32 = 1;
pub const MAX_PAGE_SIZE: u32 = 1_000;
pub const DEFAULT_QUERY_PAGE_SIZE: u32 = 20;
pub const MAX_QUERY_PAGE_SIZE: u32 = 100;
/// How far a user query's role and group criteria may expand.
pub const QUERY_BREADTH: kc_core::Breadth = kc_core::Breadth {
    roles: 1_000,
    groups: 1_000,
};
/// Attribute pairs in one user search.
pub const MAX_ATTRIBUTE_FILTERS: usize = 16;
/// Users read at once while a listing keeps those fine-grained permissions show.
pub const SCAN_BATCH: u32 = 100;
/// Users a filtered listing reads for one page at most; the page may then be short.
pub const SCAN_BUDGET: usize = 1_000;
/// Users a filtered listing reads at most for a page while it has found none to show; a page
/// that then holds no user ends the listing.
pub const SCAN_UNSEEN_BUDGET: usize = 10_000;
/// Users a filtered count reads at most; a query that finds more is refused as too broad.
pub const COUNT_BUDGET: usize = 10_000;
pub const ATTRIBUTE_FILTERS: Range<usize> = Range::at_most(MAX_ATTRIBUTE_FILTERS);
/// Longest time a rotated client secret stays valid.
pub const MAX_SECRET_GRACE: Duration = days(30);
pub const CREDENTIAL_LABEL: Length = kc_model::CREDENTIAL_LABEL_LENGTH;
/// The values of the recurring parts of a time window.
pub const MONTHS: Range<u32> = Range::between(1, 12);
pub const DAYS_OF_MONTH: Range<u32> = Range::between(1, 31);
pub const HOURS: Range<u32> = Range::between(0, 23);
pub const MINUTES: Range<u32> = Range::between(0, 59);
pub const MAX_MESSAGE_KEY_CHARS: usize = 255;
pub const MAX_MESSAGE_TEXT_CHARS: usize = 10_000;
pub const MAX_MESSAGES: usize = 5_000;
/// Longest clock difference tolerated with an identity provider.
pub const MAX_CLOCK_SKEW_SECONDS: u64 = 300;
pub const CLOCK_SKEW_SECONDS: Range<u64> = Range::at_most(MAX_CLOCK_SKEW_SECONDS);
/// Bounds of how long an identity provider's assertions may be accepted.
pub const MIN_ASSERTION_LIFETIME_SECONDS: u64 = 1;
pub const MAX_ASSERTION_LIFETIME_SECONDS: u64 = 3_600;
pub const ASSERTION_LIFETIME_SECONDS: Range<u64> = Range::between(
    MIN_ASSERTION_LIFETIME_SECONDS,
    MAX_ASSERTION_LIFETIME_SECONDS,
);
/// Keys of localized texts.
pub const MESSAGE_KEY: Length = Length::new(Range::at_most(MAX_MESSAGE_KEY_CHARS));
pub const MESSAGE_TEXT: Length = Length::new(Range::at_most(MAX_MESSAGE_TEXT_CHARS));
/// Localized texts of one locale.
pub const MESSAGES: Range<usize> = Range::at_most(MAX_MESSAGES);

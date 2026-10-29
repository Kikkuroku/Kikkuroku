//! Limits of user federation.

/// Users imported per transaction while syncing.
pub(crate) const SYNC_BATCH: usize = 100;
/// Imported users read per page while looking for those a provider no longer has.
pub(crate) const SYNC_PAGE: u32 = 500;

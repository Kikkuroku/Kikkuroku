use kc_model::Timestamp;

use super::schedule::Due;
use super::{FederationSyncJob, FederationSyncRound};

impl FederationSyncJob {
    /// Waits for one of the instance's places, then claims `sync` and runs it: a sync waiting
    /// for a place stays free for the other instances.
    pub(super) async fn attempt(&self, sync: &Due, now: Timestamp) -> FederationSyncRound {
        let Ok(_place) = self.slots.acquire().await else {
            return FederationSyncRound::default();
        };
        match self.claimed(sync, now).await {
            Ok(true) if self.run(sync, now).await => FederationSyncRound::SYNCED,
            Ok(true) => FederationSyncRound::FAILED,
            Ok(false) => FederationSyncRound::default(),
            Err(err) => {
                tracing::warn!(provider = %sync.provider.name, mode = sync.name, error = %err, "cannot claim the user federation sync");
                FederationSyncRound::FAILED
            }
        }
    }

    /// Runs `sync` for its period at most, and no longer than the job's longest run, from now
    /// on; whether it succeeded.
    async fn run(&self, sync: &Due, now: Timestamp) -> bool {
        let syncing = self.federations.sync(
            self.store.as_ref(),
            &sync.realm,
            sync.provider.id,
            sync.mode,
            now,
        );
        let limit = sync.period.min(self.max_run);
        let (provider, mode) = (&sync.provider.name, sync.name);
        match tokio::time::timeout(limit, syncing).await {
            Ok(Ok(outcome)) => {
                tracing::info!(%provider, mode, added = outcome.added, refreshed = outcome.refreshed, removed = outcome.removed, failed = outcome.failed, "user federation synced");
                true
            }
            Ok(Err(err)) => {
                tracing::warn!(%provider, mode, error = %err, "user federation sync failed");
                false
            }
            Err(_) => {
                tracing::warn!(%provider, mode, ?limit, "user federation sync ran out of time");
                false
            }
        }
    }
}

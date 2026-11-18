use std::cmp::Reverse;

use async_trait::async_trait;
use kc_model::{AdminEvent, EntityKind, EventId, LoginEvent, RealmContext, RealmId, Timestamp};
use kc_storage::{
    AdminEventQuery, EventRepository, LoginEventQuery, Page, Position, StorageResult,
};

use crate::state::{TenantState, count, inserted, keep, sorted_by};
use crate::transaction::MemoryTenantTransaction;

fn within(time: Timestamp, from: Option<Timestamp>, to: Option<Timestamp>) -> bool {
    from.is_none_or(|from| from <= time) && to.is_none_or(|to| time <= to)
}

/// Listed after `after` newest first: older, or as old with a smaller id.
fn listed_after(event: Position<EventId>, after: Option<Position<EventId>>) -> bool {
    after.is_none_or(|after| event < after)
}

fn login_matches(event: &LoginEvent, query: &LoginEventQuery) -> bool {
    (query.kinds.is_empty() || query.kinds.contains(&event.kind))
        && query.user.is_none_or(|user| event.user_id == Some(user))
        && query
            .client
            .as_ref()
            .is_none_or(|client| event.client_id.as_ref() == Some(client))
        && within(event.time, query.from, query.to)
        && listed_after(Position::from((event.time, event.id)), query.after)
}

fn admin_matches(event: &AdminEvent, query: &AdminEventQuery) -> bool {
    (query.operations.is_empty() || query.operations.contains(&event.operation))
        && (query.resources.is_empty() || query.resources.contains(&event.resource))
        && query
            .resource_path
            .as_ref()
            .is_none_or(|prefix| prefix.covers(&event.resource_path))
        && query
            .actor
            .is_none_or(|actor| event.actor.user_id == Some(actor))
        && within(event.time, query.from, query.to)
        && listed_after(Position::from((event.time, event.id)), query.after)
}

impl TenantState {
    fn with_login_event(&self, event: LoginEvent) -> StorageResult<Self> {
        self.require_realm(EntityKind::LoginEvent, event.realm_id)?;
        let login_events = inserted(&self.login_events, event.id, event)?;
        Ok(Self {
            login_events,
            ..self.clone()
        })
    }

    fn with_admin_event(&self, event: AdminEvent) -> StorageResult<Self> {
        self.require_realm(EntityKind::AdminEvent, event.realm_id)?;
        let admin_events = inserted(&self.admin_events, event.id, event)?;
        Ok(Self {
            admin_events,
            ..self.clone()
        })
    }

    fn purged_login_events(&self, realm: RealmId, before: Timestamp) -> (Option<Self>, u64) {
        let kept = keep(&self.login_events, |_, e| {
            e.realm_id != realm || e.time >= before
        });
        let purged = count(
            self.login_events
                .keys()
                .filter(|id| !kept.contains_key(*id)),
        );
        (
            (purged > 0).then(|| Self {
                login_events: kept,
                ..self.clone()
            }),
            purged,
        )
    }

    fn purged_admin_events(&self, realm: RealmId, before: Timestamp) -> (Option<Self>, u64) {
        let kept = keep(&self.admin_events, |_, e| {
            e.realm_id != realm || e.time >= before
        });
        let purged = count(
            self.admin_events
                .keys()
                .filter(|id| !kept.contains_key(*id)),
        );
        (
            (purged > 0).then(|| Self {
                admin_events: kept,
                ..self.clone()
            }),
            purged,
        )
    }
}

#[async_trait]
impl EventRepository for MemoryTenantTransaction {
    async fn store_login(&self, event: LoginEvent) -> StorageResult<()> {
        let event = self.owned(event)?;
        self.write(|state| state.with_login_event(event.clone()).map(|next| (next, ())))
    }

    async fn store_admin(&self, event: AdminEvent) -> StorageResult<()> {
        let event = self.owned(event)?;
        self.write(|state| state.with_admin_event(event.clone()).map(|next| (next, ())))
    }

    async fn login_events(
        &self,
        realm: RealmContext,
        query: &LoginEventQuery,
        page: Page,
    ) -> StorageResult<Vec<LoginEvent>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .login_events
                .values()
                .filter(|e| e.realm_id == realm && login_matches(e, query));
            page.apply(sorted_by(found, |e| (Reverse(e.time), Reverse(e.id))))
                .cloned()
                .collect()
        }))
    }

    async fn admin_events(
        &self,
        realm: RealmContext,
        query: &AdminEventQuery,
        page: Page,
    ) -> StorageResult<Vec<AdminEvent>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .admin_events
                .values()
                .filter(|e| e.realm_id == realm && admin_matches(e, query));
            page.apply(sorted_by(found, |e| (Reverse(e.time), Reverse(e.id))))
                .cloned()
                .collect()
        }))
    }

    async fn purge_login(&self, realm: RealmContext, before: Timestamp) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        self.apply(|state| Ok(state.purged_login_events(realm, before)))
    }

    async fn purge_admin(&self, realm: RealmContext, before: Timestamp) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        self.apply(|state| Ok(state.purged_admin_events(realm, before)))
    }
}
